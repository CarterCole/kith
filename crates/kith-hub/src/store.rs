//! Durable hub state: one SQLite file, `hub.sqlite`, in the data directory.
//!
//! Everything a restart used to lose lives here: OpenID Connect sessions, codes,
//! refresh tokens and pending sign-in requests, remembered consent, dynamically
//! registered clients, TOTP enrollments with their lockouts, co-signer keys, verified
//! contacts and the codes sent for them (hashed), the
//! token replay cache and rate-limit counters. Bearer secrets (session cookies,
//! codes, refresh tokens, request ids) are stored as their SHA-256, so a copy of the
//! file does not let anyone replay them. KELs stay as files under `kels/` (anyone
//! can mirror them; they are self-verifying), and so do the hub's own keys.
//!
//! Records are JSON in a `data` column, next to the columns the hub queries by
//! (expiry, session id, DID, client id). One connection behind a mutex is plenty for
//! a reference hub; SQLite serialises writers anyway.
//!
//! With telemetry on, each method is a span (`db.system` sqlite, `db.operation` the
//! method's name) inside the request that called it; never with its arguments.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension, Params};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{Map, json, Value};

use kith_core::keys::{KeyType, LocalSigner};
use kith_core::util::{b64u, b64u_decode, now, sha256};

use crate::contacts::{ContactRecord, LoginLink, CODE_TRIES};
use crate::namespace::NameRecord;
use crate::oidc::{AuthRequest, Client, CodeGrant, RefreshGrant, SsoSession};
use crate::{read_json, RateLimit};

pub const FILE: &str = "hub.sqlite";
/// The most passkey credential ids the hub keeps for one identity.
pub const MAX_CREDENTIALS: i64 = 20;
/// How long a sign-in request may sit on the login or consent page.
pub const REQUEST_TTL: i64 = 900;

/// A linked account's alias, what its provider last verified, and when.
pub(crate) type Remembered = (String, Map<String, Value>, i64);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oidc_requests (key TEXT PRIMARY KEY, created INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oidc_codes (key TEXT PRIMARY KEY, sid TEXT, expires INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS oidc_sessions (key TEXT PRIMARY KEY, sid TEXT NOT NULL UNIQUE, did TEXT NOT NULL, expires INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS oidc_sessions_did ON oidc_sessions (did);
CREATE TABLE IF NOT EXISTS oidc_refresh (key TEXT PRIMARY KEY, client_id TEXT NOT NULL, did TEXT NOT NULL, sid TEXT, expires INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS oidc_refresh_did ON oidc_refresh (did);
CREATE TABLE IF NOT EXISTS oidc_grants (did TEXT NOT NULL, client_id TEXT NOT NULL, scope TEXT NOT NULL, granted INTEGER NOT NULL, PRIMARY KEY (did, client_id, scope));
CREATE TABLE IF NOT EXISTS oidc_clients (client_id TEXT PRIMARY KEY, created INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS totp (did TEXT PRIMARY KEY, secret TEXT NOT NULL, confirmed INTEGER NOT NULL, last_step INTEGER NOT NULL, failures INTEGER NOT NULL, locked_until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cosigners (did TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen_jti (jti TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS contacts (address TEXT PRIMARY KEY, did TEXT NOT NULL, verified_at INTEGER NOT NULL, public INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS contacts_did ON contacts (did);
CREATE TABLE IF NOT EXISTS contact_codes (did TEXT NOT NULL, address TEXT NOT NULL, code TEXT NOT NULL, expires INTEGER NOT NULL, failures INTEGER NOT NULL, PRIMARY KEY (did, address));
CREATE TABLE IF NOT EXISTS login_links (key TEXT PRIMARY KEY, did TEXT NOT NULL, address TEXT NOT NULL, request_id TEXT NOT NULL, binding TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS namespace_names (domain TEXT NOT NULL, local TEXT NOT NULL, did TEXT NOT NULL, set_by TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (domain, local));
CREATE INDEX IF NOT EXISTS namespace_names_did ON namespace_names (did);
CREATE TABLE IF NOT EXISTS rate_limits (bucket TEXT PRIMARY KEY, window_start INTEGER NOT NULL, window_secs INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS handles (handle TEXT PRIMARY KEY, did TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS provider_links (alias TEXT PRIMARY KEY, did TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS provider_attrs (alias TEXT PRIMARY KEY, did TEXT NOT NULL, attrs TEXT NOT NULL, checked_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS provider_attrs_did ON provider_attrs (did);
CREATE TABLE IF NOT EXISTS passkey_credentials (did TEXT NOT NULL, credential_id TEXT NOT NULL, device_id TEXT NOT NULL, last_used INTEGER NOT NULL, PRIMARY KEY (did, credential_id));
CREATE TABLE IF NOT EXISTS work (did TEXT PRIMARY KEY, bits INTEGER NOT NULL, nonce INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS org_drafts (id TEXT PRIMARY KEY, org TEXT NOT NULL, created INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS org_drafts_org ON org_drafts (org);
CREATE TABLE IF NOT EXISTS org_requests (id TEXT PRIMARY KEY, did TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS org_requests_state ON org_requests (state, created);
CREATE INDEX IF NOT EXISTS org_requests_did ON org_requests (did);
CREATE TABLE IF NOT EXISTS org_names (name TEXT PRIMARY KEY, did TEXT NOT NULL UNIQUE, approved INTEGER NOT NULL, data TEXT NOT NULL);
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema', '1');
";

pub struct Store {
    conn: Mutex<Connection>,
}

/// A TOTP enrollment, with its replay and lockout state.
#[derive(Debug, Clone)]
pub(crate) struct TotpRecord {
    pub secret: Vec<u8>,
    pub confirmed: bool,
    /// The last time step a code was accepted for; a code is good once.
    pub last_step: i64,
    pub failures: u32,
    /// Wrong codes are refused until this time (0 when not locked).
    pub locked_until: i64,
}

/// Secrets are looked up by hash, never stored. Records that must refer to a bearer
/// secret (a request waiting on consent names its session) keep this instead.
pub(crate) fn hash(secret: &str) -> String {
    b64u(sha256(secret.as_bytes()))
}

fn key(secret: &str) -> String {
    hash(secret)
}

/// Why the store would not file or decide an org request (spec §8.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrgRequestRefusal {
    /// The identity is an org on this hub already.
    AlreadyNamed,
    /// The identity has a pending request.
    RequestOpen,
    /// The name is registered, or asked for in a pending request.
    NameTaken,
    /// Too many requests are pending.
    Full,
    /// The request is no longer pending.
    Decided,
}

fn str_of<'a>(v: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    v[key].as_str().ok_or_else(|| anyhow::anyhow!("an org request needs {key}"))
}

fn one<T: DeserializeOwned>(
    c: &Connection,
    sql: &str,
    p: impl Params,
) -> anyhow::Result<Option<T>> {
    let data: Option<String> = c.query_row(sql, p, |r| r.get(0)).optional()?;
    Ok(data.map(|d| serde_json::from_str(&d)).transpose()?)
}

fn many<T: DeserializeOwned>(c: &Connection, sql: &str, p: impl Params) -> anyhow::Result<Vec<T>> {
    let mut stmt = c.prepare(sql)?;
    let rows = stmt.query_map(p, |r| r.get::<_, String>(0))?;
    rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
}

fn json<T: Serialize>(v: &T) -> anyhow::Result<String> {
    Ok(serde_json::to_string(v)?)
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Store> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> anyhow::Result<T>) -> anyhow::Result<T> {
        let conn = self.conn.lock().unwrap();
        f(&conn)
    }

    /// Move state that earlier hubs kept in JSON files into the database, once. Each
    /// file is renamed `*.imported` afterwards.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "import_json_files"))]
    pub fn import_json_files(&self, dir: &Path) -> anyhow::Result<()> {
        let done = |p: std::path::PathBuf| std::fs::rename(&p, p.with_extension("json.imported"));
        let totp = dir.join("totp.json");
        if let Some(Value::Object(m)) = read_json(&totp) {
            for (did, r) in m {
                if self.totp(&did)?.is_none() {
                    let secret = b64u_decode(r["secret"].as_str().unwrap_or_default())?;
                    self.put_totp(
                        &did,
                        &TotpRecord {
                            secret,
                            confirmed: r["confirmed"].as_bool().unwrap_or(false),
                            last_step: r["last_step"].as_i64().unwrap_or(0),
                            failures: 0,
                            locked_until: 0,
                        },
                    )?;
                }
            }
            done(totp)?;
        }
        let cosigners = dir.join("cosigners.json");
        if let Some(Value::Object(m)) = read_json(&cosigners) {
            for (did, s) in m {
                LocalSigner::from_json(&s)?;
                self.with(|c| {
                    Ok(c.execute(
                        "INSERT OR IGNORE INTO cosigners (did, data) VALUES (?1, ?2)",
                        params![did, s.to_string()],
                    )?)
                })?;
            }
            done(cosigners)?;
        }
        let clients = dir.join("clients.json");
        if let Some(v) = read_json(&clients) {
            for c in serde_json::from_value::<Vec<Client>>(v)? {
                if self.client(&c.client_id)?.is_none() {
                    self.put_client(&c)?;
                }
            }
            done(clients)?;
        }
        Ok(())
    }

    /// Drop what has expired.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "sweep"))]
    pub fn sweep(&self, t: i64) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM oidc_requests WHERE created + ?1 <= ?2",
                params![REQUEST_TTL, t],
            )?;
            c.execute("DELETE FROM oidc_codes WHERE expires <= ?1", params![t])?;
            c.execute("DELETE FROM oidc_sessions WHERE expires <= ?1", params![t])?;
            c.execute("DELETE FROM oidc_refresh WHERE expires <= ?1", params![t])?;
            c.execute("DELETE FROM seen_jti WHERE expires <= ?1", params![t])?;
            c.execute("DELETE FROM contact_codes WHERE expires <= ?1", params![t])?;
            c.execute("DELETE FROM login_links WHERE expires <= ?1", params![t])?;
            c.execute(
                "DELETE FROM rate_limits WHERE window_start + window_secs <= ?1",
                params![t],
            )?;
            Ok(())
        })
    }

    /// Row counts, for the admin API.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "counts"))]
    pub fn counts(&self) -> anyhow::Result<Value> {
        self.with(|c| {
            let count = |table: &str| -> anyhow::Result<i64> {
                Ok(c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
            };
            Ok(json!({
                "sessions": count("oidc_sessions")?,
                "refresh_tokens": count("oidc_refresh")?,
                "codes": count("oidc_codes")?,
                "requests": count("oidc_requests")?,
                "grants": count("oidc_grants")?,
                "registered_clients": count("oidc_clients")?,
                "totp_enrollments": count("totp")?,
                "cosigners": count("cosigners")?,
                "contacts": count("contacts")?,
            }))
        })
    }

    // ------------------------------------------------------------ sign-in requests

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_request"))]
    pub(crate) fn put_request(&self, id: &str, r: &AuthRequest) -> anyhow::Result<()> {
        self.with(|c| {
            Ok(c.execute(
                "INSERT OR REPLACE INTO oidc_requests (key, created, data) VALUES (?1, ?2, ?3)",
                params![key(id), r.created, json(r)?],
            )
            .map(drop)?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "request"))]
    pub(crate) fn request(&self, id: &str) -> anyhow::Result<Option<AuthRequest>> {
        self.with(|c| {
            one(
                c,
                "SELECT data FROM oidc_requests WHERE key = ?1 AND created + ?2 > ?3",
                params![key(id), REQUEST_TTL, now()],
            )
        })
    }

    /// Change a stored request in place; `false` when there is none.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "update_request"))]
    pub(crate) fn update_request(
        &self,
        id: &str,
        f: impl FnOnce(&mut AuthRequest),
    ) -> anyhow::Result<bool> {
        self.with(|c| {
            let Some(mut r) = one::<AuthRequest>(
                c,
                "SELECT data FROM oidc_requests WHERE key = ?1 AND created + ?2 > ?3",
                params![key(id), REQUEST_TTL, now()],
            )?
            else {
                return Ok(false);
            };
            f(&mut r);
            c.execute(
                "UPDATE oidc_requests SET data = ?2 WHERE key = ?1",
                params![key(id), json(&r)?],
            )?;
            Ok(true)
        })
    }

    /// Remove and return a request: exactly one caller gets it.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_request"))]
    pub(crate) fn take_request(&self, id: &str) -> anyhow::Result<Option<AuthRequest>> {
        self.with(|c| {
            one(
                c,
                "DELETE FROM oidc_requests WHERE key = ?1 RETURNING data",
                params![key(id)],
            )
        })
    }

    // ------------------------------------------------------------ codes

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_code"))]
    pub(crate) fn put_code(&self, code: &str, g: &CodeGrant) -> anyhow::Result<()> {
        self.with(|c| {
            Ok(c.execute(
                "INSERT INTO oidc_codes (key, sid, expires, data) VALUES (?1, ?2, ?3, ?4)",
                params![key(code), g.sid, g.expires, json(g)?],
            )
            .map(drop)?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_code"))]
    pub(crate) fn take_code(&self, code: &str) -> anyhow::Result<Option<CodeGrant>> {
        self.with(|c| {
            one(
                c,
                "DELETE FROM oidc_codes WHERE key = ?1 RETURNING data",
                params![key(code)],
            )
        })
    }

    /// Unredeemed codes of a hub session (by its public `sid`) die with it.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_codes_of_session"))]
    pub(crate) fn delete_codes_of_session(&self, sid: &str) -> anyhow::Result<usize> {
        self.with(|c| Ok(c.execute("DELETE FROM oidc_codes WHERE sid = ?1", params![sid])?))
    }

    // ------------------------------------------------------------ hub sessions

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_session"))]
    pub(crate) fn put_session(&self, cookie: &str, s: &SsoSession) -> anyhow::Result<()> {
        self.with(|c| Ok(c.execute("INSERT INTO oidc_sessions (key, sid, did, expires, data) VALUES (?1, ?2, ?3, ?4, ?5)", params![key(cookie), s.id, s.authn.st.did, s.expires, json(s)?]).map(drop)?))
    }

    /// The live session behind a cookie.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "session"))]
    pub(crate) fn session(&self, cookie: &str) -> anyhow::Result<Option<SsoSession>> {
        self.with(|c| {
            one(
                c,
                "SELECT data FROM oidc_sessions WHERE key = ?1 AND expires > ?2",
                params![key(cookie), now()],
            )
        })
    }

    /// Note that `client_id` got tokens in the session behind `cookie`, and return
    /// the session's public id.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "session_add_client"))]
    pub(crate) fn session_add_client(
        &self,
        cookie: &str,
        client_id: &str,
    ) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            let Some(mut s) = one::<SsoSession>(
                c,
                "SELECT data FROM oidc_sessions WHERE key = ?1 AND expires > ?2",
                params![key(cookie), now()],
            )?
            else {
                return Ok(None);
            };
            s.clients.insert(client_id.to_string());
            c.execute(
                "UPDATE oidc_sessions SET data = ?2 WHERE key = ?1",
                params![key(cookie), json(&s)?],
            )?;
            Ok(Some(s.id))
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_session"))]
    pub(crate) fn take_session(&self, cookie: &str) -> anyhow::Result<Option<SsoSession>> {
        self.with(|c| {
            one(
                c,
                "DELETE FROM oidc_sessions WHERE key = ?1 RETURNING data",
                params![key(cookie)],
            )
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_session_by_sid"))]
    pub(crate) fn take_session_by_sid(&self, sid: &str) -> anyhow::Result<Option<SsoSession>> {
        self.with(|c| {
            one(
                c,
                "DELETE FROM oidc_sessions WHERE sid = ?1 RETURNING data",
                params![sid],
            )
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_sessions_of"))]
    pub(crate) fn take_sessions_of(&self, did: &str) -> anyhow::Result<Vec<SsoSession>> {
        self.with(|c| {
            many(
                c,
                "DELETE FROM oidc_sessions WHERE did = ?1 RETURNING data",
                params![did],
            )
        })
    }

    /// Live sessions, the ones ending last first; all of them, or one identity's.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "sessions"))]
    pub(crate) fn sessions(&self, did: Option<&str>) -> anyhow::Result<Vec<SsoSession>> {
        self.with(|c| many(c, "SELECT data FROM oidc_sessions WHERE expires > ?1 AND (?2 IS NULL OR did = ?2) ORDER BY expires DESC", params![now(), did]))
    }

    // ------------------------------------------------------------ refresh tokens

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_refresh"))]
    pub(crate) fn put_refresh(&self, token: &str, g: &RefreshGrant) -> anyhow::Result<()> {
        self.with(|c| {
            Ok(c.execute("INSERT INTO oidc_refresh (key, client_id, did, sid, expires, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![key(token), g.client_id, g.authn.st.did, g.sid, g.expires, json(g)?]).map(drop)?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_refresh"))]
    pub(crate) fn take_refresh(&self, token: &str) -> anyhow::Result<Option<RefreshGrant>> {
        self.with(|c| {
            one(
                c,
                "DELETE FROM oidc_refresh WHERE key = ?1 RETURNING data",
                params![key(token)],
            )
        })
    }

    /// Revoke refresh tokens by identity, client, hub session, or any combination
    /// of those. With no filter, none.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "revoke_refresh"))]
    pub(crate) fn revoke_refresh(
        &self,
        did: Option<&str>,
        client_id: Option<&str>,
        sid: Option<&str>,
    ) -> anyhow::Result<usize> {
        if did.is_none() && client_id.is_none() && sid.is_none() {
            return Ok(0);
        }
        self.with(|c| Ok(c.execute("DELETE FROM oidc_refresh WHERE (?1 IS NULL OR did = ?1) AND (?2 IS NULL OR client_id = ?2) AND (?3 IS NULL OR sid = ?3)", params![did, client_id, sid])?))
    }

    // ------------------------------------------------------------ consent

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "grant"))]
    pub(crate) fn grant<'a>(
        &self,
        did: &str,
        client_id: &str,
        scopes: impl IntoIterator<Item = &'a str>,
    ) -> anyhow::Result<()> {
        self.with(|c| {
            let t = now();
            for s in scopes {
                c.execute("INSERT OR IGNORE INTO oidc_grants (did, client_id, scope, granted) VALUES (?1, ?2, ?3, ?4)", params![did, client_id, s, t])?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "granted_scopes"))]
    pub(crate) fn granted_scopes(
        &self,
        did: &str,
        client_id: &str,
    ) -> anyhow::Result<BTreeSet<String>> {
        self.with(|c| {
            let mut stmt =
                c.prepare("SELECT scope FROM oidc_grants WHERE did = ?1 AND client_id = ?2")?;
            let rows = stmt.query_map(params![did, client_id], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Every client an identity agreed to share with: (client id, scopes, first granted).
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "grants_of"))]
    pub(crate) fn grants_of(
        &self,
        did: &str,
    ) -> anyhow::Result<Vec<(String, BTreeSet<String>, i64)>> {
        self.with(|c| {
            let mut stmt = c.prepare("SELECT client_id, scope, granted FROM oidc_grants WHERE did = ?1 ORDER BY client_id, scope")?;
            let mut out: Vec<(String, BTreeSet<String>, i64)> = vec![];
            for row in stmt.query_map(params![did], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))? {
                let (client, scope, granted) = row?;
                match out.last_mut() {
                    Some(last) if last.0 == client => {
                        last.1.insert(scope);
                        last.2 = last.2.min(granted);
                    }
                    _ => out.push((client, BTreeSet::from([scope]), granted)),
                }
            }
            Ok(out)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "revoke_grant"))]
    pub(crate) fn revoke_grant(&self, did: &str, client_id: &str) -> anyhow::Result<usize> {
        self.with(|c| {
            Ok(c.execute(
                "DELETE FROM oidc_grants WHERE did = ?1 AND client_id = ?2",
                params![did, client_id],
            )?)
        })
    }

    // ------------------------------------------------------------ registered clients

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_client"))]
    pub(crate) fn put_client(&self, client: &Client) -> anyhow::Result<()> {
        self.with(|c| {
            Ok(c.execute("INSERT INTO oidc_clients (client_id, created, data) VALUES (?1, ?2, ?3) ON CONFLICT(client_id) DO UPDATE SET data = excluded.data", params![client.client_id, now(), json(client)?]).map(drop)?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "client"))]
    pub(crate) fn client(&self, id: &str) -> anyhow::Result<Option<Client>> {
        self.with(|c| {
            one(
                c,
                "SELECT data FROM oidc_clients WHERE client_id = ?1",
                params![id],
            )
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "clients"))]
    pub(crate) fn clients(&self) -> anyhow::Result<Vec<Client>> {
        self.with(|c| {
            many(
                c,
                "SELECT data FROM oidc_clients ORDER BY created, client_id",
                [],
            )
        })
    }

    /// Delete a registered client with everything that referred to it: consent,
    /// refresh tokens, codes.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_client"))]
    pub(crate) fn delete_client(&self, id: &str) -> anyhow::Result<bool> {
        self.with(|c| {
            let n = c.execute("DELETE FROM oidc_clients WHERE client_id = ?1", params![id])?;
            c.execute("DELETE FROM oidc_grants WHERE client_id = ?1", params![id])?;
            c.execute("DELETE FROM oidc_refresh WHERE client_id = ?1", params![id])?;
            Ok(n == 1)
        })
    }

    // ------------------------------------------------------------ TOTP, co-signers

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "totp"))]
    pub(crate) fn totp(&self, did: &str) -> anyhow::Result<Option<TotpRecord>> {
        self.with(|c| read_totp(c, did))
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_totp"))]
    pub(crate) fn put_totp(&self, did: &str, r: &TotpRecord) -> anyhow::Result<()> {
        self.with(|c| write_totp(c, did, r))
    }

    /// Read `did`'s TOTP record, let `f` change it, and write it back, all while
    /// holding the connection. Two attempts at once therefore can't both see the
    /// old failure count or the old last step. `None`: nothing is enrolled.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "update_totp"))]
    pub(crate) fn update_totp<R>(
        &self,
        did: &str,
        f: impl FnOnce(&mut TotpRecord) -> R,
    ) -> anyhow::Result<Option<R>> {
        self.with(|c| {
            let Some(mut rec) = read_totp(c, did)? else {
                return Ok(None);
            };
            let out = f(&mut rec);
            write_totp(c, did, &rec)?;
            Ok(Some(out))
        })
    }

    /// Forget `did`'s authenticator. `true` if one was enrolled.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_totp"))]
    pub(crate) fn delete_totp(&self, did: &str) -> anyhow::Result<bool> {
        self.with(|c| Ok(c.execute("DELETE FROM totp WHERE did = ?1", params![did])? > 0))
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "cosigner"))]
    pub(crate) fn cosigner(&self, did: &str) -> anyhow::Result<Option<LocalSigner>> {
        self.with(|c| {
            Ok(
                one::<Value>(c, "SELECT data FROM cosigners WHERE did = ?1", params![did])?
                    .map(|v| LocalSigner::from_json(&v))
                    .transpose()?,
            )
        })
    }

    /// Save a policy draft for `org` (spec §8.9). Drafts older than `ttl` seconds go, and
    /// an org keeps at most `cap`: the oldest make room.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_draft"))]
    pub(crate) fn put_draft(&self, id: &str, org: &str, created: i64, data: &Value, ttl: i64, cap: usize) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute("DELETE FROM org_drafts WHERE created < ?1", params![created.saturating_sub(ttl)])?;
            c.execute(
                "DELETE FROM org_drafts WHERE org = ?1 AND id NOT IN (SELECT id FROM org_drafts WHERE org = ?1 ORDER BY created DESC, id LIMIT ?2)",
                params![org, cap.saturating_sub(1) as i64],
            )?;
            c.execute("INSERT INTO org_drafts (id, org, created, data) VALUES (?1, ?2, ?3, ?4)", params![id, org, created, data.to_string()])?;
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "draft"))]
    pub(crate) fn draft(&self, id: &str) -> anyhow::Result<Option<Value>> {
        self.with(|c| one(c, "SELECT data FROM org_drafts WHERE id = ?1", params![id]))
    }

    /// An org's drafts, newest first.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "drafts"))]
    pub(crate) fn drafts(&self, org: &str) -> anyhow::Result<Vec<Value>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT data FROM org_drafts WHERE org = ?1 ORDER BY created DESC, id")?;
            let rows = q.query_map(params![org], |r| r.get::<_, String>(0))?;
            let mut out = vec![];
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
            Ok(out)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_draft"))]
    pub(crate) fn delete_draft(&self, id: &str) -> anyhow::Result<bool> {
        self.with(|c| Ok(c.execute("DELETE FROM org_drafts WHERE id = ?1", params![id])? > 0))
    }

    // ------------------------------------------------------------ org registration

    /// File a request to name `req["did"]` as the org `req["name"]` (spec §8.6.2), unless
    /// the identity has an open request or a name already, the name is taken or asked
    /// for, or `cap` requests are pending. Decided requests beyond `keep` go, oldest first.
    pub(crate) fn file_org_request(&self, req: &Value, cap: usize, keep: usize) -> anyhow::Result<Result<(), OrgRequestRefusal>> {
        let (id, did, name) = (str_of(req, "id")?, str_of(req, "did")?, str_of(req, "name")?);
        let created = req["created"].as_i64().ok_or_else(|| anyhow::anyhow!("a request needs created"))?;
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            let exists = |sql: &str, p: &str| -> anyhow::Result<bool> { Ok(tx.query_row(sql, params![p], |_| Ok(())).optional()?.is_some()) };
            let refusal = if exists("SELECT 1 FROM org_names WHERE did = ?1", did)? {
                Some(OrgRequestRefusal::AlreadyNamed)
            } else if exists("SELECT 1 FROM org_requests WHERE did = ?1 AND state = 'pending'", did)? {
                Some(OrgRequestRefusal::RequestOpen)
            } else if exists("SELECT 1 FROM org_names WHERE name = ?1", name)? || exists("SELECT 1 FROM org_requests WHERE name = ?1 AND state = 'pending'", name)? {
                Some(OrgRequestRefusal::NameTaken)
            } else if tx.query_row("SELECT COUNT(*) FROM org_requests WHERE state = 'pending'", [], |r| r.get::<_, i64>(0))? >= cap as i64 {
                Some(OrgRequestRefusal::Full)
            } else {
                None
            };
            if let Some(r) = refusal {
                return Ok(Err(r));
            }
            tx.execute(
                "INSERT INTO org_requests (id, did, name, state, created, data) VALUES (?1, ?2, ?3, 'pending', ?4, ?5)",
                params![id, did, name, created, req.to_string()],
            )?;
            tx.execute(
                "DELETE FROM org_requests WHERE state != 'pending' AND id NOT IN (SELECT id FROM org_requests WHERE state != 'pending' ORDER BY created DESC, id LIMIT ?1)",
                params![keep as i64],
            )?;
            tx.commit()?;
            Ok(Ok(()))
        })
    }

    pub(crate) fn org_request(&self, id: &str) -> anyhow::Result<Option<Value>> {
        self.with(|c| one(c, "SELECT data FROM org_requests WHERE id = ?1", params![id]))
    }

    /// Requests in `state` (all of them for `None`), oldest first.
    pub(crate) fn org_requests(&self, state: Option<&str>) -> anyhow::Result<Vec<Value>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT data FROM org_requests WHERE ?1 IS NULL OR state = ?1 ORDER BY created, id")?;
            let rows = q.query_map(params![state], |r| r.get::<_, String>(0))?;
            rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
        })
    }

    /// One identity's requests, newest first.
    pub(crate) fn org_requests_of(&self, did: &str) -> anyhow::Result<Vec<Value>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT data FROM org_requests WHERE did = ?1 ORDER BY created DESC, id")?;
            let rows = q.query_map(params![did], |r| r.get::<_, String>(0))?;
            rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
        })
    }

    /// Withdraw a pending request of `did`. `false`: none such.
    pub(crate) fn withdraw_org_request(&self, id: &str, did: &str) -> anyhow::Result<bool> {
        self.with(|c| Ok(c.execute("DELETE FROM org_requests WHERE id = ?1 AND did = ?2 AND state = 'pending'", params![id, did])? > 0))
    }

    /// Decide a pending request: `decided` is the request as it should now read. When it
    /// is approved, its name is registered in the same transaction, unless the name or the
    /// identity has been named since.
    pub(crate) fn decide_org_request(&self, decided: &Value) -> anyhow::Result<Result<(), OrgRequestRefusal>> {
        let (id, did, name, state) = (str_of(decided, "id")?, str_of(decided, "did")?, str_of(decided, "name")?, str_of(decided, "state")?);
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            let pending = tx
                .query_row("SELECT 1 FROM org_requests WHERE id = ?1 AND state = 'pending'", params![id], |_| Ok(()))
                .optional()?
                .is_some();
            if !pending {
                return Ok(Err(OrgRequestRefusal::Decided));
            }
            if state == "approved" {
                let named = tx
                    .query_row("SELECT 1 FROM org_names WHERE name = ?1 OR did = ?2", params![name, did], |_| Ok(()))
                    .optional()?
                    .is_some();
                if named {
                    return Ok(Err(OrgRequestRefusal::NameTaken));
                }
                let approved = decided["decided_at"].as_i64().unwrap_or_default();
                tx.execute(
                    "INSERT INTO org_names (name, did, approved, data) VALUES (?1, ?2, ?3, ?4)",
                    params![name, did, approved, json!({"request": id, "approved_by": decided["decided_by"]}).to_string()],
                )?;
            }
            tx.execute("UPDATE org_requests SET state = ?2, data = ?3 WHERE id = ?1", params![id, state, decided.to_string()])?;
            tx.commit()?;
            Ok(Ok(()))
        })
    }

    /// Orgs registered through requests: `(name, did, approved)`, by name.
    pub(crate) fn org_names(&self) -> anyhow::Result<Vec<(String, String, i64)>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT name, did, approved FROM org_names ORDER BY name")?;
            let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    /// Take back a registered name. Returns the id of the request that named it.
    pub(crate) fn remove_org_name(&self, name: &str) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            let Some(data) = one::<Value>(&tx, "SELECT data FROM org_names WHERE name = ?1", params![name])? else {
                return Ok(None);
            };
            tx.execute("DELETE FROM org_names WHERE name = ?1", params![name])?;
            tx.commit()?;
            Ok(Some(data["request"].as_str().unwrap_or_default().to_string()))
        })
    }

    /// Rewrite a request's record, and its state column from it.
    pub(crate) fn set_org_request(&self, req: &Value) -> anyhow::Result<()> {
        let (id, state) = (str_of(req, "id")?, str_of(req, "state")?);
        self.with(|c| {
            c.execute("UPDATE org_requests SET state = ?2, data = ?3 WHERE id = ?1", params![id, state, req.to_string()])?;
            Ok(())
        })
    }

    /// The hub-held co-signer key for `did`, created on first use.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "cosigner_or_create"))]
    pub(crate) fn cosigner_or_create(&self, did: &str) -> anyhow::Result<LocalSigner> {
        self.with(|c| {
            if let Some(v) =
                one::<Value>(c, "SELECT data FROM cosigners WHERE did = ?1", params![did])?
            {
                return Ok(LocalSigner::from_json(&v)?);
            }
            let s = LocalSigner::generate(KeyType::Ed25519);
            c.execute(
                "INSERT INTO cosigners (did, data) VALUES (?1, ?2)",
                params![did, s.to_json().to_string()],
            )?;
            Ok(s)
        })
    }

    // ------------------------------------------------------------ sign-up handles

    /// Remember the credential id a browser gave for one of `did`'s passkey devices
    /// (spec §7.4.1). Keyed by identity too: the id is the browser's word, so it can only
    /// ever add to the list of the identity whose passkey just proved itself. At most
    /// [`MAX_CREDENTIALS`] per identity, the most recently used.
    pub(crate) fn put_passkey_credential(&self, did: &str, device_id: &str, credential_id: &str, at: i64) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO passkey_credentials (did, credential_id, device_id, last_used) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (did, credential_id) DO UPDATE SET device_id = excluded.device_id, last_used = excluded.last_used",
                params![did, credential_id, device_id, at],
            )?;
            c.execute(
                "DELETE FROM passkey_credentials WHERE did = ?1 AND credential_id NOT IN
                 (SELECT credential_id FROM passkey_credentials WHERE did = ?1 ORDER BY last_used DESC LIMIT ?2)",
                params![did, MAX_CREDENTIALS],
            )?;
            Ok(())
        })
    }

    /// `(credential_id, device_id)` for `did`, most recently used first.
    pub(crate) fn passkey_credentials(&self, did: &str) -> anyhow::Result<Vec<(String, String)>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT credential_id, device_id FROM passkey_credentials WHERE did = ?1 ORDER BY last_used DESC")?;
            let rows = q.query_map(params![did], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    /// Remember which identity a passkey created at sign-up (spec §7.11) belongs to.
    /// Its user handle was chosen before the identity existed, so it can't be the DID.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_handle"))]
    pub(crate) fn put_handle(&self, handle: &str, did: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO handles (handle, did) VALUES (?1, ?2)",
                params![handle, did],
            )?;
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "did_for_handle"))]
    pub fn did_for_handle(&self, handle: &str) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT did FROM handles WHERE handle = ?1",
                params![handle],
                |r| r.get(0),
            )
            .optional()?)
        })
    }

    // ------------------------------------------------------------ provider sign-up links

    /// Record that the upstream account `alias` belongs to `did`, made at sign-up
    /// (spec §7.11). `false` when the account is already linked to an identity.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_provider_link"))]
    pub(crate) fn put_provider_link(&self, alias: &str, did: &str) -> anyhow::Result<bool> {
        self.with(|c| {
            Ok(c.execute(
                "INSERT OR IGNORE INTO provider_links (alias, did) VALUES (?1, ?2)",
                params![alias, did],
            )? == 1)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "provider_link"))]
    pub(crate) fn provider_link(&self, alias: &str) -> anyhow::Result<Option<String>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT did FROM provider_links WHERE alias = ?1",
                params![alias],
                |r| r.get(0),
            )
            .optional()?)
        })
    }

    /// The upstream accounts linked to `did` at sign-up.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "provider_links_of"))]
    pub(crate) fn provider_links_of(&self, did: &str) -> anyhow::Result<Vec<String>> {
        self.with(|c| {
            let mut stmt =
                c.prepare("SELECT alias FROM provider_links WHERE did = ?1 ORDER BY alias")?;
            let rows = stmt.query_map(params![did], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "del_provider_link"))]
    pub(crate) fn del_provider_link(&self, alias: &str) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM provider_links WHERE alias = ?1",
                params![alias],
            )?;
            c.execute("DELETE FROM provider_attrs WHERE alias = ?1", params![alias])?;
            Ok(())
        })
    }

    /// What a provider last verified about a linked account (spec §7.8.1), replacing
    /// what it said before.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_provider_attrs"))]
    pub(crate) fn put_provider_attrs(&self, alias: &str, did: &str, attrs: &Map<String, Value>, checked_at: i64) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO provider_attrs (alias, did, attrs, checked_at) VALUES (?1, ?2, ?3, ?4)",
                params![alias, did, Value::Object(attrs.clone()).to_string(), checked_at],
            )?;
            Ok(())
        })
    }

    /// `did`'s remembered provider attributes, by alias.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "provider_attrs"))]
    pub(crate) fn provider_attrs_full(&self, did: &str) -> anyhow::Result<Vec<Remembered>> {
        self.with(|c| {
            let mut q = c.prepare("SELECT alias, attrs, checked_at FROM provider_attrs WHERE did = ?1 ORDER BY alias")?;
            let rows = q.query_map(params![did], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
            let mut out = vec![];
            for row in rows {
                let (alias, attrs, t) = row?;
                if let Ok(Value::Object(m)) = serde_json::from_str(&attrs) {
                    out.push((alias, m, t));
                }
            }
            Ok(out)
        })
    }

    pub(crate) fn provider_attrs_of(&self, did: &str) -> anyhow::Result<Vec<(String, Map<String, Value>)>> {
        Ok(self.provider_attrs_full(did)?.into_iter().map(|(a, m, _)| (a, m)).collect())
    }

    // ------------------------------------------------------------ proof of work

    /// Keep the best proof seen for `did` (spec §7.12); returns the best now on record.
    /// The nonce is stored as the same 64 bits it is hashed as.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_work"))]
    pub(crate) fn put_work(&self, did: &str, bits: u32, nonce: u64) -> anyhow::Result<u32> {
        self.with(|c| {
            c.execute(
                "INSERT INTO work (did, bits, nonce) VALUES (?1, ?2, ?3) ON CONFLICT(did) DO UPDATE SET bits = excluded.bits, nonce = excluded.nonce WHERE excluded.bits > work.bits",
                params![did, bits, nonce as i64],
            )?;
            Ok(c.query_row("SELECT bits FROM work WHERE did = ?1", params![did], |r| r.get(0))?)
        })
    }

    /// `(bits, nonce)` of the best proof on record.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "work_for"))]
    pub fn work_for(&self, did: &str) -> anyhow::Result<Option<(u32, u64)>> {
        self.with(|c| {
            Ok(c.query_row(
                "SELECT bits, nonce FROM work WHERE did = ?1",
                params![did],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()?)
        })
    }

    // ------------------------------------------------------------ replay cache, rate limits

    /// `true` the first time `jti` is presented; it is remembered until `expires`.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "first_use"))]
    pub(crate) fn first_use(&self, jti: &str, expires: i64, t: i64) -> anyhow::Result<bool> {
        self.with(|c| {
            c.execute("DELETE FROM seen_jti WHERE expires <= ?1", params![t])?;
            Ok(c.execute(
                "INSERT OR IGNORE INTO seen_jti (jti, expires) VALUES (?1, ?2)",
                params![jti, expires],
            )? == 1)
        })
    }

    // ------------------------------------------------------------ contacts (spec 7.8.2)

    /// Remember a code sent to `address` for `did`, replacing any earlier one. Only
    /// its hash is kept.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_contact_code"))]
    pub(crate) fn put_contact_code(
        &self,
        did: &str,
        address: &str,
        code: &str,
        expires: i64,
    ) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO contact_codes (did, address, code, expires, failures) VALUES (?1, ?2, ?3, ?4, 0)
                 ON CONFLICT(did, address) DO UPDATE SET code = excluded.code, expires = excluded.expires, failures = 0",
                params![did, address, contact_code_hash(did, address, code), expires],
            )?;
            Ok(())
        })
    }

    /// Remember a sign-in link sent to `address` for `did`, answering `request_id` in the
    /// browser whose cookie hashes to `binding`. Only the link's hash is kept.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_login_link"))]
    pub(crate) fn put_login_link(&self, token: &str, link: &LoginLink) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO login_links (key, did, address, request_id, binding, expires) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![hash(token), link.did, link.address, link.request_id, link.binding, link.expires],
            )?;
            Ok(())
        })
    }

    /// Spend a sign-in link: once, before it expires, and only for the browser it was
    /// asked from. Any other attempt leaves it as it was.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "take_login_link"))]
    pub(crate) fn take_login_link(&self, token: &str, binding: &str, t: i64) -> anyhow::Result<Option<LoginLink>> {
        self.with(|c| {
            let key = hash(token);
            let tx = c.unchecked_transaction()?;
            let link = tx
                .query_row(
                    "SELECT did, address, request_id, binding, expires FROM login_links WHERE key = ?1",
                    params![key],
                    |r| Ok(LoginLink { did: r.get(0)?, address: r.get(1)?, request_id: r.get(2)?, binding: r.get(3)?, expires: r.get(4)? }),
                )
                .optional()?;
            let Some(link) = link else { return Ok(None) };
            if link.expires <= t {
                tx.execute("DELETE FROM login_links WHERE key = ?1", params![key])?;
                tx.commit()?;
                return Ok(None);
            }
            if !crate::oidc::ct_eq(&link.binding, binding) {
                return Ok(None);
            }
            tx.execute("DELETE FROM login_links WHERE key = ?1", params![key])?;
            tx.commit()?;
            Ok(Some(link))
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "drop_contact_code"))]
    pub(crate) fn drop_contact_code(&self, did: &str, address: &str) -> anyhow::Result<()> {
        self.with(|c| {
            Ok(c.execute(
                "DELETE FROM contact_codes WHERE did = ?1 AND address = ?2",
                params![did, address],
            )
            .map(drop)?)
        })
    }

    /// Check a code. The right one is spent and makes `did` the holder of `address`
    /// as of `t`, taking it from anyone else (who loses `public` with it). A wrong
    /// one counts, and the code is gone after [`CODE_TRIES`] of them.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "confirm_contact"))]
    pub(crate) fn confirm_contact(
        &self,
        did: &str,
        address: &str,
        code: &str,
        t: i64,
    ) -> anyhow::Result<Option<ContactRecord>> {
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            let row: Option<(String, i64, u32)> = tx
                .query_row("SELECT code, expires, failures FROM contact_codes WHERE did = ?1 AND address = ?2", params![did, address], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?;
            let Some((want, expires, failures)) = row else { return Ok(None) };
            if expires <= t {
                tx.execute("DELETE FROM contact_codes WHERE did = ?1 AND address = ?2", params![did, address])?;
                tx.commit()?;
                return Ok(None);
            }
            if !crate::oidc::ct_eq(&want, &contact_code_hash(did, address, code)) {
                if failures + 1 >= CODE_TRIES {
                    tx.execute("DELETE FROM contact_codes WHERE did = ?1 AND address = ?2", params![did, address])?;
                } else {
                    tx.execute("UPDATE contact_codes SET failures = failures + 1 WHERE did = ?1 AND address = ?2", params![did, address])?;
                }
                tx.commit()?;
                return Ok(None);
            }
            tx.execute("DELETE FROM contact_codes WHERE did = ?1 AND address = ?2", params![did, address])?;
            tx.execute(
                "INSERT INTO contacts (address, did, verified_at, public) VALUES (?1, ?2, ?3, 0)
                 ON CONFLICT(address) DO UPDATE SET verified_at = excluded.verified_at,
                   public = CASE WHEN contacts.did = excluded.did THEN contacts.public ELSE 0 END, did = excluded.did",
                params![address, did, t],
            )?;
            let rec = read_contact(&tx, address)?;
            tx.commit()?;
            Ok(rec)
        })
    }

    /// Make `did` the holder of `address` as of `t` without a code: the caller has shown
    /// proof some other way (a published record, spec 7.8.3). Same rule as a confirmed
    /// code: whoever proves it last holds it, and the old holder's publication ends.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "hold_contact"))]
    pub(crate) fn hold_contact(&self, did: &str, address: &str, t: i64) -> anyhow::Result<ContactRecord> {
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO contacts (address, did, verified_at, public) VALUES (?1, ?2, ?3, 0)
                 ON CONFLICT(address) DO UPDATE SET verified_at = excluded.verified_at,
                   public = CASE WHEN contacts.did = excluded.did THEN contacts.public ELSE 0 END, did = excluded.did",
                params![address, did, t],
            )?;
            let rec = read_contact(&tx, address)?.ok_or_else(|| anyhow::anyhow!("contact vanished"))?;
            tx.commit()?;
            Ok(rec)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "contacts_of"))]
    pub(crate) fn contacts_of(&self, did: &str) -> anyhow::Result<Vec<ContactRecord>> {
        self.with(|c| {
            let mut stmt = c.prepare("SELECT address, did, verified_at, public FROM contacts WHERE did = ?1 ORDER BY address")?;
            let rows = stmt.query_map(params![did], |r| Ok(ContactRecord { address: r.get(0)?, did: r.get(1)?, verified_at: r.get(2)?, public: r.get(3)? }))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "contact"))]
    pub(crate) fn contact(&self, address: &str) -> anyhow::Result<Option<ContactRecord>> {
        self.with(|c| read_contact(c, address))
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "set_contact_public"))]
    pub(crate) fn set_contact_public(
        &self,
        did: &str,
        address: &str,
        public: bool,
    ) -> anyhow::Result<bool> {
        self.with(|c| {
            Ok(c.execute(
                "UPDATE contacts SET public = ?3 WHERE did = ?1 AND address = ?2",
                params![did, address, public],
            )? > 0)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_contact"))]
    pub(crate) fn delete_contact(&self, did: &str, address: &str) -> anyhow::Result<bool> {
        self.with(|c| {
            Ok(c.execute(
                "DELETE FROM contacts WHERE did = ?1 AND address = ?2",
                params![did, address],
            )? > 0)
        })
    }

    // ------------------------------------------------------------ names in a domain

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "put_name"))]
    pub(crate) fn put_name(&self, n: &NameRecord) -> anyhow::Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO namespace_names (domain, local, did, set_by, created) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(domain, local) DO UPDATE SET did = excluded.did, set_by = excluded.set_by, created = excluded.created",
                params![n.domain, n.local, n.did, n.set_by, n.created],
            )?;
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "name"))]
    pub(crate) fn name(&self, domain: &str, local: &str) -> anyhow::Result<Option<NameRecord>> {
        self.with(|c| Ok(c.query_row("SELECT domain, local, did, set_by, created FROM namespace_names WHERE domain = ?1 AND local = ?2", params![domain, local], read_name).optional()?))
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "delete_name"))]
    pub(crate) fn delete_name(&self, domain: &str, local: &str) -> anyhow::Result<bool> {
        self.with(|c| Ok(c.execute("DELETE FROM namespace_names WHERE domain = ?1 AND local = ?2", params![domain, local])? > 0))
    }

    /// The names `set_by` gave out under `domain`.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "names_in"))]
    pub(crate) fn names_in(&self, domain: &str, set_by: &str) -> anyhow::Result<Vec<NameRecord>> {
        self.with(|c| {
            let mut stmt = c.prepare("SELECT domain, local, did, set_by, created FROM namespace_names WHERE domain = ?1 AND set_by = ?2 ORDER BY local")?;
            let rows = stmt.query_map(params![domain, set_by], read_name)?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "count_names_by"))]
    pub(crate) fn count_names_by(&self, domain: &str, set_by: &str) -> anyhow::Result<i64> {
        self.with(|c| Ok(c.query_row("SELECT COUNT(*) FROM namespace_names WHERE domain = ?1 AND set_by = ?2", params![domain, set_by], |r| r.get(0))?))
    }

    /// Every name that points at `did`, whoever gave it.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "names_for"))]
    pub(crate) fn names_for(&self, did: &str) -> anyhow::Result<Vec<NameRecord>> {
        self.with(|c| {
            let mut stmt = c.prepare("SELECT domain, local, did, set_by, created FROM namespace_names WHERE did = ?1 ORDER BY domain, local")?;
            let rows = stmt.query_map(params![did], read_name)?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
    }

    /// Count one attempt in `bucket`. `Some(seconds)` when `limit` is exceeded: how
    /// long until the window resets. A limit with `max == 0` never trips.
    #[tracing::instrument(skip_all, fields(db.system = "sqlite", db.operation = "hit"))]
    pub(crate) fn hit(
        &self,
        bucket: &str,
        limit: RateLimit,
        t: i64,
    ) -> anyhow::Result<Option<i64>> {
        if limit.max == 0 {
            return Ok(None);
        }
        self.with(|c| {
            c.execute("DELETE FROM rate_limits WHERE window_start + window_secs <= ?1", params![t])?;
            let (count, start): (i64, i64) = c.query_row(
                "INSERT INTO rate_limits (bucket, window_start, window_secs, count) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT(bucket) DO UPDATE SET count = count + 1
                 RETURNING count, window_start",
                params![bucket, t, limit.window_secs],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok((count > i64::from(limit.max)).then(|| (start + limit.window_secs - t).max(1)))
        })
    }
}

/// A code is six digits, so its hash only keeps a copy of the file from being read
/// off directly; the ten-minute life and five tries are what protect it.
fn contact_code_hash(did: &str, address: &str, code: &str) -> String {
    hash(&format!("kith-contact-code|{did}|{address}|{code}"))
}

fn read_name(r: &rusqlite::Row) -> rusqlite::Result<NameRecord> {
    Ok(NameRecord { domain: r.get(0)?, local: r.get(1)?, did: r.get(2)?, set_by: r.get(3)?, created: r.get(4)? })
}

fn read_contact(c: &Connection, address: &str) -> anyhow::Result<Option<ContactRecord>> {
    Ok(c.query_row(
        "SELECT address, did, verified_at, public FROM contacts WHERE address = ?1",
        params![address],
        |r| {
            Ok(ContactRecord {
                address: r.get(0)?,
                did: r.get(1)?,
                verified_at: r.get(2)?,
                public: r.get(3)?,
            })
        },
    )
    .optional()?)
}

fn read_totp(c: &Connection, did: &str) -> anyhow::Result<Option<TotpRecord>> {
    let row: Option<(String, bool, i64, u32, i64)> = c
        .query_row(
            "SELECT secret, confirmed, last_step, failures, locked_until FROM totp WHERE did = ?1",
            params![did],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    Ok(match row {
        Some((secret, confirmed, last_step, failures, locked_until)) => Some(TotpRecord {
            secret: b64u_decode(&secret)?,
            confirmed,
            last_step,
            failures,
            locked_until,
        }),
        None => None,
    })
}

fn write_totp(c: &Connection, did: &str, r: &TotpRecord) -> anyhow::Result<()> {
    c.execute(
        "INSERT INTO totp (did, secret, confirmed, last_step, failures, locked_until) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(did) DO UPDATE SET secret = excluded.secret, confirmed = excluded.confirmed, last_step = excluded.last_step, failures = excluded.failures, locked_until = excluded.locked_until",
        params![did, b64u(&r.secret), r.confirmed, r.last_step, r.failures, r.locked_until],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        let dir = std::env::temp_dir().join(format!("kith-store-{}", kith_core::util::random_id()));
        Store::open(&dir.join(FILE)).unwrap()
    }

    #[test]
    fn rate_limit_windows() {
        let s = store();
        let limit = RateLimit {
            max: 2,
            window_secs: 60,
        };
        assert_eq!(s.hit("login|1.2.3.4", limit, 1000).unwrap(), None);
        assert_eq!(s.hit("login|1.2.3.4", limit, 1001).unwrap(), None);
        assert_eq!(
            s.hit("login|1.2.3.4", limit, 1002).unwrap(),
            Some(58),
            "third try in the window is refused"
        );
        assert_eq!(
            s.hit("login|9.9.9.9", limit, 1002).unwrap(),
            None,
            "other callers are not affected"
        );
        assert_eq!(
            s.hit("login|1.2.3.4", limit, 1060).unwrap(),
            None,
            "the window has passed"
        );
        // Buckets with longer windows are not swept by shorter ones.
        let hour = RateLimit {
            max: 1,
            window_secs: 3600,
        };
        assert_eq!(s.hit("register|1.2.3.4", hour, 2000).unwrap(), None);
        assert_eq!(s.hit("login|1.2.3.4", limit, 2100).unwrap(), None);
        assert_eq!(s.hit("register|1.2.3.4", hour, 2100).unwrap(), Some(3500));
        assert_eq!(
            s.hit(
                "anything",
                RateLimit {
                    max: 0,
                    window_secs: 1
                },
                0
            )
            .unwrap(),
            None,
            "max 0 disables"
        );
    }

    #[test]
    fn replay_cache_and_totp() {
        let s = store();
        assert!(s.first_use("j1", 100, 50).unwrap());
        assert!(!s.first_use("j1", 100, 60).unwrap(), "seen before");
        assert!(
            s.first_use("j1", 100, 100).unwrap(),
            "forgotten once expired"
        );

        assert!(s.totp("did:kith:a").unwrap().is_none());
        let rec = TotpRecord {
            secret: vec![1, 2, 3],
            confirmed: false,
            last_step: 7,
            failures: 4,
            locked_until: 0,
        };
        s.put_totp("did:kith:a", &rec).unwrap();
        let back = s.totp("did:kith:a").unwrap().unwrap();
        assert_eq!(
            (back.secret, back.confirmed, back.last_step, back.failures),
            (vec![1, 2, 3], false, 7, 4)
        );
        s.put_totp(
            "did:kith:a",
            &TotpRecord {
                locked_until: 99,
                ..rec
            },
        )
        .unwrap();
        assert_eq!(s.totp("did:kith:a").unwrap().unwrap().locked_until, 99);

        let a = s.cosigner_or_create("did:kith:a").unwrap();
        assert_eq!(
            s.cosigner_or_create("did:kith:a").unwrap().id,
            a.id,
            "created once"
        );
        assert_eq!(s.cosigner("did:kith:a").unwrap().unwrap().id, a.id);
        assert!(s.cosigner("did:kith:b").unwrap().is_none());
    }

    #[test]
    fn grants_group_by_client() {
        let s = store();
        s.grant("did:kith:a", "app", ["openid", "email"]).unwrap();
        s.grant("did:kith:a", "app", ["openid", "groups"]).unwrap();
        s.grant("did:kith:a", "other", ["openid"]).unwrap();
        assert_eq!(
            s.granted_scopes("did:kith:a", "app").unwrap(),
            BTreeSet::from(["email".to_string(), "groups".into(), "openid".into()])
        );
        let all = s.grants_of("did:kith:a").unwrap();
        assert_eq!(
            all.iter()
                .map(|g| (g.0.as_str(), g.1.len()))
                .collect::<Vec<_>>(),
            vec![("app", 3), ("other", 1)]
        );
        assert_eq!(s.revoke_grant("did:kith:a", "app").unwrap(), 3);
        assert!(s.granted_scopes("did:kith:a", "app").unwrap().is_empty());
        assert_eq!(s.grants_of("did:kith:b").unwrap(), vec![]);
    }
}
