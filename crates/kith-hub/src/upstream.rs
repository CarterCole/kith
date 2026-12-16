//! Upstream OpenID Connect providers as login factors: "Sign in with Telegram"
//! (<https://core.telegram.org/bots/telegram-login>), and any other provider that
//! speaks authorization code + PKCE.
//!
//! * The hub is the relying party. It runs the code flow with **PKCE (S256)**,
//!   `state` and `nonce`, exchanges the code server-side and verifies the ID token
//!   against the provider's JWKS (`RS256`, `ES256`, `EdDSA`, `ES256K`).
//! * The verified `(iss, sub)` becomes the alias `{iss}#{sub}`. It signs in the
//!   identity whose KEL carries a matching `alias_link`: the identity said, with its
//!   manage policy, that this upstream account may log in as it.
//! * Only the hub can check the evidence, so a federated login is **AAL1** (`amr:
//!   fed`). It never signs anything; TOTP can be added for step-up.
//! * The session ends when the alias is unlinked, the way a device session ends when
//!   the device is revoked.
//! * A provider supplies **attributes** only when its entry lists them. The hub then
//!   reads the ID token and the UserInfo endpoint, and keeps just the listed claims.
//! * With the `linked_account` scope, the client also gets a hub-signed **account
//!   attestation** naming the account that signed in (spec 7.8.1). The alias list in a
//!   KEL is self-asserted, so it never produces one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::Json;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use kith_core::jws;
use kith_core::keys::PublicKey;
use kith_core::session::LEEWAY;
use kith_core::token::AccountAttestation;
use kith_core::util::{b64u, b64u_decode, now, random_id, sha256};

use crate::oidc::{cookie, dec, enc, with_params};
use crate::telemetry::SendTraced;
use crate::{pages, ApiError, ApiResult, Authn, Factor, Hub, TOKEN_TTL};

pub const STATE_COOKIE: &str = "kith_upstream";
pub const PENDING_TTL: i64 = 600;
const JWKS_TTL: i64 = 3600;
const JWKS_MIN_REFETCH: i64 = 60;
/// Attributes the KEL and the login decide, or that only a Discord server check
/// sets. No provider may assert them through its `attributes` map.
const RESERVED_ATTRIBUTES: [&str; 6] = ["aliases", "aal", "work", "email_verified", DISCORD_MEMBER, DISCORD_ROLES];
/// Whether the account is in the configured Discord server, and its roles there.
pub const DISCORD_MEMBER: &str = "discord_member";
pub const DISCORD_ROLES: &str = "discord_roles";
const DISCORD_API: &str = "https://discord.com/api/v10";
const FACEBOOK_GRAPH_VERSION: &str = "v25.0";

fn default_scope() -> String {
    "openid".into()
}

/// How the hub presents the authorization code to the token endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRequest {
    /// `POST` a form, with HTTP Basic when there is a `client_secret`.
    #[default]
    Post,
    /// `GET` with the parameters in the URL, as Facebook documents. PKCE is the proof,
    /// so `client_secret` is never sent, which keeps it out of URLs and logs.
    Get,
}

fn is_post(t: &TokenRequest) -> bool {
    *t == TokenRequest::Post
}

/// How the provider proves who signed in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// A signed ID token, checked against the provider's JWKS.
    #[default]
    Oidc,
    /// Plain OAuth 2.0 (Discord, GitHub): no ID token. The hub trusts the profile the
    /// UserInfo endpoint returns over TLS for the access token it was just given.
    Oauth2,
}

fn is_oidc(p: &Protocol) -> bool {
    *p == Protocol::Oidc
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A Discord server whose membership and roles become attributes: `discord_member`
/// (true or false) and `discord_roles` (role names, or ids for roles not named here).
/// Needs the `guilds.members.read` scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscordGuild {
    /// The server ("guild") id.
    pub id: String,
    /// Role ids to the names apps see, e.g. `{"123…": "mod"}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, String>,
    /// Discord's API base, for a stand-in (default `https://discord.com/api/v10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
}

impl DiscordGuild {
    fn member_url(&self) -> String {
        format!("{}/users/@me/guilds/{}/member", self.api.as_deref().unwrap_or(DISCORD_API), self.id)
    }
}

/// An upstream OpenID Connect provider the hub accepts logins from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upstream {
    /// Path segment in `/oauth/upstream/{id}/…`, e.g. `telegram`.
    pub id: String,
    /// Shown on the login button (default: the id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Expected `iss` of ID tokens, e.g. `https://oauth.telegram.org`.
    pub issuer: String,
    /// For Telegram: the Client ID @BotFather shows under Login Widget.
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Endpoints; any left out come from `{issuer}/.well-known/openid-configuration`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    /// Claims this provider is trusted to assert, and the attribute each becomes:
    /// `{"name": "name", "phone_number": "phone"}`. Empty (the default) means the
    /// provider only proves who signed in, and UserInfo is never called.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_post")]
    pub token_request: TokenRequest,
    #[serde(default, skip_serializing_if = "is_oidc")]
    pub protocol: Protocol,
    /// The UserInfo member that names the account, for `oauth2` (Discord: `id`).
    /// Default `sub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord_guild: Option<DiscordGuild>,
    /// Keep the attributes last verified for an account linked to an identity, and add
    /// them to that identity's tokens however it signs in, until it is unlinked or the
    /// account signs in again (spec §7.8.1). Otherwise they come only with a login
    /// through this provider.
    #[serde(default, skip_serializing_if = "is_false")]
    pub remember: bool,
}

fn secure_url(u: &str) -> bool {
    u.starts_with("https://")
        || ["http://localhost", "http://127.0.0.1", "http://[::1]"]
            .iter()
            .any(|p| u.starts_with(p))
}

impl Upstream {
    /// Telegram Login with the endpoints from its discovery document.
    pub fn telegram(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Upstream {
            id: "telegram".into(),
            name: Some("Telegram".into()),
            issuer: "https://oauth.telegram.org".into(),
            client_id: client_id.into(),
            client_secret: Some(client_secret.into()),
            scope: default_scope(),
            authorization_endpoint: Some("https://oauth.telegram.org/auth".into()),
            token_endpoint: Some("https://oauth.telegram.org/token".into()),
            jwks_uri: Some("https://oauth.telegram.org/.well-known/jwks.json".into()),
            userinfo_endpoint: None,
            attributes: BTreeMap::new(),
            token_request: TokenRequest::Post,
            protocol: Protocol::Oidc,
            subject_claim: None,
            discord_guild: None,
            remember: false,
        }
    }

    /// Facebook's OIDC code flow with PKCE. Its discovery document doesn't list the
    /// code flow or a token endpoint, so the endpoints are spelled out. `sub` is per
    /// app: it identifies the account to this hub, not a public profile.
    pub fn facebook(app_id: impl Into<String>) -> Self {
        Upstream {
            id: "facebook".into(),
            name: Some("Facebook".into()),
            issuer: "https://www.facebook.com".into(),
            client_id: app_id.into(),
            client_secret: None,
            scope: default_scope(),
            authorization_endpoint: Some(format!(
                "https://www.facebook.com/{FACEBOOK_GRAPH_VERSION}/dialog/oauth"
            )),
            token_endpoint: Some(format!(
                "https://graph.facebook.com/{FACEBOOK_GRAPH_VERSION}/oauth/access_token"
            )),
            jwks_uri: Some("https://www.facebook.com/.well-known/oauth/openid/jwks/".into()),
            userinfo_endpoint: None,
            attributes: BTreeMap::new(),
            token_request: TokenRequest::Get,
            protocol: Protocol::Oidc,
            subject_claim: None,
            discord_guild: None,
            remember: false,
        }
    }

    /// Discord's OAuth 2.0 code flow, which has no ID token: the account is the `id`
    /// from `/users/@me`. With `guild`, the hub also reads the account's membership
    /// and roles in that server. Linked accounts are remembered, so a passkey sign-in
    /// carries the Discord attributes too.
    pub fn discord(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        guild: Option<&str>,
    ) -> Self {
        let mut scope = "identify".to_string();
        if guild.is_some() {
            scope.push_str(" guilds.members.read");
        }
        Upstream {
            id: "discord".into(),
            name: Some("Discord".into()),
            issuer: "https://discord.com".into(),
            client_id: client_id.into(),
            client_secret: Some(client_secret.into()),
            scope,
            authorization_endpoint: Some("https://discord.com/oauth2/authorize".into()),
            token_endpoint: Some(format!("{DISCORD_API}/oauth2/token")),
            jwks_uri: None,
            userinfo_endpoint: Some(format!("{DISCORD_API}/users/@me")),
            attributes: [("id", "discord_id"), ("username", "discord_username"), ("global_name", "discord_name")]
                .into_iter()
                .map(|(c, a)| (c.to_string(), a.to_string()))
                .collect(),
            token_request: TokenRequest::Post,
            protocol: Protocol::Oauth2,
            subject_claim: Some("id".into()),
            discord_guild: guild.map(|id| DiscordGuild { id: id.into(), roles: BTreeMap::new(), api: None }),
            remember: true,
        }
    }

    fn subject_claim(&self) -> &str {
        self.subject_claim.as_deref().unwrap_or("sub")
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            anyhow::bail!(
                "upstream id {:?} must be lowercase letters, digits and '-'",
                self.id
            );
        }
        if self.issuer.ends_with('/') || self.issuer.contains(['#', '?']) {
            anyhow::bail!(
                "upstream {}: issuer must have no trailing slash, query or fragment",
                self.id
            );
        }
        let urls = [
            Some(&self.issuer),
            self.authorization_endpoint.as_ref(),
            self.token_endpoint.as_ref(),
            self.jwks_uri.as_ref(),
            self.userinfo_endpoint.as_ref(),
        ];
        for u in urls.into_iter().flatten() {
            if !secure_url(u) {
                anyhow::bail!("upstream {}: {u} must be https or loopback http", self.id);
            }
        }
        if self.token_request == TokenRequest::Get && self.client_secret.is_some() {
            anyhow::bail!(
                "upstream {}: token_request get would put client_secret in a URL; leave it out",
                self.id
            );
        }
        match self.protocol {
            Protocol::Oidc if !self.scope.split_whitespace().any(|s| s == "openid") => {
                anyhow::bail!("upstream {}: scope must include openid", self.id);
            }
            Protocol::Oauth2 => {
                if self.authorization_endpoint.is_none()
                    || self.token_endpoint.is_none()
                    || self.userinfo_endpoint.is_none()
                {
                    anyhow::bail!(
                        "upstream {}: oauth2 needs authorization_endpoint, token_endpoint and userinfo_endpoint",
                        self.id
                    );
                }
                if self.token_request == TokenRequest::Get {
                    anyhow::bail!("upstream {}: oauth2 posts the code", self.id);
                }
            }
            _ => {}
        }
        if let Some(g) = &self.discord_guild {
            if g.id.is_empty() || !g.id.bytes().all(|b| b.is_ascii_digit()) {
                anyhow::bail!("upstream {}: discord_guild id must be digits", self.id);
            }
            if !self.scope.split_whitespace().any(|s| s == "guilds.members.read") {
                anyhow::bail!("upstream {}: discord_guild needs the guilds.members.read scope", self.id);
            }
            if g.api.as_deref().is_some_and(|u| !secure_url(u)) {
                anyhow::bail!("upstream {}: discord_guild api must be https or loopback http", self.id);
            }
        }
        for (claim, attr) in &self.attributes {
            if claim.is_empty() || attr.is_empty() || RESERVED_ATTRIBUTES.contains(&attr.as_str()) {
                anyhow::bail!(
                    "upstream {}: claim {claim:?} cannot become attribute {attr:?}",
                    self.id
                );
            }
        }
        Ok(())
    }

    /// The attributes this provider may assert, out of `claims` (the ID token's,
    /// with UserInfo's filling gaps). Only plain values are kept.
    ///
    /// `email` needs `email_verified: true`, because group rules often match on
    /// the address. `phone_number` is dropped when the provider says it is
    /// unverified.
    pub fn attributes_from(&self, claims: &Value) -> Map<String, Value> {
        let mut out = Map::new();
        for (claim, attr) in &self.attributes {
            let unverified = match claim.as_str() {
                "email" => claims["email_verified"] != true,
                "phone_number" => claims["phone_number_verified"] == false,
                _ => false,
            };
            match &claims[claim] {
                v @ (Value::String(_) | Value::Number(_) | Value::Bool(_)) if !unverified => {
                    out.insert(attr.clone(), v.clone());
                }
                _ => {}
            }
        }
        // Set by the hub's own server check, never by a claim map (see RESERVED_ATTRIBUTES).
        if self.discord_guild.is_some() {
            for k in [DISCORD_MEMBER, DISCORD_ROLES] {
                if let Some(v @ (Value::Bool(_) | Value::Array(_))) = claims.get(k) {
                    out.insert(k.into(), v.clone());
                }
            }
        }
        out
    }

    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.id.clone())
    }

    /// The alias an identity links to let this upstream account sign in (spec §5.1).
    pub fn alias(&self, sub: &str) -> String {
        format!("{}#{}", self.issuer, enc(sub))
    }
}

#[derive(Debug, Clone)]
struct Meta {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
}

struct Pending {
    provider: String,
    request_id: String,
    verifier: String,
    nonce: String,
    did: Option<String>,
    /// Set when the account page started this trip: link the account to this
    /// identity instead of signing in.
    link: Option<String>,
    created: i64,
}

/// Seconds a verified provider account may take to create its identity.
pub const TICKET_TTL: i64 = 900;
pub const TICKET_COOKIE: &str = "kith_ticket";
const MAX_TICKETS: usize = 1000;

/// A provider account that signed in but has no identity yet, and may make one
/// (spec §7.11). Held in memory; the browser that came back from the provider holds
/// the matching cookie.
#[derive(Debug, Clone)]
pub(crate) struct Ticket {
    pub provider: String,
    pub name: String,
    pub alias: String,
    pub request_id: String,
    /// What the provider asserted, already filtered ([`Upstream::attributes_from`]).
    pub attrs: Map<String, Value>,
    pub created: i64,
}

#[derive(Default)]
pub struct UpstreamState {
    tickets: HashMap<String, Ticket>,
    pending: HashMap<String, Pending>,
    meta: HashMap<String, Meta>,
    jwks: HashMap<String, (i64, Value)>,
}

/// A verified upstream login waiting for step-up on the login page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Federated {
    pub did: String,
    pub provider: String,
    pub alias: String,
    /// What the provider asserted, already filtered ([`Upstream::attributes_from`]).
    pub attrs: Map<String, Value>,
    /// Known only to the browser that came back from the provider.
    pub token: String,
}

fn claim_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Verify an upstream ID token (OIDC Core §3.1.3.7) and return its claims.
///
/// A missing `nonce` is tolerated: the token came straight from the token endpoint
/// over TLS in exchange for a PKCE-bound code, so it cannot have been injected. A
/// `nonce` that is present must match.
pub fn verify_id_token(
    p: &Upstream,
    jwks: &Value,
    token: &str,
    nonce: &str,
    t: i64,
) -> ApiResult<Value> {
    let bad = |m: &str| ApiError::unauthorized(format!("{} ID token: {m}", p.display_name()));
    let tok = jws::decode(token).map_err(|e| bad(&e.to_string()))?;
    let alg = tok.header["alg"].as_str().unwrap_or_default();
    let key =
        find_key(jwks, &tok.header).ok_or_else(|| bad("no matching key in the provider's JWKS"))?;
    match alg {
        "RS256" => {
            let part = |k: &str| {
                key[k]
                    .as_str()
                    .and_then(|s| b64u_decode(s).ok())
                    .map(|b| BigUint::from_bytes_be(&b))
            };
            let (n, e) = part("n")
                .zip(part("e"))
                .ok_or_else(|| bad("malformed RSA key"))?;
            let vk = VerifyingKey::<Sha256>::new(
                RsaPublicKey::new(n, e).map_err(|e| bad(&e.to_string()))?,
            );
            let sig = Signature::try_from(tok.signature.as_slice())
                .map_err(|_| bad("malformed signature"))?;
            vk.verify(tok.signing_input.as_bytes(), &sig)
                .map_err(|_| bad("bad signature"))?;
        }
        "ES256" | "EdDSA" | "ES256K" => {
            let pk = PublicKey::from_jwk(key).map_err(|e| bad(&e.to_string()))?;
            jws::verify(&tok, &pk).map_err(|_| bad("bad signature"))?;
        }
        other => return Err(bad(&format!("unsupported alg {other:?}"))),
    }
    let c = tok.claims;
    if c["iss"] != p.issuer.as_str() {
        return Err(bad("wrong issuer"));
    }
    let aud_ok = match &c["aud"] {
        Value::Array(a) => a
            .iter()
            .any(|v| claim_str(v).as_deref() == Some(&p.client_id)),
        v => claim_str(v).as_deref() == Some(&p.client_id),
    };
    if !aud_ok {
        return Err(bad("not issued to this hub"));
    }
    if c["exp"].as_i64().is_none_or(|exp| exp + LEEWAY < t) {
        return Err(bad("expired"));
    }
    if c["iat"].as_i64().is_some_and(|iat| iat - LEEWAY > t) {
        return Err(bad("issued in the future"));
    }
    if !c["nonce"].is_null() && c["nonce"] != nonce {
        return Err(bad("nonce mismatch"));
    }
    if claim_str(&c["sub"]).is_none() {
        return Err(bad("no subject"));
    }
    Ok(c)
}

/// The JWK for a token header: by `kid`, else the only key of the right algorithm.
fn find_key<'a>(jwks: &'a Value, header: &Value) -> Option<&'a Value> {
    let alg = header["alg"].as_str()?;
    let fits = |k: &&Value| {
        let kty_ok = match alg {
            "RS256" => k["kty"] == "RSA",
            "ES256" => k["crv"] == "P-256",
            "ES256K" => k["crv"] == "secp256k1",
            "EdDSA" => k["crv"] == "Ed25519",
            _ => false,
        };
        kty_ok && (k["alg"].is_null() || k["alg"] == alg) && k["use"] != "enc"
    };
    let keys = jwks["keys"].as_array()?;
    match header["kid"].as_str() {
        Some(kid) => keys.iter().filter(fits).find(|k| k["kid"] == kid),
        None => {
            let mut fit = keys.iter().filter(fits);
            fit.next().filter(|_| fit.next().is_none())
        }
    }
}

impl Hub {
    pub fn upstream(&self, id: &str) -> Option<&Upstream> {
        self.cfg.upstreams.iter().find(|u| u.id == id)
    }

    fn new_ticket(&self, t: Ticket) -> Option<String> {
        let mut u = self.upstream.lock().unwrap();
        u.tickets.retain(|_, x| x.created + TICKET_TTL > now());
        if u.tickets.len() >= MAX_TICKETS {
            return None;
        }
        let id = random_id();
        u.tickets.insert(id.clone(), t);
        Some(id)
    }

    /// The provider's name, for the sign-up page; the ticket stays.
    pub(crate) fn ticket_name(&self, id: &str) -> Option<String> {
        let u = self.upstream.lock().unwrap();
        u.tickets
            .get(id)
            .filter(|t| t.created + TICKET_TTL > now())
            .map(|t| t.name.clone())
    }

    pub(crate) fn take_ticket(&self, id: &str) -> Option<Ticket> {
        let t = self.upstream.lock().unwrap().tickets.remove(id)?;
        (t.created + TICKET_TTL > now()).then_some(t)
    }

    /// The attestation for a login that came through a provider this hub still trusts
    /// (spec 7.8.1). `None` for any other login, whatever aliases the KEL lists.
    pub(crate) fn account_attestation(
        &self,
        client_id: &str,
        sub: &str,
        a: &Authn,
    ) -> ApiResult<Option<String>> {
        let Some(alias) = &a.alias else {
            return Ok(None);
        };
        let Some((issuer, account)) = alias.split_once('#') else {
            return Ok(None);
        };
        let Some(p) = self.cfg.upstreams.iter().find(|u| u.issuer == issuer) else {
            return Ok(None);
        };
        let iat = now();
        let claims = AccountAttestation {
            iss: self.cfg.issuer.clone(),
            sub: sub.into(),
            aud: client_id.into(),
            iat,
            exp: iat + TOKEN_TTL,
            jti: random_id(),
            provider: p.id.clone(),
            provider_iss: p.issuer.clone(),
            account: dec(account),
            verified_at: a.auth_time,
        };
        Ok(Some(self.signer.issue_attestation(&claims)?))
    }

    fn upstream_callback(&self, p: &Upstream) -> String {
        format!("{}/oauth/upstream/{}/callback", self.cfg.issuer, p.id)
    }

    async fn fetch_json(&self, url: &str) -> anyhow::Result<Value> {
        Ok(self
            .http
            .get(url)
            .send_traced()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn upstream_meta(&self, p: &Upstream) -> anyhow::Result<Meta> {
        if let Some(m) = self.upstream.lock().unwrap().meta.get(&p.id) {
            return Ok(m.clone());
        }
        let configured = (
            p.authorization_endpoint.clone(),
            p.token_endpoint.clone(),
            p.jwks_uri.clone(),
        );
        if p.protocol == Protocol::Oauth2 {
            // validate() made sure all three are set; there is no discovery to ask.
            let meta = Meta {
                authorization_endpoint: p.authorization_endpoint.clone().unwrap_or_default(),
                token_endpoint: p.token_endpoint.clone().unwrap_or_default(),
                jwks_uri: String::new(),
                userinfo_endpoint: p.userinfo_endpoint.clone(),
            };
            self.upstream.lock().unwrap().meta.insert(p.id.clone(), meta.clone());
            return Ok(meta);
        }
        // UserInfo is only looked up when the provider is trusted for attributes.
        let wants_userinfo = !p.attributes.is_empty() && p.userinfo_endpoint.is_none();
        let meta = match configured {
            (Some(authorization_endpoint), Some(token_endpoint), Some(jwks_uri))
                if !wants_userinfo =>
            {
                Meta {
                    authorization_endpoint,
                    token_endpoint,
                    jwks_uri,
                    userinfo_endpoint: p.userinfo_endpoint.clone(),
                }
            }
            (a, t, j) => {
                let d = self
                    .fetch_json(&format!("{}/.well-known/openid-configuration", p.issuer))
                    .await?;
                if d["issuer"] != p.issuer.as_str() {
                    anyhow::bail!("discovery document is for another issuer");
                }
                let pick = |have: Option<String>, k: &str| -> anyhow::Result<String> {
                    let u = have
                        .or_else(|| d[k].as_str().map(String::from))
                        .ok_or_else(|| anyhow::anyhow!("discovery document has no {k}"))?;
                    if !secure_url(&u) {
                        anyhow::bail!("{k} must be https");
                    }
                    Ok(u)
                };
                Meta {
                    authorization_endpoint: pick(a, "authorization_endpoint")?,
                    token_endpoint: pick(t, "token_endpoint")?,
                    jwks_uri: pick(j, "jwks_uri")?,
                    // Optional in discovery (OIDC Discovery §3).
                    userinfo_endpoint: if p.attributes.is_empty() {
                        None
                    } else {
                        pick(p.userinfo_endpoint.clone(), "userinfo_endpoint").ok()
                    },
                }
            }
        };
        self.upstream
            .lock()
            .unwrap()
            .meta
            .insert(p.id.clone(), meta.clone());
        Ok(meta)
    }

    /// The provider's JWKS, cached. `kid` forces a refetch when the cached set lacks
    /// it (key rotation), at most once a minute.
    async fn upstream_jwks(
        &self,
        p: &Upstream,
        meta: &Meta,
        header: &Value,
    ) -> anyhow::Result<Value> {
        let t = now();
        let cached = self.upstream.lock().unwrap().jwks.get(&p.id).cloned();
        if let Some((at, jwks)) = cached {
            let stale = at + JWKS_TTL < t
                || (find_key(&jwks, header).is_none() && at + JWKS_MIN_REFETCH < t);
            if !stale {
                return Ok(jwks);
            }
        }
        let jwks = self.fetch_json(&meta.jwks_uri).await?;
        self.upstream
            .lock()
            .unwrap()
            .jwks
            .insert(p.id.clone(), (t, jwks.clone()));
        Ok(jwks)
    }

    async fn upstream_exchange(
        &self,
        p: &Upstream,
        meta: &Meta,
        code: &str,
        pending: &Pending,
    ) -> ApiResult<Value> {
        let callback = self.upstream_callback(p);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", callback.as_str()),
            ("client_id", p.client_id.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ];
        // Basic for confidential clients (what Telegram documents); public ones rely on PKCE.
        let req = match p.token_request {
            TokenRequest::Get => self.http.get(with_params(
                &meta.token_endpoint,
                &form.map(|(k, v)| (k, Some(v))),
            )),
            TokenRequest::Post => {
                let body = form
                    .iter()
                    .map(|(k, v)| format!("{k}={}", enc(v)))
                    .collect::<Vec<_>>()
                    .join("&");
                let req = self
                    .http
                    .post(&meta.token_endpoint)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(body);
                match &p.client_secret {
                    Some(secret) => req.basic_auth(&p.client_id, Some(secret)),
                    None => req,
                }
            }
        };
        let unavailable =
            |e: String| ApiError(StatusCode::BAD_GATEWAY, "upstream_error".into(), e, None);
        let resp = req.send_traced().await.map_err(|e| unavailable(e.to_string()))?;
        let status = resp.status();
        let v: Value = resp.json().await.map_err(|e| unavailable(e.to_string()))?;
        if !status.is_success() {
            return Err(unavailable(format!(
                "token endpoint refused the code: {}",
                v["error"].as_str().unwrap_or(status.as_str())
            )));
        }
        if p.protocol == Protocol::Oauth2 {
            return self.oauth2_profile(p, meta, &v).await;
        }
        let token = v["id_token"]
            .as_str()
            .ok_or_else(|| unavailable("token response has no id_token".into()))?;
        let header = jws::decode(token).map_err(ApiError::unauthorized)?.header;
        let jwks = self
            .upstream_jwks(p, meta, &header)
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        let mut claims = verify_id_token(p, &jwks, token, &pending.nonce, now())?;
        if let (Some(endpoint), Some(access_token)) =
            (&meta.userinfo_endpoint, v["access_token"].as_str())
        {
            match self.upstream_userinfo(endpoint, access_token).await {
                // OIDC Core §5.3.2: an answer about another subject must not be used.
                Ok(info) if claim_str(&info["sub"]) != claim_str(&claims["sub"]) => {
                    return Err(ApiError::unauthorized(format!(
                        "{} UserInfo is about another account",
                        p.display_name()
                    )));
                }
                Ok(Value::Object(info)) => {
                    // The signed ID token wins; UserInfo only adds what it lacks.
                    let have = claims
                        .as_object_mut()
                        .expect("verified claims are an object");
                    for (k, val) in info {
                        have.entry(k).or_insert(val);
                    }
                }
                Ok(_) => {}
                // The login stands on the ID token; it just carries fewer attributes.
                Err(e) => {
                    eprintln!(
                        "upstream {}: UserInfo failed, continuing without it: {e}",
                        p.id
                    );
                    tracing::warn!(
                        exception.message = %format_args!("{e:#}"),
                        exception.stacktrace = %format_args!("{e:?}"),
                        upstream = %p.id,
                        "upstream UserInfo failed, continuing without it"
                    );
                }
            }
        }
        Ok(claims)
    }

    /// Plain OAuth 2.0: the account is whoever UserInfo says the fresh access token
    /// belongs to. It came from the token endpoint over TLS for a PKCE-bound code, so
    /// it is this browser's. Its subject is copied to `sub`.
    async fn oauth2_profile(&self, p: &Upstream, meta: &Meta, token: &Value) -> ApiResult<Value> {
        let unavailable =
            |e: String| ApiError(StatusCode::BAD_GATEWAY, "upstream_error".into(), e, None);
        let access_token = token["access_token"]
            .as_str()
            .ok_or_else(|| unavailable("token response has no access_token".into()))?;
        let endpoint = meta.userinfo_endpoint.as_deref().unwrap_or_default();
        let mut info = self
            .upstream_userinfo(endpoint, access_token)
            .await
            .map_err(|e| unavailable(format!("could not read the account: {e}")))?;
        let Some(obj) = info.as_object_mut() else {
            return Err(unavailable("the account profile is not an object".into()));
        };
        let sub = claim_str(obj.get(p.subject_claim()).unwrap_or(&Value::Null))
            .ok_or_else(|| ApiError::unauthorized(format!("{} profile has no account id", p.display_name())))?;
        obj.insert("sub".into(), Value::String(sub));
        // Only the server check below may set these.
        obj.remove(DISCORD_MEMBER);
        obj.remove(DISCORD_ROLES);
        if let Some(g) = &p.discord_guild {
            match self.discord_member(g, access_token).await {
                Ok(Some((member, roles))) => {
                    obj.insert(DISCORD_MEMBER.into(), Value::Bool(member));
                    obj.insert(DISCORD_ROLES.into(), json!(roles));
                }
                Ok(None) => {}
                // The login stands; the token just says nothing about the server.
                Err(e) => tracing::warn!(upstream = %p.id, exception.message = %format_args!("{e:#}"), "Discord server check failed"),
            }
        }
        Ok(info)
    }

    /// Whether the token's account is in the server, and its roles there (named
    /// where the config names them). `Ok(None)` when Discord would not say.
    async fn discord_member(
        &self,
        g: &DiscordGuild,
        access_token: &str,
    ) -> anyhow::Result<Option<(bool, Vec<String>)>> {
        let r = self
            .http
            .get(g.member_url())
            .bearer_auth(access_token)
            .send_traced()
            .await?;
        // 404 is "Unknown Guild": Discord's answer when the account is not a member.
        if r.status() == StatusCode::NOT_FOUND {
            return Ok(Some((false, vec![])));
        }
        if !r.status().is_success() {
            anyhow::bail!("server member lookup answered {}", r.status());
        }
        let m: Value = r.json().await?;
        let roles = m["roles"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|r| r.as_str())
                    .map(|id| g.roles.get(id).cloned().unwrap_or_else(|| id.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some((true, roles)))
    }

    async fn upstream_userinfo(&self, endpoint: &str, access_token: &str) -> anyhow::Result<Value> {
        Ok(self
            .http
            .get(endpoint)
            .bearer_auth(access_token)
            .send_traced()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    /// The identity an upstream account signs in: the one whose KEL links `alias`.
    /// Anyone can link any alias, so when several identities do, the browser has to
    /// say which one it means.
    fn identity_for_alias(&self, alias: &str, hint: Option<&str>) -> Result<String, &'static str> {
        let mut linked: Vec<String> = self
            .kel_dids()
            .into_iter()
            .filter(|d| self.resolve_aliases(d).is_some_and(|a| a.contains(alias)))
            .collect();
        // Accounts linked at sign-up are kept by the hub, not in the identity's log.
        if let Ok(Some(d)) = self.store.provider_link(alias) {
            if !linked.contains(&d) {
                linked.push(d);
            }
        }
        match hint {
            Some(did) if linked.iter().any(|d| d == did) => Ok(did.to_string()),
            Some(_) => Err("not_linked"),
            None if linked.len() == 1 => Ok(linked.remove(0)),
            None if linked.is_empty() => Err("not_linked"),
            None => Err("ambiguous"),
        }
    }

    fn resolve_aliases(&self, did: &str) -> Option<std::collections::BTreeSet<String>> {
        use kith_core::session::KelResolver;
        self.resolve(did).ok().map(|st| st.aliases)
    }
}

pub(crate) fn ticket_cookie(h: &Hub, value: &str, max_age: i64) -> HeaderValue {
    let secure = if h.cfg.issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{TICKET_COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .expect("cookie")
}

fn state_cookie(h: &Hub, value: &str, max_age: i64) -> HeaderValue {
    let secure = if h.cfg.issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!("{STATE_COOKIE}={value}; Path=/oauth/upstream; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")).expect("cookie")
}

/// `GET /oauth/upstream/{id}/start?request_id=…[&did=…]`: the login page sends the
/// browser here; it leaves for the provider's authorization endpoint.
pub async fn start(
    State(h): State<Arc<Hub>>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(p) = h.upstream(&id).cloned() else {
        return pages::message(
            StatusCode::NOT_FOUND,
            "Unknown sign-in method",
            "This hub doesn't accept that sign-in method.",
        );
    };
    let request_id = q.get("request_id").cloned().unwrap_or_default();
    if h.store.request(&request_id).ok().flatten().is_none() {
        return pages::message(
            StatusCode::BAD_REQUEST,
            "Sign-in expired",
            "This sign-in request expired. Go back to the app and try again.",
        );
    }
    let meta = match h.upstream_meta(&p).await {
        Ok(m) => m,
        Err(e) => {
            return pages::message(
                StatusCode::BAD_GATEWAY,
                "Sign-in unavailable",
                &format!("{} can't be reached right now ({e}).", p.display_name()),
            )
        }
    };
    let did = q.get("did").cloned().filter(|d| !d.is_empty());
    to_provider(&h, &p, &meta, request_id, did, None)
}

/// Send the browser to the provider, remembering what to do when it comes back.
fn to_provider(
    h: &Hub,
    p: &Upstream,
    meta: &Meta,
    request_id: String,
    did: Option<String>,
    link: Option<String>,
) -> Response {
    let (state, nonce) = (random_id(), random_id());
    let verifier = format!("{}{}", random_id(), random_id());
    let challenge = b64u(sha256(verifier.as_bytes()));
    let oidc = p.protocol == Protocol::Oidc;
    let url = with_params(
        &meta.authorization_endpoint,
        &[
            ("response_type", Some("code")),
            ("client_id", Some(&p.client_id)),
            ("redirect_uri", Some(&h.upstream_callback(p))),
            ("scope", Some(&p.scope)),
            ("state", Some(&state)),
            ("nonce", oidc.then_some(nonce.as_str())),
            ("code_challenge", Some(&challenge)),
            ("code_challenge_method", Some("S256")),
            // Discord asks again each time instead of passing straight through.
            ("prompt", (!oidc && link.is_some()).then_some("consent")),
        ],
    );
    {
        let mut u = h.upstream.lock().unwrap();
        let t = now();
        u.pending.retain(|_, x| x.created + PENDING_TTL > t);
        u.pending.insert(
            state.clone(),
            Pending {
                provider: p.id.clone(),
                request_id,
                verifier,
                nonce,
                did,
                link,
                created: t,
            },
        );
    }
    let mut r = Redirect::to(&url).into_response();
    r.headers_mut()
        .insert(header::SET_COOKIE, state_cookie(h, &state, PENDING_TTL));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /oauth/upstream/{id}/callback?code=…&state=…`: the provider sends the
/// browser back here.
pub async fn callback(
    State(h): State<Arc<Hub>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut r = finish(&h, &id, &headers, &q).await;
    r.headers_mut()
        .append(header::SET_COOKIE, state_cookie(&h, "", 0));
    r
}

async fn finish(
    h: &Arc<Hub>,
    id: &str,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
) -> Response {
    let expired = || {
        pages::message(
            StatusCode::BAD_REQUEST,
            "Sign-in expired",
            "This sign-in request expired or was already used. Go back to the app and try again.",
        )
    };
    let Some(p) = h.upstream(id).cloned() else {
        return pages::message(
            StatusCode::NOT_FOUND,
            "Unknown sign-in method",
            "This hub doesn't accept that sign-in method.",
        );
    };
    let name = p.display_name();
    // `state` must be one this hub issued, for this provider, to this browser.
    let state = q.get("state").cloned().unwrap_or_default();
    let Some(pending) = h.upstream.lock().unwrap().pending.remove(&state) else {
        return expired();
    };
    if pending.provider != p.id
        || pending.created + PENDING_TTL < now()
        || cookie(headers, STATE_COOKIE).as_deref() != Some(state.as_str())
    {
        return expired();
    }
    if q.contains_key("error") {
        return pages::message(
            StatusCode::UNAUTHORIZED,
            "Sign-in cancelled",
            &format!("{name} did not sign you in. Go back to the app and try again."),
        );
    }
    let Some(code) = q.get("code") else {
        return expired();
    };
    if let Some(did) = pending.link.clone() {
        return link_finish(h, &p, code, &pending, &did).await;
    }
    let Some(ar) = h.store.request(&pending.request_id).ok().flatten() else {
        return expired();
    };
    let meta = match h.upstream_meta(&p).await {
        Ok(m) => m,
        Err(e) => {
            return pages::message(
                StatusCode::BAD_GATEWAY,
                "Sign-in unavailable",
                &format!("{name} can't be reached right now ({e})."),
            )
        }
    };
    let claims = match h.upstream_exchange(&p, &meta, code, &pending).await {
        Ok(c) => c,
        Err(e) => {
            return pages::message(
                e.0,
                "Sign-in failed",
                &format!("{name} sign-in could not be verified: {}", e.2),
            )
        }
    };
    let alias = p.alias(&claim_str(&claims["sub"]).unwrap_or_default());
    let did = match h.identity_for_alias(&alias, pending.did.as_deref()) {
        Ok(d) => d,
        Err("ambiguous") => {
            return pages::message(
                StatusCode::UNAUTHORIZED,
                "Which identity?",
                &format!("More than one Kith identity links this {name} account. Go back, enter your Kith identity under \"Other ways to sign in\", and try again."),
            )
        }
        // A new account: with sign-up open, let it make an identity (a passkey) and link
        // itself. Someone who typed an identity is signing in, not signing up.
        Err(_) if pending.did.is_none() && h.cfg.signup => {
            let ticket = Ticket {
                provider: p.id.clone(),
                name: name.clone(),
                alias,
                request_id: pending.request_id.clone(),
                attrs: p.attributes_from(&claims),
                created: now(),
            };
            return match h.new_ticket(ticket) {
                Some(id) => {
                    let mut r = Redirect::to(&format!("/signup?ticket={id}")).into_response();
                    r.headers_mut().append(header::SET_COOKIE, ticket_cookie(h, &id, TICKET_TTL));
                    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    r
                }
                None => pages::message(StatusCode::SERVICE_UNAVAILABLE, "Busy", "Too many sign-ups are in progress. Try again shortly."),
            };
        }
        Err(_) => {
            return pages::message(
                StatusCode::UNAUTHORIZED,
                "Account not linked",
                &format!("This {name} account isn't linked to a Kith identity yet. Link it once from a device you already use: kith alias link '{alias}'"),
            )
        }
    };
    let factor = Factor::Federated {
        provider: p.id.clone(),
        alias: alias.clone(),
    };
    let attrs = p.attributes_from(&claims);
    if p.remember && h.store.provider_link(&alias).ok().flatten().as_deref() == Some(did.as_str()) {
        let _ = h.store.put_provider_attrs(&alias, &did, &attrs, now());
    }
    let a = match h.authenticate(&did, "", &[factor]) {
        Ok(a) => crate::Authn {
            attrs: attrs.clone(),
            ..a
        },
        Err(e) => return pages::message(e.0, "Sign-in failed", &e.2),
    };
    if a.aal >= ar.min_aal {
        let Some((url, session)) = crate::oidc::complete_login(h, &pending.request_id, ar, a)
        else {
            return expired();
        };
        let mut r = Redirect::to(&url).into_response();
        r.headers_mut().insert(header::SET_COOKIE, session);
        return r;
    }
    // Not strong enough alone: back to the login page to add a one-time code.
    let fed = Federated {
        did,
        provider: p.id.clone(),
        alias,
        attrs,
        token: random_id(),
    };
    crate::oidc::login_page(h, &pending.request_id, &ar, Some((&fed, &name)))
        .unwrap_or_else(expired)
}

/// The end of a trip the account page started: link the provider account the browser
/// signed in as to `did`, then go back to the account page.
async fn link_finish(h: &Arc<Hub>, p: &Upstream, code: &str, pending: &Pending, did: &str) -> Response {
    let name = p.display_name();
    let failed = |status, msg: String| pages::message(status, "Not linked", &msg);
    let meta = match h.upstream_meta(p).await {
        Ok(m) => m,
        Err(e) => return failed(StatusCode::BAD_GATEWAY, format!("{name} can't be reached right now ({e}).")),
    };
    let claims = match h.upstream_exchange(p, &meta, code, pending).await {
        Ok(c) => c,
        Err(e) => return failed(e.0, format!("{name} could not be verified: {}", e.2)),
    };
    let alias = p.alias(&claim_str(&claims["sub"]).unwrap_or_default());
    match h.store.provider_link(&alias) {
        Ok(Some(other)) if other != did => {
            return failed(
                StatusCode::CONFLICT,
                format!("This {name} account is already linked to another Kith identity. Unlink it there first."),
            )
        }
        Ok(_) => {}
        Err(e) => return failed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
    // One account per provider: linking another replaces the one linked before.
    if let Ok(mine) = h.store.provider_links_of(did) {
        let prefix = format!("{}#", p.issuer);
        for old in mine.iter().filter(|a| a.starts_with(&prefix) && **a != alias) {
            let _ = h.store.del_provider_link(old);
        }
    }
    if let Err(e) = h.store.put_provider_link(&alias, did) {
        return failed(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    if p.remember {
        let _ = h.store.put_provider_attrs(&alias, did, &p.attributes_from(&claims), now());
    }
    let mut r = Redirect::to("/whoami").into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /whoami/link/{id}`: the account page's "Link" button. The reply is
/// `{"url"}`, the provider's authorization URL, with the state cookie; the page sends
/// the browser there (a form could not: the page's CSP keeps forms on this origin).
/// The browser comes back to the usual callback, which links the account.
pub async fn link_start(State(h): State<Arc<Hub>>, Path(id): Path<String>, headers: HeaderMap) -> ApiResult<Response> {
    let st = crate::account::device_session(&h, &headers)?;
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(crate::orgreq::issuer_origin(&h.cfg.issuer)) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden".into(), "start linking from your account page".into(), None));
    }
    let p = h.upstream(&id).cloned().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not_found".into(), "this hub doesn't accept that sign-in method".into(), None))?;
    let meta = h.upstream_meta(&p).await.map_err(|e| {
        ApiError(StatusCode::BAD_GATEWAY, "upstream_error".into(), format!("{} can't be reached right now ({e})", p.display_name()), None)
    })?;
    let mut r = to_provider(&h, &p, &meta, String::new(), None, Some(st.did));
    let url = r.headers_mut().remove(header::LOCATION).and_then(|v| v.to_str().ok().map(String::from)).unwrap_or_default();
    let cookie = r.headers_mut().remove(header::SET_COOKIE);
    let mut out = Json(json!({"url": url})).into_response();
    if let Some(c) = cookie {
        out.headers_mut().insert(header::SET_COOKIE, c);
    }
    out.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(out)
}

#[derive(Deserialize)]
pub struct UnlinkReq {
    alias: String,
}

/// `POST /v1/account/unlink {"alias"}`: forget a provider account the hub linked (at
/// sign-up or from the account page). Links in the identity's own log are removed with
/// `kith alias unlink`. Sessions that came through the account end.
pub async fn unlink(State(h): State<Arc<Hub>>, headers: HeaderMap, Json(req): Json<UnlinkReq>) -> ApiResult<Json<Value>> {
    let st = crate::account::device_session(&h, &headers)?;
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(crate::orgreq::issuer_origin(&h.cfg.issuer)) {
        return Err(ApiError(StatusCode::FORBIDDEN, "forbidden".into(), "a change made with the hub session must come from the hub's own pages".into(), None));
    }
    if h.store.provider_link(&req.alias)?.as_deref() != Some(st.did.as_str()) {
        return Err(ApiError::bad("not_linked", "the hub keeps no such link for this identity"));
    }
    h.store.del_provider_link(&req.alias)?;
    Ok(Json(json!({"unlinked": req.alias})))
}

/// Attributes the hub remembers for `did`'s linked accounts at providers that keep
/// them. Where two accounts say the same key, the first alias in order wins.
pub(crate) fn remembered(h: &Hub, did: &str) -> Map<String, Value> {
    let mut out = Map::new();
    for (alias, attrs) in h.store.provider_attrs_of(did).unwrap_or_default() {
        let Some((issuer, _)) = alias.split_once('#') else { continue };
        let keeps = h.cfg.upstreams.iter().any(|u| u.remember && u.issuer == issuer);
        // Still linked here: an unlink drops the attributes with the link.
        if keeps && h.store.provider_link(&alias).ok().flatten().as_deref() == Some(did) {
            for (k, v) in attrs {
                out.entry(k).or_insert(v);
            }
        }
    }
    out
}

/// What the account page shows about providers an identity can link.
pub(crate) fn linkable(h: &Hub, did: &str) -> Value {
    let held = h.store.provider_links_of(did).unwrap_or_default();
    let attrs: HashMap<String, (Map<String, Value>, i64)> = h
        .store
        .provider_attrs_full(did)
        .unwrap_or_default()
        .into_iter()
        .map(|(a, m, t)| (a, (m, t)))
        .collect();
    json!(h
        .cfg
        .upstreams
        .iter()
        .map(|u| {
            let prefix = format!("{}#", u.issuer);
            let alias = held.iter().find(|a| a.starts_with(&prefix));
            let (seen, checked) = alias.and_then(|a| attrs.get(a)).map_or((Map::new(), 0), |(m, t)| (m.clone(), *t));
            json!({"id": u.id, "name": u.display_name(), "alias": alias, "attrs": seen, "checked_at": checked})
        })
        .collect::<Vec<_>>())
}

/// What discovery and the login page say about the configured providers.
pub(crate) fn summary(h: &Hub) -> Value {
    json!(h
        .cfg
        .upstreams
        .iter()
        .map(|u| json!({"id": u.id, "name": u.display_name(), "issuer": u.issuer}))
        .collect::<Vec<_>>())
}
