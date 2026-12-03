//! `kith policy …`, `kith revoke …`, `kith revocations` and `kith anchor …`:
//! policy DAGs, revocations, freshness and timestamps (spec §8).

use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde_json::json;

use kith_core::authz::Bundle;
use kith_core::beacon::{BeaconValue, Verifiers};
use kith_core::dag::{blocks_from_json, blocks_to_json, MemStore};
use kith_core::kel::{next_event, Device, DeviceKind, EventBody, KeyState};
use kith_core::pdag::{self, Query};
use kith_core::revoke::{Entry, Follower, FreshnessPolicy, Heartbeat, Revocation};
use kith_core::util::now;

use super::{bearer, check, confirm, fetch_state, http, print, publish, Home};

#[derive(Subcommand)]
pub enum OrgCmd {
    /// Sign a policy draft made on the hub's org page into this org's log. Run it in the
    /// org's home (`--home`), where one of its manage keys is. The root is rebuilt from
    /// the draft here, and the changes are worked out here, before anything is signed.
    Approve {
        /// The draft's link: https://hub.example/orgs/<name>/drafts/<id>.
        link: String,
        #[arg(long)]
        yes: bool,
    },
    /// Ask this identity's hub to name it as an org (spec §8.6.2). Run it in the org's
    /// home (`--home`): the request is filed signed in as the org, which proves the hub is
    /// talking to it. Someone in the hub's admin role approves or rejects it.
    Register {
        /// The name to ask for: lowercase letters, digits, - and _ (it becomes /orgs/NAME).
        #[arg(long)]
        name: String,
        /// For whoever decides: who the org is, and how to check.
        #[arg(long)]
        note: Option<String>,
    },
    /// This identity's org requests, and where each stands.
    Requests,
    /// Withdraw a pending org request.
    Withdraw { id: String },
    /// The hub's queue of org requests, with what the hub knows about each identity and
    /// its checks. For the hub's admin role (or the admin token); the page is /admin/orgs.
    Queue {
        /// pending, approved, rejected, removed or all.
        #[arg(long, default_value = "pending")]
        state: String,
        /// Use the hub's admin token instead of this identity's sign-in.
        #[arg(long, env = "KITH_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: Option<String>,
    },
    /// Approve an org request: the hub names the org.
    Authorize {
        id: String,
        #[arg(long, env = "KITH_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: Option<String>,
    },
    /// Reject an org request. The org reads the reason.
    Reject {
        id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, env = "KITH_ADMIN_TOKEN", hide_env_values = true)]
        admin_token: Option<String>,
    },
}

/// `kith org …`.
pub fn org(home: &mut Home, cmd: OrgCmd) -> Result<()> {
    let hub = home.hub()?;
    // The operator's commands take the admin token, or this identity's sign-in.
    let operator = |home: &mut Home, token: Option<String>| -> Result<String> {
        match token.filter(|t| !t.is_empty()) {
            Some(t) => Ok(format!("Bearer {t}")),
            None => bearer(home),
        }
    };
    match cmd {
        OrgCmd::Approve { link, yes } => approve(home, &link, yes)?,
        OrgCmd::Register { name, note } => {
            let auth = bearer(home)?;
            let r = check(http().post(format!("{hub}/v1/org-requests")).header("authorization", auth).json(&json!({"name": name, "note": note})).send()?)?;
            print(&r);
            eprintln!("asked {hub} to name this identity the org {name}; someone in its admin role decides (`kith org requests` shows where it stands)");
        }
        OrgCmd::Requests => {
            let auth = bearer(home)?;
            print(&check(http().get(format!("{hub}/v1/org-requests")).header("authorization", auth).send()?)?);
        }
        OrgCmd::Withdraw { id } => {
            let auth = bearer(home)?;
            check(http().delete(format!("{hub}/v1/org-requests/{id}")).header("authorization", auth).send()?)?;
            eprintln!("withdrew {id}");
        }
        OrgCmd::Queue { state, admin_token } => {
            let auth = operator(home, admin_token)?;
            print(&check(http().get(format!("{hub}/v1/admin/org-requests")).query(&[("state", state)]).header("authorization", auth).send()?)?);
        }
        OrgCmd::Authorize { id, admin_token } => {
            let auth = operator(home, admin_token)?;
            let r = check(http().post(format!("{hub}/v1/admin/org-requests/{id}/approve")).header("authorization", auth).json(&json!({})).send()?)?;
            print(&r);
        }
        OrgCmd::Reject { id, reason, admin_token } => {
            let auth = operator(home, admin_token)?;
            let r = check(http().post(format!("{hub}/v1/admin/org-requests/{id}/reject")).header("authorization", auth).json(&json!({"reason": reason})).send()?)?;
            print(&r);
        }
    }
    Ok(())
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    /// Build a policy bundle into a DAG, upload its blocks, and commit its root in
    /// this identity's KEL (this identity is the org).
    Publish {
        bundle: PathBuf,
        /// Also write every block to this directory (for IPFS: `ipfs dag import`).
        #[arg(long)]
        blocks_dir: Option<PathBuf>,
    },
    /// Fetch a slice, check it against the org's committed root, and summarize it.
    Slice {
        /// The org (default: this identity).
        #[arg(long)]
        org: Option<String>,
        /// Actions to decide (repeatable).
        #[arg(long = "action")]
        actions: Vec<String>,
        /// Principals whose directory entries to include (repeatable).
        #[arg(long = "principal")]
        principals: Vec<String>,
        /// Print the proof blocks too.
        #[arg(long)]
        blocks: bool,
    },
    /// Everything that can apply to one principal: memberships and policies, with
    /// the org's revocations applied.
    Grants {
        #[arg(long)]
        org: Option<String>,
        /// Default: this identity.
        #[arg(long)]
        principal: Option<String>,
        /// Assurance level to evaluate dynamic groups at.
        #[arg(long, default_value_t = 1)]
        aal: u8,
    },
    /// Why a principal holds its groups and roles, and who signed for them: the
    /// `policy_root` event that committed the org's policy, with the keys that signed it,
    /// and for each membership the reason (listed, through a nested set, or by rule).
    Why {
        #[arg(long)]
        org: Option<String>,
        /// Default: this identity.
        #[arg(long)]
        principal: Option<String>,
        /// Only this set, e.g. `Role::billing-admin`.
        #[arg(long)]
        set: Option<String>,
        /// Assurance level to evaluate dynamic groups at.
        #[arg(long, default_value_t = 1)]
        aal: u8,
    },
    /// Let the hub sign this org's heartbeats: add its revoker key as a device
    /// that can only revoke.
    AddRevoker,
}

#[derive(Subcommand)]
pub enum RevokeCmd {
    /// All access for a principal.
    Principal { id: String },
    /// One membership, e.g. `kith revoke member did:kith:… Group::finance`.
    Member { id: String, set: String },
    /// A device of some identity.
    Device { did: String, device: String },
    /// A permit policy by id.
    Policy { id: String },
    /// A token or session by `jti`.
    Token { jti: String },
}

#[derive(Subcommand)]
pub enum AnchorCmd {
    /// Timestamp a digest with OpenTimestamps calendars. Default: this identity's
    /// latest `policy_root` event.
    Stamp {
        /// A 32-byte digest (hex or base64url) instead.
        #[arg(long)]
        digest: Option<String>,
        /// Anchor revocation entry N of this org instead.
        #[arg(long)]
        revocation: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Ask the calendars whether Bitcoin has confirmed a stamp yet.
    Upgrade { file: PathBuf },
    /// Check a stamp against Bitcoin block headers (from an Esplora API).
    Verify {
        file: PathBuf,
        #[arg(long, default_value = "https://blockstream.info/api")]
        esplora: String,
    },
}

fn digest32(s: &str) -> Result<[u8; 32]> {
    let b = kith_core::ots::hex_decode(s)
        .or_else(|_| kith_core::util::b64u_decode(s))
        .map_err(|_| anyhow!("digest must be hex or base64url"))?;
    b.try_into().map_err(|_| anyhow!("digest must be 32 bytes"))
}

fn ots_http() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("kith-cli")
        .build()?)
}

pub fn anchor(home: &Home, cmd: AnchorCmd) -> Result<()> {
    use kith_core::ots::{self, DetachedFile, Timestamp};
    match cmd {
        AnchorCmd::Stamp {
            digest,
            revocation,
            out,
        } => {
            let (digest, what) = match (digest, revocation) {
                (Some(d), _) => (digest32(&d)?, "digest".to_string()),
                (None, Some(n)) => {
                    let did = home.did()?;
                    let r = check(
                        http()
                            .get(format!(
                                "{}/v1/revocations/{did}?after={}",
                                home.hub()?,
                                n.saturating_sub(1)
                            ))
                            .send()?,
                    )?;
                    let e: Entry = serde_json::from_value(
                        r["entries"]
                            .get(0)
                            .cloned()
                            .ok_or_else(|| anyhow!("no revocation {n}"))?,
                    )?;
                    (digest32(&e.digest()?)?, format!("revocation {n}"))
                }
                (None, None) => {
                    let st = home.state()?;
                    let seq = st
                        .policy
                        .as_ref()
                        .ok_or_else(|| anyhow!("no policy_root yet"))?
                        .seq;
                    let ev = &home.kel()?[seq as usize];
                    (
                        digest32(&ev.digest()?)?,
                        format!("policy_root at kel seq {seq}"),
                    )
                }
            };
            let mut nonce = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
            let (mut file, msg) = ots::stamp_request(digest, nonce);
            let client = ots_http()?;
            let mut ok = 0;
            for cal in ots::CALENDARS {
                let resp = client
                    .post(format!("{cal}/digest"))
                    .header("accept", "application/vnd.opentimestamps.v1")
                    .body(msg.clone())
                    .send()
                    .and_then(|r| r.error_for_status())
                    .and_then(|r| r.bytes());
                match resp {
                    Ok(body) => match ots::add_calendar_response(&mut file, &msg, &body) {
                        Ok(()) => ok += 1,
                        Err(e) => eprintln!("{cal}: bad response ({e})"),
                    },
                    Err(e) => eprintln!("{cal}: {e}"),
                }
            }
            if ok == 0 {
                bail!("no calendar accepted the digest");
            }
            std::fs::write(&out, file.to_bytes())?;
            println!("{}", ots::hex(&digest));
            eprintln!("stamped {what} with {ok} calendars; Bitcoin confirms in a few hours (`kith anchor upgrade {}`)", out.display());
        }
        AnchorCmd::Upgrade { file } => {
            let mut f = DetachedFile::parse(&std::fs::read(&file)?)?;
            let client = ots_http()?;
            let digest = f.digest;
            let mut changed = false;
            for (uri, commitment) in f.pending()? {
                if !ots::may_follow(&uri) {
                    eprintln!("skipping calendar not on the allowlist: {uri}");
                    continue;
                }
                let r = client
                    .get(format!("{uri}/timestamp/{}", ots::hex(&commitment)))
                    .header("accept", "application/vnd.opentimestamps.v1")
                    .send()?;
                if r.status().is_success() {
                    let ts = Timestamp::parse(&r.bytes()?)?;
                    changed |= f.timestamp.merge_at(&digest, &commitment, &ts)?;
                } else {
                    eprintln!("{uri}: {}", r.text().unwrap_or_default().trim());
                }
            }
            if changed {
                std::fs::write(&file, f.to_bytes())?;
            }
            let atts: Vec<String> = f
                .attestations()?
                .into_iter()
                .map(|r| format!("{:?}", r.attestation))
                .collect();
            print(&json!({"upgraded": changed, "attestations": atts}));
        }
        AnchorCmd::Verify { file, esplora } => {
            let f = DetachedFile::parse(&std::fs::read(&file)?)?;
            let client = ots_http()?;
            let header = |height: u64| -> kith_core::Result<Vec<u8>> {
                let io =
                    |e: reqwest::Error| kith_core::Error::NotFound(format!("block {height}: {e}"));
                let get = |url: String| {
                    client
                        .get(url)
                        .send()
                        .and_then(|r| r.error_for_status())
                        .and_then(|r| r.text())
                        .map_err(io)
                };
                let hash = get(format!("{esplora}/block-height/{height}"))?;
                let h = ots::hex_decode(
                    get(format!("{esplora}/block/{}/header", hash.trim()))?.trim(),
                )?;
                // The header must hash to the block hash we asked about.
                let mut id = kith_core::util::sha256(kith_core::util::sha256(&h)).to_vec();
                id.reverse();
                if ots::hex(&id) != hash.trim() {
                    return Err(kith_core::Error::Signature(format!(
                        "block {height}: header does not hash to {}",
                        hash.trim()
                    )));
                }
                Ok(h)
            };
            match f.verify_bitcoin(&header)? {
                Some((height, time)) => print(
                    &json!({"digest": ots::hex(&f.digest), "bitcoin_block": height, "existed_by": time}),
                ),
                None => bail!(
                    "no Bitcoin attestation yet (pending at {:?}); try `kith anchor upgrade`",
                    f.pending()?.keys().collect::<Vec<_>>()
                ),
            }
        }
    }
    Ok(())
}

/// The org argument as a DID: a DID, an alias or a name (see `names`), or this identity.
fn org_or_self(home: &Home, org: Option<String>) -> Result<String> {
    org.map(|o| super::names::principal(home, &o))
        .unwrap_or_else(|| home.did())
}

fn policy_root(st: &KeyState) -> Result<(String, u64)> {
    let p = st
        .policy
        .as_ref()
        .ok_or_else(|| anyhow!("{} has not published a policy root", st.did))?;
    Ok((p.root.clone(), p.revocations_through))
}

/// Beacon verifiers, with the NIST-format certificate the heartbeat names fetched
/// from the beacon's own origin (only origins on the built-in allowlist).
pub fn verifiers_for(h: Option<&Heartbeat>) -> Result<Verifiers> {
    let mut v = Verifiers::default();
    if let Some(BeaconValue::Nist2 { pulse }) = h.and_then(|h| h.beacon.as_ref()) {
        let (base, id) = v.nist_certificate_url(pulse)?;
        let pem = http()
            .get(format!("{base}/certificate/{id}"))
            .send()?
            .error_for_status()?
            .text()?;
        v.add_nist_certificate(&pem)?;
    }
    Ok(v)
}

fn follow(
    hub: &str,
    st: &KeyState,
    policy: FreshnessPolicy,
) -> Result<(Follower, Option<Heartbeat>)> {
    let (_, through) = policy_root(st).unwrap_or_default();
    let r = check(
        http()
            .get(format!("{hub}/v1/revocations/{}?after={through}", st.did))
            .send()?,
    )?;
    let mut f = Follower::new(&st.did, through, policy);
    for e in r["entries"].as_array().cloned().unwrap_or_default() {
        f.apply_entry(st, &serde_json::from_value(e)?)?;
    }
    let hb: Option<Heartbeat> = serde_json::from_value(r["heartbeat"].clone()).ok();
    if let Some(h) = &hb {
        f.apply_heartbeat(st, h, &verifiers_for(Some(h))?, now())?;
    }
    Ok((f, hb))
}

/// Blocks read through a hub's `/v1/blocks`. Every block is hash-checked by whoever
/// reads it ([`kith_core::dag::get_verified`]), so the hub is trusted for nothing.
struct HubBlocks<'a>(&'a str);

impl kith_core::dag::BlockGet for HubBlocks<'_> {
    fn get(&self, cid: &str) -> kith_core::Result<Option<Vec<u8>>> {
        let r = http()
            .get(format!("{}/v1/blocks/{cid}", self.0))
            .send()
            .map_err(|e| kith_core::Error::NotFound(format!("block {cid}: {e}")))?;
        if r.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !r.status().is_success() {
            return Err(kith_core::Error::NotFound(format!("block {cid}: hub returned {}", r.status())));
        }
        Ok(Some(r.bytes().map_err(|e| kith_core::Error::NotFound(format!("block {cid}: {e}")))?.to_vec()))
    }
}

/// Upload a built DAG's blocks and commit its root in this org's log with the manage
/// keys held here. Returns the log seq of the new `policy_root`.
fn commit_root(home: &mut Home, store: &MemStore, root: &str) -> Result<u64> {
    let hub = home.hub()?;
    let blocks = store.blocks();
    check(
        http()
            .put(format!("{hub}/v1/blocks"))
            .json(&blocks_to_json(&blocks))
            .send()?,
    )?;
    let st = home.synced_state()?;
    // Revocations up to now are presumed folded into the new bundle.
    let r = check(
        http()
            .get(format!("{hub}/v1/revocations/{}", st.did))
            .send()?,
    )?;
    let through = r["entries"]
        .as_array()
        .and_then(|a| a.last())
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or(0);
    let mut ev = next_event(
        &st,
        EventBody::PolicyRoot {
            root: root.to_string(),
            revocations_through: through,
        },
    );
    home.sign_as_manage(&st, &mut ev)?;
    let st = home.append(ev)?;
    publish(home)?;
    eprintln!("published {} blocks; policy root committed at kel seq {} (revocations through {through})", blocks.len(), st.seq);
    Ok(st.seq)
}

fn change_line(c: &kith_core::bundle::Change) -> String {
    use kith_core::bundle::Change::*;
    match c {
        Version { from, to } => format!("version {from} -> {to}"),
        SetAdded { set } => format!("new {set}"),
        SetRemoved { set } => format!("removes {set}"),
        Members { set, added, removed } => {
            let mut lines = vec![format!("{set}:")];
            lines.extend(added.iter().map(|m| format!("    + {m}")));
            lines.extend(removed.iter().map(|m| format!("    - {m}")));
            lines.join("\n")
        }
        SetChanged { set, fields } => format!("{set}: changes its {}", fields.join(", ")),
        PolicyAdded { id } => format!("new policy {id}"),
        PolicyRemoved { id } => format!("removes policy {id}"),
        PolicyChanged { id } => format!("changes policy {id}"),
        DirectoryAdded { id } => format!("new directory entry {id}"),
        DirectoryRemoved { id } => format!("removes directory entry {id}"),
        DirectoryChanged { id } => format!("changes directory entry {id}"),
    }
}

/// `kith org approve <link>`: check a draft from the hub's org page and sign its root.
pub fn approve(home: &mut Home, link: &str, yes: bool) -> Result<()> {
    let hub = home.hub()?;
    let did = home.did()?;
    let link = link.trim().trim_end_matches('/');
    let rest = link
        .strip_prefix(&format!("{hub}/orgs/"))
        .ok_or_else(|| anyhow!("that is not a draft on this identity's hub; it looks like {hub}/orgs/<name>/drafts/<id>"))?;
    let (name, id) = match rest.split('/').collect::<Vec<_>>()[..] {
        [name, "drafts", id] if !name.is_empty() && !id.is_empty() => (name.to_string(), id.to_string()),
        _ => bail!("that is not a draft link; it looks like {hub}/orgs/<name>/drafts/<id>"),
    };
    let auth = bearer(home)?;
    let d = check(
        http()
            .get(format!("{hub}/v1/orgs/{name}/drafts/{id}"))
            .header("authorization", auth)
            .send()?,
    )?;
    if d["org"] != json!(did) {
        bail!(
            "this draft is for {}, not {did}; run it in that org's home (--home)",
            d["org"].as_str().unwrap_or("another org")
        );
    }
    match d["state"].as_str() {
        Some("open") => {}
        Some("applied") => bail!("this draft is in force already"),
        Some("stale") => bail!("the org's policy changed since this draft was made; make a new one"),
        other => bail!("the draft is {}", other.unwrap_or("in an unknown state")),
    }
    // Trust nothing the hub says about the draft: rebuild its root, and work out the
    // changes against the root this org's own log commits to.
    let bundle: Bundle = serde_json::from_value(d["bundle"].clone()).context("the draft's bundle")?;
    let report = kith_core::bundle::check(&serde_json::to_string(&d["bundle"])?);
    if !report.ok() {
        bail!("the draft's bundle has errors: {}", report.errors.join("; "));
    }
    let store = MemStore::new();
    let root = pdag::build(&store, &bundle)?;
    if d["root"].as_str() != Some(root.as_str()) {
        bail!("the hub says this draft's root is {}, but its bundle builds {root}; nothing was signed", d["root"]);
    }
    let st = home.synced_state()?;
    let head = st.policy.clone().ok_or_else(|| anyhow!("{did} has no policy yet; publish one first with `kith policy publish`"))?;
    if d["base"]["root"].as_str() != Some(head.root.as_str()) {
        bail!("the org's policy changed since this draft was made; make a new one");
    }
    let current = pdag::bundle_of(&HubBlocks(&hub), &head.root)?;
    let changes = kith_core::bundle::changes(&current, &bundle)?;
    if changes.is_empty() {
        bail!("this draft changes nothing");
    }
    eprintln!(
        "Draft {id} for {name} ({did}), by {}:",
        d["author"].as_str().unwrap_or("?")
    );
    for c in &changes {
        eprintln!("  {}", change_line(c));
    }
    for w in &report.warnings {
        eprintln!("  warning: {w}");
    }
    eprintln!("New policy root {root}, replacing {} (log seq {}).", head.root, head.seq);
    if !confirm(
        "Sign it with this org's manage keys?",
        yes,
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    )? {
        bail!("not signed (pass --yes to skip the question)");
    }
    let seq = commit_root(home, &store, &root)?;
    println!("{root}");
    eprintln!("In force: {name}'s policy is now {root} (log seq {seq}).");
    Ok(())
}

pub fn policy(home: &mut Home, cmd: PolicyCmd) -> Result<()> {
    let hub = home.hub()?;
    match cmd {
        PolicyCmd::Publish { bundle, blocks_dir } => {
            let b: Bundle = serde_json::from_str(
                &std::fs::read_to_string(&bundle)
                    .with_context(|| format!("reading {}", bundle.display()))?,
            )?;
            let store = MemStore::new();
            let root = pdag::build(&store, &b)?;
            if let Some(dir) = blocks_dir {
                std::fs::create_dir_all(&dir)?;
                for (cid, bytes) in &store.blocks() {
                    std::fs::write(dir.join(cid), bytes)?;
                }
            }
            commit_root(home, &store, &root)?;
            println!("{root}");
        }
        PolicyCmd::Slice {
            org,
            actions,
            principals,
            blocks,
        } => {
            let org = org_or_self(home, org)?;
            let st = fetch_state(&hub, &org)?;
            let (root, _) = policy_root(&st)?;
            let q = if actions.is_empty() && principals.len() == 1 {
                Query::Principal {
                    id: principals[0].clone(),
                }
            } else {
                Query::Actions {
                    actions,
                    principals,
                }
            };
            let r = check(
                http()
                    .post(format!("{hub}/v1/policy/{org}/slice"))
                    .json(&q)
                    .send()?,
            )?;
            // The hub is just a block source: everything is checked against the KEL's root.
            let proof = blocks_from_json(&r["blocks"])?;
            let bytes: usize = proof.values().map(Vec::len).sum();
            let slice = pdag::load(&MemStore::from_blocks(proof.clone()), &root, &q)?;
            let mut out = json!({
                "org": org, "root": root, "query": q,
                "policies": slice.policies.iter().map(|p| json!({"id": p.id, "effect": p.effect})).collect::<Vec<_>>(),
                "sets": slice.sets.keys().collect::<Vec<_>>(),
                "directory": slice.directory.keys().collect::<Vec<_>>(),
                "proof": {"blocks": proof.len(), "bytes": bytes},
            });
            if blocks {
                out["blocks"] = r["blocks"].clone();
            }
            print(&out);
        }
        PolicyCmd::Grants {
            org,
            principal,
            aal,
        } => {
            let org = org_or_self(home, org)?;
            let id = principal
                .map(|p| super::names::principal(home, &p))
                .unwrap_or_else(|| home.did())?;
            let st = fetch_state(&hub, &org)?;
            let (root, _) = policy_root(&st)?;
            let q = Query::Principal { id: id.clone() };
            let r = check(
                http()
                    .post(format!("{hub}/v1/policy/{org}/slice"))
                    .json(&q)
                    .send()?,
            )?;
            let slice = pdag::load(
                &MemStore::from_blocks(blocks_from_json(&r["blocks"])?),
                &root,
                &q,
            )?;
            let (f, _) = follow(
                &hub,
                &st,
                FreshnessPolicy {
                    require_beacon: false,
                    ..Default::default()
                },
            )?;
            let engine = slice.engine_without(&f.revoked_policies())?;
            let mut attrs = serde_json::Map::new();
            attrs.insert("aal".into(), json!(aal));
            let attrs = engine.attributes(&id, &attrs);
            let m = engine.memberships_excluding(&id, &attrs, &f.excluded_sets(&id))?;
            let revoked = f.revoked_policies();
            print(&json!({
                "principal": id, "org": org, "root": root,
                "revoked": f.is_principal_revoked(&id),
                "groups": m.groups, "roles": m.roles,
                "policies": slice.policies.iter().map(|p| json!({
                    "id": p.id, "effect": p.effect,
                    "revoked": p.effect == "permit" && revoked.contains(&p.id),
                    "text": p.text,
                })).collect::<Vec<_>>(),
            }));
        }
        PolicyCmd::Why { org, principal, set, aal } => {
            let org = org_or_self(home, org)?;
            let id = principal.map(|p| super::names::principal(home, &p)).unwrap_or_else(|| home.did())?;
            // The KEL is replayed and checked here, so the signers below are not the hub's word.
            let st = fetch_state(&hub, &org)?;
            let (root, _) = policy_root(&st)?;
            let head = st.policy.clone().expect("policy_root found a head");
            let q = Query::Principal { id: id.clone() };
            let r = check(http().post(format!("{hub}/v1/policy/{org}/slice")).json(&q).send()?)?;
            let slice = pdag::load(&MemStore::from_blocks(blocks_from_json(&r["blocks"])?), &root, &q)?;
            let (f, _) = follow(&hub, &st, FreshnessPolicy { require_beacon: false, ..Default::default() })?;
            let engine = slice.engine_without(&f.revoked_policies())?;
            let mut attrs = serde_json::Map::new();
            attrs.insert("aal".into(), json!(aal));
            let attrs = engine.attributes(&id, &attrs);
            let excluded = f.excluded_sets(&id);
            let (_, why) = engine.explain_memberships(&id, &attrs, &excluded)?;
            if let Some(set) = &set {
                if !why.contains_key(set) {
                    bail!("{id} is not in {set} under {org}'s root {root}");
                }
            }
            let signers: Vec<_> = head
                .signers
                .iter()
                .map(|s| {
                    let device = st.devices.values().find(|d| &d.key == s);
                    json!({
                        "signer": s,
                        "device": device.map(|d| &d.name),
                        "in_manage_policy": st.manage.signers().contains(s),
                        // False: a key that has since rotated out or been revoked.
                        "current": device.is_some() || st.manage.signers().contains(s),
                    })
                })
                .collect();
            print(&json!({
                "principal": id, "org": org, "root": root,
                "committed_by": {
                    "kel_seq": head.seq, "ts": head.ts,
                    "manage_policy_now": st.manage,
                    "signers": signers,
                },
                "sets": why.iter().filter(|(k, _)| set.as_ref().is_none_or(|s| s == *k)).map(|(k, b)| json!({"set": k, "why": b})).collect::<Vec<_>>(),
                // Sets the org's revocations keep this principal out of, whatever the root says.
                "revoked_sets": excluded,
            }));
        }
        PolicyCmd::AddRevoker => {
            let info = check(http().get(format!("{hub}/v1/hub")).send()?)?;
            let key = info["revoker"]
                .as_str()
                .ok_or_else(|| anyhow!("hub has no revoker key"))?
                .to_string();
            let st = home.synced_state()?;
            if st.devices.values().any(|d| d.key == key) {
                bail!("the hub's revoker is already a device of {}", st.did);
            }
            let dev = Device {
                id: "hub-revoker".into(),
                key,
                name: format!("revoker at {hub}"),
                kind: DeviceKind::Software,
                aal: 1,
                caps: vec!["revoke".into()],
                rp_id: None,
                xkey: None,
            };
            let mut ev = next_event(&st, EventBody::AddDevice { device: dev });
            home.sign_as_manage(&st, &mut ev)?;
            let pop = check(
                http()
                    .post(format!("{hub}/v1/hub/revoker"))
                    .json(&ev)
                    .send()?,
            )?;
            ev.add_sig(serde_json::from_value(pop)?);
            home.append(ev)?;
            publish(home)?;
            eprintln!(
                "the hub can now sign revocations and heartbeats for {} (and nothing else)",
                st.did
            );
        }
    }
    Ok(())
}

pub fn revoke(home: &mut Home, cmd: RevokeCmd) -> Result<()> {
    let hub = home.hub()?;
    let st = home.synced_state()?;
    let r = match cmd {
        RevokeCmd::Principal { id } => Revocation::Principal {
            id: super::names::principal(home, &id)?,
        },
        RevokeCmd::Member { id, set } => {
            if !(set.starts_with("Group::") || set.starts_with("Role::")) {
                bail!("set must be Group::<name> or Role::<name>");
            }
            Revocation::Member {
                id: super::names::principal(home, &id)?,
                set,
            }
        }
        RevokeCmd::Device { did, device } => Revocation::Device {
            did: super::names::principal(home, &did)?,
            device,
        },
        RevokeCmd::Policy { id } => Revocation::Policy { id },
        RevokeCmd::Token { jti } => Revocation::Token { jti },
    };
    let chain = check(
        http()
            .get(format!("{hub}/v1/revocations/{}", st.did))
            .send()?,
    )?;
    let prev: Option<Entry> = chain["entries"]
        .as_array()
        .and_then(|a| a.last())
        .map(|e| serde_json::from_value(e.clone()))
        .transpose()?;
    let mut e = Entry::new(&st.did, prev.as_ref(), vec![r])?;
    e.sigs.extend(home.manage_sigs(&st, &e.signing_message()?)?);
    check(
        http()
            .post(format!("{hub}/v1/revocations/{}", st.did))
            .json(&e)
            .send()?,
    )?;
    println!("{}", e.seq);
    eprintln!("revocation {} pushed", e.seq);
    Ok(())
}

pub fn status(
    home: &Home,
    org: Option<String>,
    policy: FreshnessPolicy,
    watch: Option<u64>,
) -> Result<()> {
    let hub = home.hub()?;
    let org = org_or_self(home, org)?;
    loop {
        let st = fetch_state(&hub, &org)?;
        let (mut f, hb) = follow(&hub, &st, policy)?;
        let fr = f.freshness(now());
        print(&json!({
            "org": org, "freshness": fr,
            "revocations": f.entries().flat_map(|e| e.revoke.clone()).collect::<Vec<_>>(),
            "heartbeat": hb.map(|h| json!({"seq": h.seq, "ts": h.ts, "beacon": h.beacon.map(|b| match b {
                BeaconValue::Drand { round, chain, .. } => json!({"drand": {"round": round, "chain": chain}}),
                BeaconValue::Nist2 { pulse } => json!({"nist2": {"uri": pulse["uri"], "timeStamp": pulse["timeStamp"]}}),
            })})),
        }));
        match watch {
            Some(secs) => std::thread::sleep(std::time::Duration::from_secs(secs)),
            None => return Ok(()),
        }
    }
}
