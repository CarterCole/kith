//! Registering an org (spec §8.6.2): an identity asks the hub to name it as an org, and
//! the hub's operator approves or rejects the request from a queue.
//!
//! The request is filed with a hub access token whose subject is the org itself, signed
//! in with one of its own devices (`kith org register`, run in the org's home), so
//! filing it proves control of the identity. Nothing is named until someone in the
//! admin role approves it. An approved org then gets what an org named with `--org` has:
//! a page at `/orgs/{name}`, drafts, and an `org` entry in its public profile, which
//! other services read to tell a verified org from any other identity.
//!
//! | endpoint | who | does |
//! |----------|-----|------|
//! | `POST /v1/org-requests` `{name, note?}` | the org (hub token) | file a request |
//! | `GET /v1/org-requests`, `GET, DELETE /v1/org-requests/{id}` | the org | its requests; withdraw a pending one |
//! | `GET /v1/admin/org-requests[?state=…]` | the admin role | the queue, with evidence and checks |
//! | `POST /v1/admin/org-requests/{id}/approve`, `…/reject` `{reason?}` | the admin role | decide |
//! | `GET /v1/admin/orgs`, `DELETE /v1/admin/orgs/{name}` | the admin role | named orgs; take a registered name back |
//! | `GET /admin/orgs` | a browser | the queue page, which reads the routes above with the hub session |
//!
//! The admin routes take what the rest of the admin API takes (§7.10), and also the hub
//! session of an identity in the admin role at AAL 2 or more, for the queue page. A change
//! made with the session must carry the hub's own `Origin`: the session cookie is
//! `SameSite=Lax`, which still lets another host on the same registrable domain send it.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use kith_core::kel::{verify_log, KeyState};
use kith_core::keys::VerifyOptions;
use kith_core::policy::SignerPolicy;
use kith_core::util::{now, random_id};

use crate::admin::ADMIN_MIN_AAL;
use crate::store::OrgRequestRefusal;
use crate::{account, pages, ApiError, ApiResult, ClientIp, Hub};

/// The longest org name a request may ask for.
pub const NAME_MAX: usize = 64;
/// Requests pending at once, across all identities.
const PENDING_CAP: usize = 100;
/// Decided requests kept for the record; older ones go.
const DECIDED_KEEP: usize = 500;
const NOTE_MAX: usize = 1000;
const REASON_MAX: usize = 500;
const STATES: &[&str] = &["pending", "approved", "rejected", "removed"];

/// An org with a name on this hub.
#[derive(Debug, Clone)]
pub struct NamedOrg {
    pub name: String,
    pub did: String,
    /// `configured` (`--org NAME=DID`) or `registered` (an approved request).
    pub source: &'static str,
    /// When its request was approved; `None` for a configured org.
    pub approved: Option<i64>,
}

impl NamedOrg {
    fn json(&self, issuer: &str) -> Value {
        json!({
            "name": self.name,
            "did": self.did,
            "source": self.source,
            "approved": self.approved,
            "page": format!("{issuer}/orgs/{}", self.name),
        })
    }
}

impl Hub {
    /// Every named org: those configured with `--org`, then those registered through an
    /// approved request, by name. A configured name hides a registered one.
    pub fn named_orgs(&self) -> ApiResult<Vec<NamedOrg>> {
        let mut out: Vec<NamedOrg> = self
            .cfg
            .orgs
            .iter()
            .map(|(name, did)| NamedOrg { name: name.clone(), did: did.clone(), source: "configured", approved: None })
            .collect();
        for (name, did, approved) in self.store.org_names()? {
            if !self.cfg.orgs.contains_key(&name) {
                out.push(NamedOrg { name, did, source: "registered", approved: Some(approved) });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// The DID of the org called `name`, configured or registered.
    pub fn org_named(&self, name: &str) -> ApiResult<Option<String>> {
        if let Some(did) = self.cfg.orgs.get(name) {
            return Ok(Some(did.clone()));
        }
        Ok(self.named_orgs()?.into_iter().find(|o| o.name == name).map(|o| o.did))
    }

    /// The name `did` has as an org on this hub, if any.
    pub fn org_name_of(&self, did: &str) -> ApiResult<Option<NamedOrg>> {
        Ok(self.named_orgs()?.into_iter().find(|o| o.did == did))
    }

    /// Whether `name` collides with a configured org's name, ignoring case.
    fn name_configured(&self, name: &str) -> bool {
        self.cfg.orgs.keys().any(|k| k.eq_ignore_ascii_case(name))
    }
}

/// Lowercase letters, digits, `-` and `_`, starting with a letter or digit, at most
/// [`NAME_MAX`] long: the `--org` rules, without case, so names can't differ by it.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first_ok && name.len() <= NAME_MAX && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// The fewest signers that can satisfy `p`.
fn min_signers(p: &SignerPolicy) -> usize {
    match p {
        SignerPolicy::Signer(_) => 1,
        SignerPolicy::Threshold { threshold, of } => {
            let mut each: Vec<usize> = of.iter().map(min_signers).collect();
            each.sort_unstable();
            each.into_iter().take(*threshold).sum()
        }
    }
}

fn conflict(code: &str, msg: impl ToString) -> ApiError {
    ApiError(StatusCode::CONFLICT, code.into(), msg.to_string(), None)
}

fn not_found() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "not_found".into(), "no such org request".into(), None)
}

fn forbidden(msg: impl ToString) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, "forbidden".into(), msg.to_string(), None)
}

fn no_store(status: StatusCode, v: Value) -> Response {
    let mut r = (status, Json(v)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn refusal(r: OrgRequestRefusal, name: &str) -> ApiError {
    match r {
        OrgRequestRefusal::AlreadyNamed => conflict("already_named", "this identity is an org on this hub already"),
        OrgRequestRefusal::RequestOpen => conflict("request_open", "this identity has a request open already; withdraw it first"),
        OrgRequestRefusal::NameTaken => conflict("name_taken", format!("the name {name} is taken, or asked for in another request")),
        OrgRequestRefusal::Full => ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "queue_full".into(),
            "too many org requests are waiting for a decision; try again later".into(),
            None,
        ),
        OrgRequestRefusal::Decided => conflict("decided", "this request has been decided already"),
    }
}

/// A request as its org and the queue see it: plus `url` once it is approved.
fn view(h: &Hub, req: &Value) -> Value {
    let mut v = req.clone();
    if v["state"] == "approved" {
        v["url"] = json!(format!("{}/orgs/{}", h.cfg.issuer, req["name"].as_str().unwrap_or_default()));
    }
    v
}

// ------------------------------------------------------------------ the org's side

#[derive(Deserialize)]
pub struct FileReq {
    name: String,
    #[serde(default)]
    note: Option<String>,
}

/// `POST /v1/org-requests`: the org asks to be named.
pub async fn file(State(h): State<Arc<Hub>>, ip: ClientIp, headers: HeaderMap, Json(req): Json<FileReq>) -> Response {
    let c = match h.bearer(&headers) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(r) = h.rate_limit("org request", &ip, h.cfg.register_limit) {
        return r;
    }
    file_as(&h, &c.sub, req).unwrap_or_else(IntoResponse::into_response)
}

fn file_as(h: &Hub, did: &str, req: FileReq) -> ApiResult<Response> {
    if !valid_name(&req.name) {
        return Err(ApiError::bad(
            "invalid_name",
            format!("an org name is 1 to {NAME_MAX} lowercase letters, digits, - and _, starting with a letter or digit"),
        ));
    }
    let note = req.note.map(|n| n.trim().to_string()).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.chars().count() > NOTE_MAX) {
        return Err(ApiError::bad("invalid_request", format!("a note is at most {NOTE_MAX} characters")));
    }
    if h.cfg.orgs.values().any(|d| d == did) {
        return Err(refusal(OrgRequestRefusal::AlreadyNamed, &req.name));
    }
    if h.name_configured(&req.name) {
        return Err(refusal(OrgRequestRefusal::NameTaken, &req.name));
    }
    let rec = json!({
        "id": random_id(),
        "name": req.name,
        "did": did,
        "note": note,
        "created": now(),
        "state": "pending",
    });
    h.store.file_org_request(&rec, PENDING_CAP, DECIDED_KEEP)?.map_err(|r| refusal(r, &req.name))?;
    Ok(no_store(StatusCode::CREATED, rec))
}

/// `GET /v1/org-requests`: the caller's own requests, newest first.
pub async fn mine(State(h): State<Arc<Hub>>, headers: HeaderMap) -> ApiResult<Response> {
    let c = h.bearer(&headers)?;
    let reqs: Vec<Value> = h.store.org_requests_of(&c.sub)?.iter().map(|r| view(&h, r)).collect();
    Ok(no_store(StatusCode::OK, json!({"requests": reqs})))
}

fn own(h: &Hub, headers: &HeaderMap, id: &str) -> ApiResult<(String, Value)> {
    let c = h.bearer(headers)?;
    let req = h.store.org_request(id)?.filter(|r| r["did"] == c.sub.as_str()).ok_or_else(not_found)?;
    Ok((c.sub, req))
}

/// `GET /v1/org-requests/{id}`: one of the caller's requests.
pub async fn get_mine(State(h): State<Arc<Hub>>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Response> {
    let (_, req) = own(&h, &headers, &id)?;
    Ok(no_store(StatusCode::OK, view(&h, &req)))
}

/// `DELETE /v1/org-requests/{id}`: withdraw a pending request. A decided one stays.
pub async fn withdraw(State(h): State<Arc<Hub>>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let (did, req) = own(&h, &headers, &id)?;
    if req["state"] != "pending" || !h.store.withdraw_org_request(&id, &did)? {
        return Err(refusal(OrgRequestRefusal::Decided, ""));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ the operator's side

/// The hub's own origin, `scheme://host[:port]`, from its issuer URL.
pub(crate) fn issuer_origin(issuer: &str) -> &str {
    match issuer.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            &issuer[..scheme.len() + 3 + end]
        }
        None => issuer,
    }
}

/// Who may work the queue: whoever the admin API admits (§7.10), or a hub session in the
/// admin role at AAL 2 or more. With the session, a change must come from the hub's origin.
fn operator(h: &Hub, headers: &HeaderMap, write: bool) -> ApiResult<String> {
    if headers.contains_key(header::AUTHORIZATION) {
        return crate::admin::authorize(h, headers);
    }
    let Some((s, _)) = account::current(h, headers) else {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "unauthorized".into(),
            "sign in on your account page, or use the admin token or a hub access token in the admin role".into(),
            None,
        ));
    };
    let role = h.cfg.admin_role.clone().ok_or_else(|| forbidden("this hub gives the admin API to no role"))?;
    let c = h.access_claims(&s.authn, &h.cfg.issuer, None)?;
    if !c.roles.contains(&role) {
        return Err(forbidden(format!("this identity is not in the {role} role")));
    }
    if c.aal < ADMIN_MIN_AAL {
        return Err(forbidden(format!(
            "deciding org requests needs a strong sign-in (assurance level {ADMIN_MIN_AAL} or more); this one reached level {}",
            c.aal
        )));
    }
    if write {
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if origin != Some(issuer_origin(&h.cfg.issuer)) {
            return Err(forbidden("a change made with the hub session must come from the hub's own pages"));
        }
    }
    Ok(c.sub)
}

fn identity_json(st: &KeyState) -> Value {
    json!({
        "created": st.created,
        "updated": st.updated,
        "devices": st.devices.values().map(|d| json!({"id": d.id, "name": d.name, "kind": d.kind, "aal": d.aal, "caps": d.caps})).collect::<Vec<_>>(),
        "manage": {"policy": st.manage, "signers": st.manage.signers().len(), "min_signers": min_signers(&st.manage)},
        "aliases": st.aliases,
    })
}

fn check(name: &str, ok: bool, detail: impl ToString) -> Value {
    json!({"check": name, "ok": ok, "detail": detail.to_string()})
}

/// A request with what the hub knows about the identity behind it, and checks the
/// operator can read at a glance. None of them decides anything: a person does.
fn evidence(h: &Hub, req: &Value) -> ApiResult<Value> {
    let did = req["did"].as_str().unwrap_or_default();
    let name = req["name"].as_str().unwrap_or_default();
    let mut v = view(h, req);
    let st = match h.get_kel(did) {
        None => Err("the hub holds no key event log for this identity".to_string()),
        Some(log) => verify_log(&log, &VerifyOptions::default()).map_err(|e| e.to_string()).map(|st| (st, log.len())),
    };
    let contacts = h.store.contacts_of(did)?;
    let domains: Vec<&str> = contacts.iter().filter_map(|c| c.address.strip_prefix("dns:")).collect();
    let others: Vec<Value> = contacts
        .iter()
        .filter(|c| !c.address.starts_with("dns:"))
        .map(|c| json!({"address": c.address, "verified_at": c.verified_at}))
        .collect();
    v["identity"] = st.as_ref().map_or(Value::Null, |(st, _)| identity_json(st));
    v["policy"] = st
        .as_ref()
        .ok()
        .and_then(|(st, _)| st.policy.as_ref())
        .map_or(Value::Null, |p| json!({"root": p.root, "seq": p.seq, "ts": p.ts}));
    v["domains"] = json!(domains);
    v["contacts"] = json!(others);
    v["work"] = json!(h.store.work_for(did)?.map_or(0, |(bits, _)| bits));

    let mut checks = vec![match &st {
        Ok((_, n)) => check("kel", true, format!("{n} event{}, verified", if *n == 1 { "" } else { "s" })),
        Err(e) => check("kel", false, e),
    }];
    let holder = h.named_orgs()?.into_iter().find(|o| o.name.eq_ignore_ascii_case(name));
    checks.push(match holder {
        Some(o) if o.did == did => check("name", true, format!("{name} is this org's name here")),
        Some(o) => check("name", false, format!("{} holds the name {}", o.did, o.name)),
        None => check("name", true, format!("{name} is free")),
    });
    checks.push(if domains.is_empty() {
        check("domain", false, "no domain proved; the org can prove one with POST /v1/domains")
    } else {
        check("domain", true, format!("proved {}", domains.join(", ")))
    });
    let min = st.as_ref().map_or(0, |(st, _)| min_signers(&st.manage));
    checks.push(if min >= 2 {
        check("manage", true, format!("{min} keys must sign for the org"))
    } else {
        check("manage", false, "one key can sign for the org")
    });
    checks.push(match &v["policy"]["seq"] {
        Value::Number(seq) => check("policy", true, format!("a policy root, at event {seq}")),
        _ => check("policy", false, "no policy root yet, so the org's page has no members"),
    });
    v["checks"] = json!(checks);
    Ok(v)
}

#[derive(Deserialize)]
pub struct QueueQuery {
    state: Option<String>,
}

/// `GET /v1/admin/org-requests[?state=pending|approved|rejected|removed|all]`, oldest first.
pub async fn queue(State(h): State<Arc<Hub>>, headers: HeaderMap, Query(q): Query<QueueQuery>) -> ApiResult<Response> {
    operator(&h, &headers, false)?;
    let state = q.state.unwrap_or_else(|| "pending".into());
    let filter = match state.as_str() {
        "all" => None,
        s if STATES.contains(&s) => Some(s),
        _ => return Err(ApiError::bad("invalid_request", format!("state is one of {}, or all", STATES.join(", ")))),
    };
    let reqs = h.store.org_requests(filter)?.iter().map(|r| evidence(&h, r)).collect::<ApiResult<Vec<_>>>()?;
    Ok(no_store(StatusCode::OK, json!({"requests": reqs})))
}

fn pending(h: &Hub, id: &str) -> ApiResult<Value> {
    let req = h.store.org_request(id)?.ok_or_else(not_found)?;
    if req["state"] != "pending" {
        return Err(refusal(OrgRequestRefusal::Decided, ""));
    }
    Ok(req)
}

/// `POST /v1/admin/org-requests/{id}/approve`: name the org.
pub async fn approve(State(h): State<Arc<Hub>>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult<Response> {
    let who = operator(&h, &headers, true)?;
    let mut req = pending(&h, &id)?;
    let name = req["name"].as_str().unwrap_or_default().to_string();
    if h.name_configured(&name) {
        return Err(refusal(OrgRequestRefusal::NameTaken, &name));
    }
    req["state"] = json!("approved");
    req["decided_by"] = json!(who);
    req["decided_at"] = json!(now());
    h.store.decide_org_request(&req)?.map_err(|r| refusal(r, &name))?;
    Ok(no_store(StatusCode::OK, view(&h, &req)))
}

#[derive(Deserialize, Default)]
pub struct RejectReq {
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /v1/admin/org-requests/{id}/reject` `{reason?}`. The org reads the reason.
pub async fn reject(State(h): State<Arc<Hub>>, headers: HeaderMap, Path(id): Path<String>, body: Option<Json<RejectReq>>) -> ApiResult<Response> {
    let who = operator(&h, &headers, true)?;
    let reason = body.map(|Json(b)| b).unwrap_or_default().reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty());
    if reason.as_ref().is_some_and(|r| r.chars().count() > REASON_MAX) {
        return Err(ApiError::bad("invalid_request", format!("a reason is at most {REASON_MAX} characters")));
    }
    let mut req = pending(&h, &id)?;
    req["state"] = json!("rejected");
    req["decided_by"] = json!(who);
    req["decided_at"] = json!(now());
    req["reason"] = json!(reason);
    h.store.decide_org_request(&req)?.map_err(|r| refusal(r, ""))?;
    Ok(no_store(StatusCode::OK, view(&h, &req)))
}

/// `GET /v1/admin/orgs`: every named org, configured or registered.
pub async fn orgs(State(h): State<Arc<Hub>>, headers: HeaderMap) -> ApiResult<Response> {
    operator(&h, &headers, false)?;
    let orgs: Vec<Value> = h.named_orgs()?.iter().map(|o| o.json(&h.cfg.issuer)).collect();
    Ok(no_store(StatusCode::OK, json!({"orgs": orgs})))
}

/// `DELETE /v1/admin/orgs/{name}`: take back a registered name. Its request reads
/// `removed`. A configured name lives in the hub's configuration: `409`.
pub async fn remove(State(h): State<Arc<Hub>>, headers: HeaderMap, Path(name): Path<String>) -> ApiResult<StatusCode> {
    let who = operator(&h, &headers, true)?;
    if h.cfg.orgs.contains_key(&name) {
        return Err(conflict("configured", format!("{name} is named in the hub's configuration (--org); remove it there")));
    }
    let Some(req_id) = h.store.remove_org_name(&name)? else {
        return Err(ApiError(StatusCode::NOT_FOUND, "not_found".into(), format!("no registered org called {name}"), None));
    };
    if let Some(mut req) = h.store.org_request(&req_id)? {
        req["state"] = json!("removed");
        req["removed_by"] = json!(who);
        req["removed_at"] = json!(now());
        h.store.set_org_request(&req)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /admin/orgs`: the queue page. What it shows comes from the routes above.
pub async fn page(State(h): State<Arc<Hub>>) -> Response {
    pages::org_queue(json!({"issuer": h.cfg.issuer}))
}

/// The `org` entry of a public profile (`GET /v1/profile/{did}`).
pub(crate) fn profile_entry(h: &Hub, did: &str) -> ApiResult<Value> {
    Ok(h.org_name_of(did)?.map_or(Value::Null, |o| {
        let mut v = o.json(&h.cfg.issuer);
        if let Some(m) = v.as_object_mut() {
            m.remove("did");
        }
        v
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["acme", "acme-2", "a_b", "9lives", &"a".repeat(NAME_MAX)] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "Acme", "-acme", "_acme", "a b", "acmé", "a.b", &"a".repeat(NAME_MAX + 1)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn fewest_signers() {
        let one = |s: &str| SignerPolicy::Signer(s.into());
        assert_eq!(min_signers(&one("a")), 1);
        assert_eq!(min_signers(&SignerPolicy::threshold(1, vec![one("a"), one("b")])), 1);
        assert_eq!(min_signers(&SignerPolicy::threshold(2, vec![one("a"), one("b"), one("c")])), 2);
        let nested = SignerPolicy::threshold(2, vec![one("a"), SignerPolicy::threshold(2, vec![one("b"), one("c")])]);
        assert_eq!(min_signers(&nested), 3);
    }

    #[test]
    fn origins() {
        assert_eq!(issuer_origin("https://id.example.com"), "https://id.example.com");
        assert_eq!(issuer_origin("http://localhost:7777/"), "http://localhost:7777");
        assert_eq!(issuer_origin("https://example.com/kith?x"), "https://example.com");
    }
}
