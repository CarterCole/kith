//! Registering an org (spec §8.6.2): an identity asks the hub to name it as an org, and
//! the operator's queue approves or rejects the request. An approved org gets what an
//! org named with `--org` has: its page, drafts, and a name in its public profile.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use kith_core::authz::Bundle;
use kith_core::dag::{blocks_to_json, MemStore};
use kith_core::kel::{new_inception, next_event, verify_log, Device, DeviceKind, Event, EventBody, KeyState};
use kith_core::keys::{KeyType, LocalSigner, VerifyOptions};
use kith_core::pdag;
use kith_core::policy::SignerPolicy;
use kith_core::session::{DeviceSigner, SessionKey};
use kith_core::util::random_id;
use kith_hub::{Hub, HubConfig};

const ISSUER: &str = "http://localhost:7777";
const OPS: &str = "ops-secret";

struct Id {
    st: KeyState,
    root: LocalSigner,
    key: LocalSigner,
}

/// An identity with one software device, whose manage key is one key.
fn identity(device: &str) -> (Id, Event) {
    let root = LocalSigner::generate(KeyType::Ed25519);
    let key = LocalSigner::generate(KeyType::Ed25519);
    let recovery = LocalSigner::generate(KeyType::Ed25519);
    let dev = Device {
        id: "dev_main".into(),
        key: key.id.clone(),
        name: device.into(),
        kind: DeviceKind::Software,
        aal: 1,
        caps: vec!["session".into()],
        rp_id: None,
        xkey: None,
    };
    let mut inc = new_inception(SignerPolicy::single(&root.id), &SignerPolicy::single(&recovery.id), vec![dev]);
    inc.sign(&root).unwrap();
    inc.sign(&key).unwrap();
    let st = verify_log(std::slice::from_ref(&inc), &VerifyOptions::default()).unwrap();
    (Id { st, root, key }, inc)
}

struct World {
    app: Router,
    hub: Arc<Hub>,
    acme: Id,
    ada: Id,
    bob: Id,
    /// The org the operator named with `--org taken=…`.
    configured: Id,
}

fn world() -> World {
    let (acme, acme_inc) = identity("server");
    let (ada, ada_inc) = identity("laptop");
    let (bob, bob_inc) = identity("phone");
    let (configured, configured_inc) = identity("box");
    let dir = std::env::temp_dir().join(format!("kith-orgreq-{}", random_id()));
    let mut cfg = HubConfig::new(ISSUER, dir);
    cfg.admin_token = Some(OPS.into());
    cfg.orgs = BTreeMap::from([("taken".to_string(), configured.st.did.clone())]);
    let hub = Hub::open(cfg).unwrap();
    for (st, inc) in [(&acme.st, acme_inc), (&ada.st, ada_inc), (&bob.st, bob_inc), (&configured.st, configured_inc)] {
        hub.put_kel(&st.did, vec![inc]).unwrap();
    }
    World { app: kith_hub::router(hub.clone()), hub, acme, ada, bob, configured }
}

struct Resp {
    status: StatusCode,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn send(app: &Router, method: &str, uri: &str, token: Option<&str>, body: Option<Value>) -> Resp {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => r.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())),
        None => r.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    Resp { status: parts.status, body: body.collect().await.unwrap().to_bytes().to_vec() }
}

/// A hub access token, as `kith login` gets one in the identity's home.
async fn token(w: &World, id: &Id) -> String {
    let d = id.st.devices.values().next().unwrap().clone();
    let sk = SessionKey::create(&id.st.did, &d, DeviceSigner::Key(&id.key.secret), 3600).unwrap();
    let body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={}&subject_token_type={}",
        sk.session_token(ISSUER, json!({})).unwrap(),
        kith_hub::TT_SESSION.replace(':', "%3A"),
    );
    let req = Request::post("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let r = w.app.clone().oneshot(req).await.unwrap();
    let v: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    v["access_token"].as_str().unwrap().to_string()
}

/// Upload a policy for `org` and sign its root into the org's log.
async fn publish(w: &World, org: &Id, members: &[&str]) {
    let b: Bundle = serde_json::from_value(json!({
        "version": 1,
        "groups": {"staff": {"members": members}},
        "roles": {"god": {"members": members}},
        "policies": ""
    }))
    .unwrap();
    let store = MemStore::new();
    let root = pdag::build(&store, &b).unwrap();
    let r = send(&w.app, "PUT", "/v1/blocks", None, Some(blocks_to_json(&store.blocks()))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let mut kel = w.hub.get_kel(&org.st.did).unwrap();
    let st = verify_log(&kel, &VerifyOptions::default()).unwrap();
    let mut ev = next_event(&st, EventBody::PolicyRoot { root, revocations_through: 0 });
    ev.sign(&org.root).unwrap();
    kel.push(ev);
    w.hub.put_kel(&org.st.did, kel).unwrap();
}

fn check<'a>(entry: &'a Value, name: &str) -> &'a Value {
    entry["checks"].as_array().unwrap().iter().find(|c| c["check"] == name).unwrap_or_else(|| panic!("no {name} check in {entry}"))
}

#[tokio::test]
async fn an_org_asks_and_the_operator_approves() {
    let w = world();
    let (acme, ada) = (token(&w, &w.acme).await, token(&w, &w.ada).await);

    let r = send(&w.app, "POST", "/v1/org-requests", None, Some(json!({"name": "acme"}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    for bad in ["Acme", "", "a b", "-acme", &"a".repeat(65)] {
        let r = send(&w.app, "POST", "/v1/org-requests", Some(&acme), Some(json!({"name": bad}))).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}: {}", r.text());
        assert_eq!(r.json()["error"], "invalid_name");
    }
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&acme), Some(json!({"name": "taken"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "a name the operator gave out: {}", r.text());
    assert_eq!(r.json()["error"], "name_taken");

    let r = send(&w.app, "POST", "/v1/org-requests", Some(&acme), Some(json!({"name": "acme", "note": "We make anvils."}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let req = r.json();
    let id = req["id"].as_str().unwrap().to_string();
    assert_eq!(req["state"], "pending");
    assert_eq!(req["name"], "acme");
    assert_eq!(req["did"], w.acme.st.did);
    assert_eq!(req["note"], "We make anvils.");

    // One open request per identity, and a name in an open request is spoken for.
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&acme), Some(json!({"name": "acme-two"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert_eq!(r.json()["error"], "request_open");
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&ada), Some(json!({"name": "acme"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert_eq!(r.json()["error"], "name_taken");

    // The org reads its own requests; nobody else sees them.
    let mine = send(&w.app, "GET", "/v1/org-requests", Some(&acme), None).await.json();
    assert_eq!(mine["requests"][0]["id"], id);
    assert_eq!(send(&w.app, "GET", "/v1/org-requests", Some(&ada), None).await.json()["requests"], json!([]));
    assert_eq!(send(&w.app, "GET", &format!("/v1/org-requests/{id}"), Some(&acme), None).await.status, StatusCode::OK);
    assert_eq!(send(&w.app, "GET", &format!("/v1/org-requests/{id}"), Some(&ada), None).await.status, StatusCode::NOT_FOUND);

    // The queue is the operator's.
    assert_eq!(send(&w.app, "GET", "/v1/admin/org-requests", None, None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&w.app, "GET", "/v1/admin/org-requests", Some(&ada), None).await.status, StatusCode::FORBIDDEN);
    let r = send(&w.app, "GET", "/v1/admin/org-requests", Some(OPS), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let q = r.json();
    let entry = &q["requests"][0];
    assert_eq!(q["requests"].as_array().unwrap().len(), 1);
    assert_eq!(entry["id"], id);
    assert_eq!(entry["identity"]["devices"][0]["name"], "server");
    assert_eq!(entry["identity"]["manage"]["min_signers"], 1);
    assert_eq!(entry["policy"], Value::Null);
    assert_eq!(entry["domains"], json!([]));
    assert_eq!(entry["work"], 0);
    assert_eq!(check(entry, "kel")["ok"], true);
    assert_eq!(check(entry, "name")["ok"], true);
    assert_eq!(check(entry, "domain")["ok"], false);
    assert_eq!(check(entry, "manage")["ok"], false, "one key can sign for this org");
    assert_eq!(check(entry, "policy")["ok"], false);

    // Not an org yet.
    assert_eq!(send(&w.app, "GET", "/orgs/acme", None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&w.app, "GET", &format!("/v1/profile/{}", w.acme.st.did), None, None).await.json()["org"], Value::Null);

    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/approve"), Some(&ada), Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/approve"), Some(OPS), Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let done = r.json();
    assert_eq!(done["state"], "approved");
    assert_eq!(done["decided_by"], "admin-token");
    assert!(done["decided_at"].as_i64().is_some());
    assert_eq!(done["url"], format!("{ISSUER}/orgs/acme"));
    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/approve"), Some(OPS), Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "decided once: {}", r.text());

    let pending = send(&w.app, "GET", "/v1/admin/org-requests?state=pending", Some(OPS), None).await.json();
    assert_eq!(pending["requests"], json!([]));
    let approved = send(&w.app, "GET", "/v1/admin/org-requests?state=approved", Some(OPS), None).await.json();
    assert_eq!(approved["requests"][0]["id"], id);
    assert_eq!(send(&w.app, "GET", &format!("/v1/org-requests/{id}"), Some(&acme), None).await.json()["state"], "approved");

    // Now it is an org like one named with --org: its page, its members, its drafts.
    assert_eq!(send(&w.app, "GET", "/orgs/acme", None, None).await.status, StatusCode::OK);
    publish(&w, &w.acme, &[&w.ada.st.did]).await;
    let r = send(&w.app, "GET", "/v1/orgs/acme", Some(&ada), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["viewer"]["can_edit"], true);
    let list = send(&w.app, "GET", "/v1/orgs", Some(&ada), None).await.json();
    assert_eq!(list["orgs"], json!([{"name": "acme", "did": w.acme.st.did}]));
    let orgs = send(&w.app, "GET", "/v1/admin/orgs", Some(OPS), None).await.json();
    assert_eq!(orgs["orgs"].as_array().unwrap().len(), 2);
    assert!(orgs["orgs"].as_array().unwrap().iter().any(|o| o["name"] == "acme" && o["source"] == "registered"));
    assert!(orgs["orgs"].as_array().unwrap().iter().any(|o| o["name"] == "taken" && o["source"] == "configured"));

    // Its public profile says so, for services that only accept verified orgs.
    let p = send(&w.app, "GET", &format!("/v1/profile/{}", w.acme.st.did), None, None).await.json();
    assert_eq!(p["org"]["name"], "acme");
    assert_eq!(p["org"]["source"], "registered");
    assert!(p["org"]["approved"].as_i64().is_some());
    assert_eq!(p["org"]["page"], format!("{ISSUER}/orgs/acme"));
    let p = send(&w.app, "GET", &format!("/v1/profile/{}", w.configured.st.did), None, None).await.json();
    assert_eq!(p["org"]["name"], "taken");
    assert_eq!(p["org"]["source"], "configured");

    // A named identity can't ask for a second name.
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&acme), Some(json!({"name": "acme-two"}))).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert_eq!(r.json()["error"], "already_named");

    // Taking a name back: a configured one lives in the config.
    let r = send(&w.app, "DELETE", "/v1/admin/orgs/taken", Some(OPS), None).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    assert_eq!(send(&w.app, "DELETE", "/v1/admin/orgs/nope", Some(OPS), None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&w.app, "DELETE", "/v1/admin/orgs/acme", Some(&ada), None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(send(&w.app, "DELETE", "/v1/admin/orgs/acme", Some(OPS), None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(send(&w.app, "GET", "/orgs/acme", None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(send(&w.app, "GET", &format!("/v1/profile/{}", w.acme.st.did), None, None).await.json()["org"], Value::Null);
}

#[tokio::test]
async fn rejected_and_withdrawn_requests() {
    let w = world();
    let (ada, bob) = (token(&w, &w.ada).await, token(&w, &w.bob).await);

    let id = send(&w.app, "POST", "/v1/org-requests", Some(&ada), Some(json!({"name": "ada-co"}))).await.json()["id"].as_str().unwrap().to_string();
    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/reject"), None, Some(json!({"reason": "no"}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/reject"), Some(OPS), Some(json!({"reason": "x".repeat(501)}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "reasons are short: {}", r.text());
    let r = send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/reject"), Some(OPS), Some(json!({"reason": "Prove a domain first."}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["state"], "rejected");
    let seen = send(&w.app, "GET", &format!("/v1/org-requests/{id}"), Some(&ada), None).await.json();
    assert_eq!(seen["state"], "rejected");
    assert_eq!(seen["reason"], "Prove a domain first.");
    assert_eq!(send(&w.app, "POST", &format!("/v1/admin/org-requests/{id}/approve"), Some(OPS), Some(json!({}))).await.status, StatusCode::CONFLICT);
    assert_eq!(send(&w.app, "DELETE", &format!("/v1/org-requests/{id}"), Some(&ada), None).await.status, StatusCode::CONFLICT, "a decided request stays");
    assert_eq!(send(&w.app, "GET", "/orgs/ada-co", None, None).await.status, StatusCode::NOT_FOUND);

    // A rejected name is free again, and the identity may ask again.
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&bob), Some(json!({"name": "ada-co"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let bobs = r.json()["id"].as_str().unwrap().to_string();
    assert_eq!(send(&w.app, "DELETE", &format!("/v1/org-requests/{bobs}"), Some(&ada), None).await.status, StatusCode::NOT_FOUND, "only the asker withdraws");
    assert_eq!(send(&w.app, "DELETE", &format!("/v1/org-requests/{bobs}"), Some(&bob), None).await.status, StatusCode::NO_CONTENT);
    assert_eq!(send(&w.app, "GET", &format!("/v1/org-requests/{bobs}"), Some(&bob), None).await.status, StatusCode::NOT_FOUND);
    let r = send(&w.app, "POST", "/v1/org-requests", Some(&ada), Some(json!({"name": "ada-co", "note": "With a domain now."}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());

    let all = send(&w.app, "GET", "/v1/admin/org-requests?state=all", Some(OPS), None).await.json();
    assert_eq!(all["requests"].as_array().unwrap().len(), 2, "the rejected one and the new one");
    assert_eq!(send(&w.app, "GET", "/v1/admin/org-requests?state=nope", Some(OPS), None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(send(&w.app, "GET", "/admin/orgs", None, None).await.status, StatusCode::OK, "the queue page is a shell");
}
