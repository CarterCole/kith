//! A native phone app (spec §7.16), driven through `kith-mobile` against a real hub: it
//! joins an identity made in the browser with a hardware key at AAL 3, starts a session
//! with it, signs in by challenge, and signs a computer in by QR code. The platform's key
//! store is `SoftwareSigner`, which answers in DER as Android and iOS do.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use kith_core::keys::{KeyType, LocalSigner};
use kith_core::util::{b64u, random_id, sha256};
use kith_core::webauthn;
use kith_hub::{Hub, HubConfig};
use kith_mobile::{DeviceKeySigner, KithError, SoftwareSigner};

const ISSUER: &str = "http://localhost:7777";

struct World {
    app: Router,
    _hub: Arc<Hub>,
}

fn world() -> World {
    let dir = std::env::temp_dir().join(format!("kith-phone-{}", random_id()));
    let mut cfg = HubConfig::new(ISSUER, dir);
    cfg.signup = true;
    let hub = Hub::open(cfg).unwrap();
    World { app: kith_hub::router(hub.clone()), _hub: hub }
}

struct Resp {
    status: StatusCode,
    body: Vec<u8>,
    headers: axum::http::HeaderMap,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn send(app: &Router, req: Request<Body>) -> Resp {
    let r = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = r.into_parts();
    Resp { status: parts.status, headers: parts.headers, body: body.collect().await.unwrap().to_bytes().to_vec() }
}

async fn get(app: &Router, uri: &str) -> Resp {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

/// What the app sends: it asks for JSON where a browser gets a page.
async fn get_json(app: &Router, uri: &str) -> Resp {
    send(app, Request::get(uri).header(header::ACCEPT, "application/json").body(Body::empty()).unwrap()).await
}

async fn post(app: &Router, uri: &str, body: &str, cookie: Option<&str>) -> Resp {
    let mut r = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    send(app, r.body(Body::from(body.to_string())).unwrap()).await
}

fn page_data(html: &str) -> Value {
    let start = html.find(r#"<script id="kith-data" type="application/json">"#).unwrap() + 47;
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

fn assertion(passkey: &LocalSigner, message: &str) -> Value {
    let (data, sig) = webauthn::soft_assert(&passkey.secret, "localhost", ISSUER, &sha256(message.as_bytes()), true, 1).unwrap();
    json!({"authenticator_data": data.authenticator_data, "client_data_json": data.client_data_json, "signature": b64u(sig)})
}

/// An identity made at /signup, its passkey, and the account page's cookie.
async fn sign_up(w: &World) -> (String, LocalSigner, String) {
    let passkey = LocalSigner::generate(KeyType::P256);
    let recovery = LocalSigner::generate(KeyType::P256);
    let begun = post(&w.app, "/v1/signup", "{}", None).await.json();
    let id = begun["id"].as_str().unwrap();
    let handle = begun["handle"].as_str().unwrap().to_string();
    let proposed = post(&w.app, &format!("/v1/signup/{id}/key"), &json!({"key": passkey.id, "recovery_key": recovery.id}).to_string(), None).await.json();
    let sig = webauthn::soft_sign_message(&passkey, "localhost", ISSUER, proposed["message"].as_str().unwrap().as_bytes()).unwrap();
    let done = post(&w.app, &format!("/v1/signup/{id}/sig"), &json!({"sig": sig}).to_string(), None).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    let did = done.json()["did"].as_str().unwrap().to_string();
    let d = page_data(&get(&w.app, "/whoami").await.text());
    let mut factor = assertion(&passkey, d["message"].as_str().unwrap());
    factor["type"] = json!("webauthn");
    let login = post(&w.app, "/whoami", &json!({"challenge_id": d["challenge_id"], "did": handle, "factors": [factor]}).to_string(), None).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let cookie = login.headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    (did, passkey, cookie)
}

async fn kel(w: &World, did: &str) -> String {
    let r = get(&w.app, &format!("/v1/kel/{did}")).await;
    assert_eq!(r.status, StatusCode::OK);
    r.text()
}

/// A phone that joined `did`: its key store and its device id.
struct Phone {
    signer: Arc<SoftwareSigner>,
    key: String,
    device_id: String,
}

async fn join(w: &World, did: &str, passkey: &LocalSigner, cookie: &str) -> Phone {
    let signer = SoftwareSigner::new();
    let key = signer.key_id();
    let opened = post(&w.app, "/v1/join", &kith_mobile::join_request_body(key.clone(), "pixel".into(), 3).unwrap(), None).await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.text());
    let id = opened.json()["id"].as_str().unwrap().to_string();

    // Nothing to sign until the identity claims it.
    let early = get(&w.app, &format!("/v1/join/{id}")).await.text();
    assert!(matches!(kith_mobile::check_join(early, "[]".into(), key.clone(), "pixel".into(), 3), Err(KithError::Refused { .. })));

    let claimed = post(&w.app, &format!("/v1/join/{id}/claim"), "{}", Some(cookie)).await;
    assert_eq!(claimed.status, StatusCode::OK, "{}", claimed.text());
    let status = get(&w.app, &format!("/v1/join/{id}")).await.text();
    assert_eq!(serde_json::from_str::<Value>(&status).unwrap()["device"]["fingerprint"], kith_mobile::fingerprint(key.clone()));

    // The app checks the event against what it asked for.
    for (name, aal) in [("pixel", 2), ("other", 3)] {
        let r = kith_mobile::check_join(status.clone(), kel(w, did).await, key.clone(), name.into(), aal);
        assert!(matches!(r, Err(KithError::Refused { .. })), "{name} {aal}");
    }
    let to_sign = kith_mobile::check_join(status.clone(), kel(w, did).await, key.clone(), "pixel".into(), 3).unwrap();
    assert_eq!(to_sign.did(), did);
    assert_eq!(to_sign.device_count(), 1);

    let pop = post(&w.app, &format!("/v1/join/{id}/pop"), &to_sign.sign(signer.clone()).unwrap(), None).await;
    assert_eq!(pop.status, StatusCode::OK, "{}", pop.text());
    let s: Value = serde_json::from_str(&status).unwrap();
    let approved = post(&w.app, &format!("/v1/join/{id}/approve"), &json!({"webauthn": assertion(passkey, s["message"].as_str().unwrap())}).to_string(), None).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text());
    assert_eq!(get(&w.app, &format!("/v1/join/{id}")).await.json()["state"], "done");

    let device_id = to_sign.device_id();
    kith_mobile::check_joined(kel(w, did).await, did.into(), device_id.clone(), key.clone()).unwrap();
    Phone { signer, key, device_id }
}

fn claims(token: &str) -> Value {
    kith_core::jws::decode(token).unwrap().claims
}

#[tokio::test]
async fn a_phone_joins_with_a_hardware_key_and_signs_in_at_aal3() {
    let w = world();
    let (did, passkey, cookie) = sign_up(&w).await;
    let phone = join(&w, &did, &passkey, &cookie).await;

    let st = kith_core::kel::verify_log(&serde_json::from_str::<Vec<kith_core::kel::Event>>(&kel(&w, &did).await).unwrap(), &Default::default()).unwrap();
    let dev = st.device(&phone.device_id).unwrap();
    assert_eq!((dev.kind, dev.aal), (kith_core::kel::DeviceKind::Hardware, 3));

    // A session: the grant is the device's, at AAL 3, and the hub takes it.
    let s = kith_mobile::start_session(kel(&w, &did).await, phone.device_id.clone(), phone.key.clone(), 600, phone.signer.clone()).unwrap();
    assert_eq!((s.did(), s.aal()), (did.clone(), 3));
    let form = s.token_exchange_form(ISSUER.into(), ISSUER.into()).unwrap();
    let body: String = form.iter().map(|f| format!("{}={}", f.name, urlencode(&f.value))).collect::<Vec<_>>().join("&");
    let r = send(&w.app, Request::post("/v1/oauth/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let c = claims(r.json()["access_token"].as_str().unwrap());
    assert_eq!(c["sub"], did);
    assert_eq!(c["aal"], 3);
    assert!(c["amr"].as_array().unwrap().contains(&json!("hwk")), "{c}");

    // A session the log doesn't back is refused before anything is signed.
    let other = SoftwareSigner::new();
    assert!(matches!(kith_mobile::start_session(kel(&w, &did).await, phone.device_id.clone(), other.key_id(), 600, other.clone()), Err(KithError::Refused { .. })));
    // The platform signing with another key is caught here, not at the hub.
    assert!(matches!(kith_mobile::start_session(kel(&w, &did).await, phone.device_id.clone(), phone.key.clone(), 600, other), Err(KithError::Signer { .. })));

    // Challenge login.
    let ch = post(&w.app, "/v1/auth/challenge", &json!({"did": did}).to_string(), None).await.json();
    let factor: Value = serde_json::from_str(&kith_mobile::sign_login(ch["message"].as_str().unwrap().into(), did.clone(), phone.key.clone(), phone.signer.clone()).unwrap()).unwrap();
    let r = post(&w.app, "/v1/auth/verify", &json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [factor]}).to_string(), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(claims(r.json()["access_token"].as_str().unwrap())["aal"], 3);

    // It won't sign a grant's signing input passed off as a challenge.
    let grant_input = s.grant().rsplit_once('.').unwrap().0.to_string();
    assert!(matches!(kith_mobile::sign_login(grant_input, did.clone(), phone.key.clone(), phone.signer.clone()), Err(KithError::Refused { .. })));
}

#[tokio::test]
async fn a_phone_app_signs_the_account_page_in_by_qr_code_capped_at_aal2() {
    let w = world();
    let (did, passkey, cookie) = sign_up(&w).await;
    let phone = join(&w, &did, &passkey, &cookie).await;

    let h = post(&w.app, "/v1/handoff", "{}", None).await.json();
    let (id, url) = (h["id"].as_str().unwrap(), h["url"].as_str().unwrap());

    // The app reads the page as JSON.
    let page = get_json(&w.app, &format!("/handoff/{id}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(page.headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("application/json"));
    assert_eq!(get(&w.app, &format!("/v1/handoff/{id}")).await.json()["state"], "scanned");

    // Only this hub's links.
    assert!(matches!(kith_mobile::check_handoff("https://other.example".into(), url.into(), page.text()), Err(KithError::Refused { .. })));
    let x = kith_mobile::check_handoff(ISSUER.into(), url.into(), page.text()).unwrap();
    assert_eq!((x.id(), x.max_aal()), (id.to_string(), 2));

    let body = x.approve_body(did.clone(), phone.key.clone(), phone.signer.clone()).unwrap();
    let r = post(&w.app, &format!("/v1/handoff/{id}/approve"), &body, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(get(&w.app, &format!("/v1/handoff/{id}")).await.json()["state"], "approved");

    let fin = post(&w.app, &format!("/v1/handoff/{id}/finish"), &json!({"secret": h["secret"]}).to_string(), None).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.text());
    let cookie = fin.headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
    let r = send(&w.app, Request::get("/whoami").header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await;
    let session = &page_data(&r.text())["session"];
    assert_eq!(session["aal"], 2, "the AAL 3 device, capped: {session}");
    assert!(session["amr"].as_array().unwrap().contains(&json!("hwk")), "{session}");
}

#[tokio::test]
async fn an_unknown_handoff_is_json_not_found_for_the_app() {
    let w = world();
    let r = get_json(&w.app, "/handoff/nope").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.json()["error"].is_string(), "{}", r.text());
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[test]
fn the_software_signer_answers_in_der_like_the_platforms() {
    let s = SoftwareSigner::new();
    let der = s.sign(b"x".to_vec()).unwrap();
    assert_eq!(der[0], 0x30);
}
