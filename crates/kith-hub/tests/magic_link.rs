//! Magic sign-in links and the verification link in the code email (spec 7.8.2, 7.4.2).
//! Messages go to an outbox file instead of AWS.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use kith_core::kel::{new_inception, verify_log, Device, DeviceKind, KeyState};
use kith_core::keys::{KeyType, LocalSigner, VerifyOptions};
use kith_core::policy::SignerPolicy;
use kith_core::session::{DeviceSigner, SessionKey};
use kith_core::util::{b64u, random_id, sha256};
use kith_core::webauthn;
use kith_hub::contacts::Delivery;
use kith_hub::oidc::{Client, Consent};
use kith_hub::{Hub, HubConfig, TT_SESSION};

const ISSUER: &str = "http://localhost:7777";
const ORIGIN: &str = "http://localhost:7777";
const APP_CB: &str = "http://localhost:3000/cb";
const ADA_MAIL: &str = "mailto:ada@example.com";

struct Person {
    st: KeyState,
    laptop: LocalSigner,
    tablet: LocalSigner,
    #[allow(dead_code)]
    passkey: LocalSigner,
}

struct World {
    app: Router,
    hub: Arc<Hub>,
    outbox: PathBuf,
}

fn device(id: &str, key: &LocalSigner, kind: DeviceKind, caps: &[&str]) -> Device {
    Device {
        id: id.into(),
        key: key.id.clone(),
        name: id.into(),
        kind,
        aal: if kind == DeviceKind::Passkey { 2 } else { 1 },
        caps: caps.iter().map(|c| c.to_string()).collect(),
        rp_id: (kind == DeviceKind::Passkey).then(|| "localhost".into()),
        xkey: None,
    }
}

/// An identity with a laptop that may link aliases, a tablet that may only sign in,
/// and a passkey for the browser.
fn person(hub: &Hub) -> Person {
    person_with(hub, &["session"])
}

/// The same, with the passkey's capabilities chosen.
fn person_with(hub: &Hub, passkey_caps: &[&str]) -> Person {
    let root = LocalSigner::generate(KeyType::Ed25519);
    let laptop = LocalSigner::generate(KeyType::Ed25519);
    let tablet = LocalSigner::generate(KeyType::Ed25519);
    let passkey = LocalSigner::generate(KeyType::P256);
    let next = SignerPolicy::single(LocalSigner::generate(KeyType::Ed25519).id);
    let mut inc = new_inception(
        SignerPolicy::single(&root.id),
        &next,
        vec![
            device("laptop", &laptop, DeviceKind::Software, &["session", "alias"]),
            device("tablet", &tablet, DeviceKind::Software, &["session"]),
            device("phone", &passkey, DeviceKind::Passkey, passkey_caps),
        ],
    );
    inc.sign(&root).unwrap();
    inc.sign(&laptop).unwrap();
    inc.sign(&tablet).unwrap();
    let msg = inc.signing_message().unwrap();
    inc.add_sig(webauthn::soft_sign_message(&passkey, "localhost", ORIGIN, &msg).unwrap());
    let log = vec![inc];
    let st = verify_log(&log, &VerifyOptions::default()).unwrap();
    hub.put_kel(&st.did, log).unwrap();
    Person { st, laptop, tablet, passkey }
}

fn world_with(configure: impl FnOnce(&mut HubConfig)) -> World {
    let dir = std::env::temp_dir().join(format!("kith-contacts-{}", random_id()));
    let outbox = dir.join("outbox.jsonl");
    let mut cfg = HubConfig::new(ISSUER, dir.join("data"));
    cfg.contacts.delivery = Delivery::Outbox(outbox.clone());
    cfg.clients = vec![Client { client_id: "app".into(), redirect_uris: vec![APP_CB.into()], name: Some("Demo App".into()), consent: Consent::Implied, ..Default::default() }];
    configure(&mut cfg);
    let hub = Hub::open(cfg).unwrap();
    World { app: kith_hub::router(hub.clone()), hub, outbox }
}

fn world() -> World {
    world_with(|_| {})
}

struct Resp {
    status: StatusCode,
    body: Vec<u8>,
    cookie: Option<String>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn call(app: &Router, method: &str, uri: &str, auth: Option<&str>, body: Option<Value>) -> Resp {
    call_from(app, "10.0.0.1", method, uri, auth, body).await
}

async fn call_from(app: &Router, ip: &str, method: &str, uri: &str, auth: Option<&str>, body: Option<Value>) -> Resp {
    call_with(app, ip, method, uri, auth.map(|a| (header::AUTHORIZATION, a)), body).await
}

async fn call_with(app: &Router, ip: &str, method: &str, uri: &str, extra: Option<(header::HeaderName, &str)>, body: Option<Value>) -> Resp {
    let mut b = Request::builder().method(method).uri(uri).extension(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 4000)));
    if let Some((k, v)) = extra {
        b = b.header(k, v);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let r = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let status = r.status();
    let cookie = r.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
    Resp { status, cookie, body: r.into_body().collect().await.unwrap().to_bytes().to_vec() }
}

async fn post_form(app: &Router, uri: &str, form: &[(&str, &str)]) -> Resp {
    let body = form.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&");
    let req = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let location = r.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string());
    let mut body = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    if let Some(l) = location {
        body = l.into_bytes();
    }
    Resp { status, body, cookie: None }
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// A hub token from one of the person's device keys, as the CLI gets one.
async fn bearer(w: &World, p: &Person, device: &str) -> String {
    let key = if device == "laptop" { &p.laptop } else { &p.tablet };
    let dev = p.st.device(device).unwrap().clone();
    let sk = SessionKey::create(&p.st.did, &dev, DeviceSigner::Key(&key.secret), 3600).unwrap();
    let st_tok = sk.session_token(ISSUER, json!({})).unwrap();
    let tok = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &st_tok), ("subject_token_type", TT_SESSION)]).await.json();
    format!("Bearer {}", tok["access_token"].as_str().expect("access token"))
}

/// Every message the hub sent to `to`, oldest first.
fn sent_to(w: &World, to: &str) -> Vec<Value> {
    std::fs::read_to_string(&w.outbox).unwrap_or_default().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|m| m["to"] == to).collect()
}

/// The code in the last message to `to`.
fn last_code(w: &World, to: &str) -> String {
    let m = sent_to(w, to).pop().unwrap_or_else(|| panic!("nothing was sent to {to}"));
    let body = m["body"].as_str().unwrap();
    body.split(|c: char| !c.is_ascii_digit()).find(|t| t.len() == 6).expect("a six-digit code").to_string()
}

async fn verify_contact(w: &World, auth: &str, address: &str) -> Value {
    let r = call(&w.app, "POST", "/v1/contacts", Some(auth), Some(json!({"address": address}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let normal = r.json()["address"].as_str().unwrap().to_string();
    let r = call(&w.app, "POST", "/v1/contacts/confirm", Some(auth), Some(json!({"address": address, "code": last_code(w, &normal)}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json()
}

fn query(url: &str) -> HashMap<String, String> {
    url.split_once('?').map(|(_, q)| q).unwrap_or_default().split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn page_data(html: &str) -> Value {
    let start = html.find(r#"<script id="kith-data" type="application/json">"#).unwrap() + 47;
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

fn id_claims(tokens: &Value) -> Value {
    kith_core::jws::decode(tokens["id_token"].as_str().unwrap()).unwrap().claims
}

/// The link in the last message to `to`, as the path and query the browser would open.
fn last_link(w: &World, to: &str) -> String {
    let m = sent_to(w, to).pop().unwrap_or_else(|| panic!("nothing was sent to {to}"));
    let body = m["body"].as_str().unwrap().to_string();
    let start = body.find("/oauth/login/link?t=").expect("a sign-in link");
    body[start..].split(|c: char| c.is_whitespace()).next().unwrap().to_string()
}

/// Wait for the message the hub sends after it has answered.
async fn mail_after(w: &World, to: &str, before: usize) {
    for _ in 0..100 {
        if sent_to(w, to).len() > before {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no message reached {to}");
}

/// Open the sign-in page and return its data and a PKCE verifier.
async fn begin(w: &World) -> (Value, String) {
    let verifier = format!("{}{}", random_id(), random_id());
    let challenge = b64u(sha256(verifier.as_bytes()));
    let url = format!("/oauth/authorize?response_type=code&client_id=app&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256", enc(APP_CB));
    let page = call(&w.app, "GET", &url, None, None).await;
    (page_data(&page.text()), verifier)
}

#[tokio::test]
async fn sign_in_links_are_off_unless_the_hub_turns_them_on() {
    let w = world();
    let (d, _) = begin(&w).await;
    assert_ne!(d["magic_link"], true, "the page does not offer it");
    let r = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "ada@example.com"}))).await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text());
    assert!(sent_to(&w, ADA_MAIL).is_empty());
}

#[tokio::test]
async fn an_emailed_link_signs_in_once_in_the_browser_that_asked() {
    let w = world_with(|c| c.contacts.magic_links = true);
    let ada = person(&w.hub);
    let auth = bearer(&w, &ada, "laptop").await;
    verify_contact(&w, &auth, ADA_MAIL).await;

    let (d, verifier) = begin(&w).await;
    assert_eq!(d["magic_link"], true);
    let before = sent_to(&w, ADA_MAIL).len();
    let r = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "Ada@Example.com"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let browser = r.cookie.clone().expect("a cookie that ties the link to this browser");
    mail_after(&w, ADA_MAIL, before).await;
    assert_eq!(sent_to(&w, ADA_MAIL).len(), before + 1);
    let link = last_link(&w, ADA_MAIL);

    // Opening the link only shows a button: mail scanners that fetch links spend nothing.
    for _ in 0..2 {
        let page = call(&w.app, "GET", &link, None, None).await;
        assert_eq!(page.status, StatusCode::OK);
    }
    let t = query(&link)["t"].clone();

    // Another browser, without the cookie, is refused and does not use the link up.
    let r = call(&w.app, "POST", "/oauth/login/link", None, Some(json!({"t": t}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    let r = call_with(&w.app, "10.0.0.1", "POST", "/oauth/login/link", Some((header::COOKIE, &browser)), Some(json!({"t": t}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let session = r.cookie.clone().expect("the hub session");
    let redirect = r.json()["redirect"].as_str().unwrap().to_string();
    let code = query(&redirect)["code"].clone();
    let tok = post_form(&w.app, "/oauth/token", &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", APP_CB), ("code_verifier", &verifier), ("client_id", "app")]).await;
    assert_eq!(tok.status, StatusCode::OK, "{}", tok.text());
    let id = id_claims(&tok.json());
    assert_eq!(id["sub"], ada.st.did);
    assert_eq!(id["amr"], json!(["email"]));

    // Once.
    let r = call_with(&w.app, "10.0.0.1", "POST", "/oauth/login/link", Some((header::COOKIE, &browser)), Some(json!({"t": t}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    // The hub session lets the next app in without asking again, but a mailbox alone
    // does not manage the account.
    let me = call_with(&w.app, "10.0.0.1", "GET", "/whoami", Some((header::COOKIE, &session)), None).await;
    assert_eq!(page_data(&me.text())["signed_in"], false, "a mailbox is not a way to manage an identity");

    // The session lasts only while the address is still the account's.
    let sso = |w: &World, session: String| {
        let app = w.app.clone();
        async move {
            let challenge = b64u(sha256(b"v"));
            let url = format!("/oauth/authorize?response_type=code&client_id=app&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256", enc(APP_CB));
            let req = Request::get(url).header(header::COOKIE, session).extension(ConnectInfo(SocketAddr::new("10.0.0.1".parse().unwrap(), 4000))).body(Body::empty()).unwrap();
            let r = app.oneshot(req).await.unwrap();
            r.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_string())
        }
    };
    assert!(sso(&w, session.clone()).await.is_some_and(|l| l.starts_with(APP_CB)), "single sign-on while the address holds");
    call(&w.app, "DELETE", "/v1/contacts", Some(&auth), Some(json!({"address": ADA_MAIL}))).await;
    assert!(sso(&w, session.clone()).await.is_none(), "the page asks again once the address is gone");
}

#[tokio::test]
async fn asking_for_a_link_does_not_say_whether_the_address_has_an_account() {
    let w = world_with(|c| c.contacts.magic_links = true);
    let ada = person(&w.hub);
    let auth = bearer(&w, &ada, "laptop").await;
    verify_contact(&w, &auth, ADA_MAIL).await;
    let (d, _) = begin(&w).await;

    let known = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "ada@example.com"}))).await;
    let unknown = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "nobody@example.com"}))).await;
    assert_eq!((known.status, known.json()), (unknown.status, unknown.json()));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(sent_to(&w, "mailto:nobody@example.com").is_empty(), "nothing goes to a stranger");

    let bad = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "not an address"}))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let gone = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": "nope", "email": "ada@example.com"}))).await;
    assert_eq!(gone.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_link_for_an_address_whose_holder_changed_does_not_sign_in() {
    let w = world_with(|c| c.contacts.magic_links = true);
    let ada = person(&w.hub);
    let bob = person(&w.hub);
    let auth_a = bearer(&w, &ada, "laptop").await;
    let auth_b = bearer(&w, &bob, "laptop").await;
    verify_contact(&w, &auth_a, ADA_MAIL).await;
    let (d, _) = begin(&w).await;
    let r = call(&w.app, "POST", "/oauth/login/email", None, Some(json!({"request_id": d["request_id"], "email": "ada@example.com"}))).await;
    let browser = r.cookie.clone().unwrap();
    mail_after(&w, ADA_MAIL, 1).await;
    let t = query(&last_link(&w, ADA_MAIL))["t"].clone();
    // Whoever proves control last holds the address (spec 7.8.2).
    verify_contact(&w, &auth_b, ADA_MAIL).await;
    let r = call_with(&w.app, "10.0.0.1", "POST", "/oauth/login/link", Some((header::COOKIE, &browser)), Some(json!({"t": t}))).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

#[tokio::test]
async fn the_code_email_carries_a_link_that_opens_the_account_page_with_the_code() {
    let w = world();
    let ada = person(&w.hub);
    let auth = bearer(&w, &ada, "laptop").await;
    call(&w.app, "POST", "/v1/contacts", Some(&auth), Some(json!({"address": "ada@example.com"}))).await;
    let body = sent_to(&w, ADA_MAIL)[0]["body"].as_str().unwrap().to_string();
    let code = last_code(&w, ADA_MAIL);
    let want = format!("{ISSUER}/whoami#verify={code}:ada%40example.com");
    assert!(body.contains(&want), "{body}");
}

#[tokio::test]
async fn only_a_caller_who_may_link_an_alias_can_verify_an_email_that_signs_in() {
    let w = world_with(|c| c.contacts.magic_links = true);
    let ada = person(&w.hub);
    let weak = bearer(&w, &ada, "tablet").await;
    let r = call(&w.app, "POST", "/v1/contacts", Some(&weak), Some(json!({"address": "ada@example.com"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert!(sent_to(&w, ADA_MAIL).is_empty());
    let r = call(&w.app, "POST", "/v1/contacts/confirm", Some(&weak), Some(json!({"address": "ada@example.com", "code": "000000"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let strong = bearer(&w, &ada, "laptop").await;
    verify_contact(&w, &strong, ADA_MAIL).await;

    // Without links the address signs nobody in, so any signed-in caller may verify it.
    let w = world();
    let ada = person(&w.hub);
    let weak = bearer(&w, &ada, "tablet").await;
    verify_contact(&w, &weak, ADA_MAIL).await;
}
