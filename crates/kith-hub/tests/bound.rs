//! Access tokens bound to the session key (spec §3.5, `cnf.jkt`): a session login names
//! the key that signed it, so a resource server that takes requests signed by that key
//! can tell the token and the signature come from the same session. A delegated login
//! is not bound: its session key is the actor's, not the subject's.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use kith_core::kel::{new_inception, verify_log, Device, DeviceKind, KeyState};
use kith_core::keys::{KeyType, LocalSigner, VerifyOptions};
use kith_core::policy::SignerPolicy;
use kith_core::session::{Capability, DeviceSigner, SessionKey};
use kith_core::token::{verify_access_token, AccessClaims};
use kith_core::util::{now, random_id};
use kith_hub::{Hub, HubConfig, TT_DELEGATION, TT_SESSION};

const ISSUER: &str = "http://localhost:7777";
const AUD: &str = "zeroflip";

struct Person {
    st: KeyState,
    laptop: LocalSigner,
}

fn person(hub: &Hub) -> Person {
    let root = LocalSigner::generate(KeyType::Ed25519);
    let laptop = LocalSigner::generate(KeyType::Ed25519);
    let next = SignerPolicy::single(LocalSigner::generate(KeyType::Ed25519).id);
    let dev = Device {
        id: "laptop".into(),
        key: laptop.id.clone(),
        name: "laptop".into(),
        kind: DeviceKind::Software,
        aal: 1,
        caps: vec!["session".into()],
        rp_id: None,
        xkey: None,
    };
    let mut inc = new_inception(SignerPolicy::single(&root.id), &next, vec![dev]);
    inc.sign(&root).unwrap();
    inc.sign(&laptop).unwrap();
    let log = vec![inc];
    let st = verify_log(&log, &VerifyOptions::default()).unwrap();
    hub.put_kel(&st.did, log).unwrap();
    Person { st, laptop }
}

struct World {
    app: Router,
    hub: std::sync::Arc<Hub>,
    ada: Person,
    bob: Person,
}

fn world() -> World {
    let dir = std::env::temp_dir().join(format!("kith-bound-{}", random_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = HubConfig::new(ISSUER, dir.join("data"));
    cfg.bundle_path = Some(dir.join("bundle.json"));
    std::fs::write(dir.join("bundle.json"), r#"{"version": 1, "policies": ""}"#).unwrap();
    let hub = Hub::open(cfg).unwrap();
    let (ada, bob) = (person(&hub), person(&hub));
    let bundle = json!({
        "version": 1,
        "roles": {"operator": {"assume": {"members": [ada.st.did]}}},
        "policies": ""
    });
    std::fs::write(dir.join("bundle.json"), bundle.to_string()).unwrap();
    World { app: kith_hub::router(hub.clone()), hub, ada, bob }
}

fn session_key(p: &Person, ttl: i64) -> SessionKey {
    let dev = p.st.device("laptop").unwrap().clone();
    SessionKey::create(&p.st.did, &dev, DeviceSigner::Key(&p.laptop.secret), ttl).unwrap()
}

async fn exchange(w: &World, form: &[(&str, &str)]) -> (StatusCode, Value) {
    let body = form.iter().map(|(k, v)| format!("{k}={}", urlencoding(v))).collect::<Vec<_>>().join("&");
    let req = Request::post("/oauth/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap();
    let r = w.app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn urlencoding(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

async fn login(w: &World, sk: &SessionKey, extra: &[(&str, &str)]) -> AccessClaims {
    let tok = sk.session_token(ISSUER, json!({})).unwrap();
    let mut form = vec![("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", tok.as_str()), ("subject_token_type", TT_SESSION), ("audience", AUD)];
    form.extend_from_slice(extra);
    let (status, body) = exchange(w, &form).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    verify_access_token(body["access_token"].as_str().unwrap(), &w.hub.signer.jwks(), ISSUER, AUD, now()).unwrap()
}

#[tokio::test]
async fn a_session_login_is_bound_to_the_session_key() {
    let w = world();
    let sk = session_key(&w.ada, 3600);
    let c = login(&w, &sk, &[]).await;
    let jkt = sk.secret.public().jwk_thumbprint();
    assert_eq!(c.cnf, Some(json!({ "jkt": jkt })));
    assert_eq!(c.jkt(), Some(jkt.as_str()));
    c.check_bound(&sk.secret.public()).unwrap();

    // Another session of the same identity is another key, and does not match.
    let other = session_key(&w.ada, 3600);
    assert!(c.check_bound(&other.secret.public()).is_err());

    // Assuming a role is still a session login.
    let c = login(&w, &sk, &[("role", "operator")]).await;
    assert_eq!(c.jkt(), Some(jkt.as_str()));
}

#[tokio::test]
async fn a_bound_token_does_not_outlive_its_session_key() {
    let w = world();
    let sk = session_key(&w.ada, 200);
    let c = login(&w, &sk, &[]).await;
    let grant = kith_core::jws::decode(&sk.grant).unwrap();
    let grant_exp = grant.claims["exp"].as_i64().unwrap();
    assert!(c.exp <= grant_exp, "token exp {} is past the grant's {grant_exp}", c.exp);
}

#[tokio::test]
async fn a_delegated_login_is_not_bound() {
    let w = world();
    let ada = session_key(&w.ada, 3600);
    let bob = session_key(&w.bob, 3600);
    let caps = vec![Capability { action: "*".into(), resource: "*".into() }];
    let dtok = ada.delegate(&w.bob.st.did, ISSUER, caps, 600).unwrap();
    let actor = bob.session_token(ISSUER, json!({})).unwrap();
    let (status, body) = exchange(&w, &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &dtok), ("subject_token_type", TT_DELEGATION), ("actor_token", &actor), ("actor_token_type", TT_SESSION), ("audience", AUD)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let c = verify_access_token(body["access_token"].as_str().unwrap(), &w.hub.signer.jwks(), ISSUER, AUD, now()).unwrap();
    assert_eq!(c.cnf, None);
    assert!(c.check_bound(&bob.secret.public()).is_err(), "an unbound token binds no key");
}
