//! End-to-end OpenID Connect tests against the hub router (in process), using real
//! WebAuthn assertions from the software authenticator.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde_json::{json, Value};
use sha2::Sha256;
use tower::ServiceExt;

use kith_core::kel::{
    new_inception, next_event, verify_log, Device, DeviceKind, EventBody, KeyState,
};
use kith_core::keys::{KeyType, LocalSigner, PublicKey, VerifyOptions};
use kith_core::policy::SignerPolicy;
use kith_core::session::{Capability, DeviceSigner, SessionKey};
use kith_core::util::{b64u, b64u_decode, now, sha256};
use kith_core::{jws, totp, webauthn};
use kith_hub::jwe;
use kith_hub::oidc::{Client, Consent, SubjectType, BACKCHANNEL_LOGOUT_EVENT};
use kith_hub::{Hub, HubConfig, RateLimit, TT_SESSION};

const ISSUER: &str = "http://localhost:7777";
const ORIGIN: &str = "http://localhost:7777";
const APP_CB: &str = "http://localhost:3000/cb";
const PW_CB: &str = "https://pw.example/cb";

struct World {
    dir: std::path::PathBuf,
    cfg: HubConfig,
    app: Router,
    hub: Arc<Hub>,
    root: LocalSigner,
    passkey: LocalSigner,
    laptop: LocalSigner,
    st: KeyState,
    log: Vec<kith_core::kel::Event>,
}

fn device(id: &str, key: &LocalSigner, kind: DeviceKind, aal: u8) -> Device {
    Device {
        id: id.into(),
        key: key.id.clone(),
        name: id.into(),
        kind,
        aal,
        caps: vec!["session".into()],
        rp_id: (kind == DeviceKind::Passkey).then(|| "localhost".into()),
        xkey: None,
    }
}

fn world() -> World {
    world_with(|_| {})
}

/// A hub with one identity and the two standard clients; `configure` can add more.
fn world_with(configure: impl FnOnce(&mut HubConfig)) -> World {
    let dir = std::env::temp_dir().join(format!("kith-oidc-{}", kith_core::util::random_id()));
    let root = LocalSigner::generate(KeyType::Ed25519);
    let passkey = LocalSigner::generate(KeyType::P256);
    let laptop = LocalSigner::generate(KeyType::Ed25519);
    let next = SignerPolicy::single(LocalSigner::generate(KeyType::Ed25519).id);
    let mut inc = new_inception(
        SignerPolicy::single(&root.id),
        &next,
        vec![
            device("phone", &passkey, DeviceKind::Passkey, 2),
            device("laptop", &laptop, DeviceKind::Software, 1),
        ],
    );
    inc.sign(&root).unwrap();
    let msg = inc.signing_message().unwrap();
    inc.add_sig(webauthn::soft_sign_message(&passkey, "localhost", ORIGIN, &msg).unwrap());
    inc.sign(&laptop).unwrap();
    let log = vec![inc];
    let st = verify_log(&log, &VerifyOptions::default()).unwrap();

    std::fs::create_dir_all(&dir).unwrap();
    let bundle = json!({
        "version": 1,
        "groups": {
            "staff": {"rule": "principal has email && principal.email like \"*@acme.test\""},
            "strong": {"rule": "principal.aal >= 2"}
        },
        "roles": {"admin": {"members": ["group:strong"]}},
        "directory": {(st.did.clone()): {"attrs": {"email": "ada@acme.test", "name": "Ada"}}},
        "policies": ""
    });
    std::fs::write(dir.join("bundle.json"), bundle.to_string()).unwrap();

    let mut cfg = HubConfig::new(ISSUER, dir.join("data"));
    cfg.bundle_path = Some(dir.join("bundle.json"));
    cfg.clients = vec![
        Client {
            client_id: "app".into(),
            client_secret: None,
            redirect_uris: vec![APP_CB.into()],
            name: Some("Demo App".into()),
            audience: Some("api://demo".into()),
            post_logout_redirect_uris: vec!["http://localhost:3000/".into()],
            consent: Consent::Implied,
            ..Default::default()
        },
        // The same app, but the user is asked before anything is shared.
        Client {
            client_id: "ask".into(),
            redirect_uris: vec![APP_CB.into()],
            name: Some("Asking App".into()),
            ..Default::default()
        },
        Client {
            client_id: "pw".into(),
            client_secret: Some("s3cret".into()),
            redirect_uris: vec![PW_CB.into()],
            name: None,
            audience: None,
            subject_type: SubjectType::Pairwise,
            id_token_signed_response_alg: "EdDSA".into(),
            consent: Consent::Implied,
            ..Default::default()
        },
    ];
    configure(&mut cfg);
    let hub = Hub::open(cfg.clone()).unwrap();
    hub.put_kel(&st.did, log.clone()).unwrap();
    World {
        dir,
        cfg,
        app: kith_hub::router(hub.clone()),
        hub,
        root,
        passkey,
        laptop,
        st,
        log,
    }
}

impl World {
    /// Open the same data directory again, as a restart of the hub process would.
    fn restart(&mut self) {
        self.hub = Hub::open(self.cfg.clone()).unwrap();
        self.app = kith_hub::router(self.hub.clone());
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_string()
    }
    fn cookie(&self) -> Option<String> {
        self.headers
            .get(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
    }
}

async fn send(app: &Router, req: Request<Body>) -> Resp {
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    Resp {
        status,
        headers,
        body,
    }
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Resp {
    let mut b = Request::get(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    send(app, b.body(Body::empty()).unwrap()).await
}

async fn post_json(app: &Router, uri: &str, body: Value) -> Resp {
    post_json_with(app, uri, body, &[]).await
}

async fn post_json_with(
    app: &Router,
    uri: &str,
    body: Value,
    headers: &[(header::HeaderName, &str)],
) -> Resp {
    let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    for (k, v) in headers {
        b = b.header(k, *v);
    }
    send(app, b.body(Body::from(body.to_string())).unwrap()).await
}

async fn post_form(app: &Router, uri: &str, form: &[(&str, &str)], basic: Option<&str>) -> Resp {
    let body = form
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut b =
        Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(basic) = basic {
        use base64::Engine;
        b = b.header(
            header::AUTHORIZATION,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(basic)
            ),
        );
    }
    send(app, b.body(Body::from(body)).unwrap()).await
}

/// Any request: method, headers, the client address the server would see, a JSON body.
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(header::HeaderName, &str)],
    ip: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(k, *v);
    }
    if let Some(ip) = ip {
        b = b.extension(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 4000)));
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    send(app, b.body(body).unwrap()).await
}

/// A hub (aud = issuer) access token, the way the CLI gets one: a session chain
/// from a device key, exchanged at the token endpoint.
async fn hub_bearer(w: &World, device: &str, key: &LocalSigner) -> String {
    let dev = w.st.device(device).unwrap().clone();
    let sk = SessionKey::create(&w.st.did, &dev, DeviceSigner::Key(&key.secret), 3600).unwrap();
    let st_tok = sk.session_token(ISSUER, json!({})).unwrap();
    let tok = post_form(
        &w.app,
        "/oauth/token",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &st_tok),
            ("subject_token_type", TT_SESSION),
        ],
        None,
    )
    .await
    .json();
    format!(
        "Bearer {}",
        tok["access_token"].as_str().expect("access token")
    )
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn query(url: &str) -> HashMap<String, String> {
    url.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| {
            (
                k.to_string(),
                v.replace("%3A", ":")
                    .replace("%2F", "/")
                    .replace("%20", " "),
            )
        })
        .collect()
}

fn page_data(html: &str) -> Value {
    let start = html
        .find(r#"<script id="kith-data" type="application/json">"#)
        .unwrap()
        + 47;
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

fn pkce() -> (String, String) {
    let verifier = format!(
        "{}{}",
        kith_core::util::random_id(),
        kith_core::util::random_id()
    );
    let challenge = b64u(sha256(verifier.as_bytes()));
    (verifier, challenge)
}

fn authorize_url(client: &str, cb: &str, challenge: &str, extra: &str) -> String {
    authorize_scoped(
        client,
        cb,
        challenge,
        "openid profile email groups offline_access",
        extra,
    )
}

fn authorize_scoped(client: &str, cb: &str, challenge: &str, scope: &str, extra: &str) -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id={client}&redirect_uri={}&scope={}&state=st8&nonce=n0nce&code_challenge={challenge}&code_challenge_method=S256{extra}",
        enc(cb),
        enc(scope)
    )
}

async fn redeem(
    w: &World,
    client: &str,
    redirect: &str,
    verifier: &str,
    basic: Option<&str>,
) -> Value {
    let code = query(redirect)["code"].clone();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", APP_CB),
        ("code_verifier", verifier),
    ];
    if basic.is_none() {
        form.push(("client_id", client));
    }
    let r = post_form(&w.app, "/oauth/token", &form, basic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json()
}

/// Answer the login page's challenge with the passkey (username-less: no device id).
fn passkey_factor(passkey: &LocalSigner, message: &str, origin: &str) -> Value {
    let (data, sig) = webauthn::soft_assert(
        &passkey.secret,
        "localhost",
        origin,
        &sha256(message.as_bytes()),
        true,
        1,
    )
    .unwrap();
    json!({"type": "webauthn", "authenticator_data": data.authenticator_data, "client_data_json": data.client_data_json, "signature": b64u(sig)})
}

async fn login_with_passkey(w: &World, page: &Resp, passkey: &LocalSigner) -> Resp {
    let d = page_data(&page.text());
    post_json(
        &w.app,
        "/oauth/login",
        json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": w.st.did, "factors": [passkey_factor(passkey, d["message"].as_str().unwrap(), ORIGIN)]}),
    )
    .await
}

fn verify_rs256(jwks: &Value, token: &str) -> Value {
    let t = jws::decode(token).unwrap();
    assert_eq!(t.header["alg"], "RS256");
    let k = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == t.header["kid"])
        .unwrap();
    let n = BigUint::from_bytes_be(&b64u_decode(k["n"].as_str().unwrap()).unwrap());
    let e = BigUint::from_bytes_be(&b64u_decode(k["e"].as_str().unwrap()).unwrap());
    let vk = VerifyingKey::<Sha256>::new(RsaPublicKey::new(n, e).unwrap());
    vk.verify(
        t.signing_input.as_bytes(),
        &Signature::try_from(t.signature.as_slice()).unwrap(),
    )
    .unwrap();
    t.claims
}

#[tokio::test]
async fn discovery_advertises_oidc() {
    let w = world();
    let d = get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json();
    assert_eq!(d["issuer"], ISSUER);
    assert_eq!(
        d["authorization_endpoint"],
        format!("{ISSUER}/oauth/authorize")
    );
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let kinds: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kty"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["OKP", "RSA"]);
}

#[tokio::test]
async fn code_flow_sso_refresh_and_revocation() {
    let w = world();
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();

    // 1. authorize → login page (with a strict CSP)
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("script-src 'nonce-"));
    let d = page_data(&page.text());
    assert_eq!(d["client_name"], "Demo App");

    // 2. username-less passkey login → redirect with code, SSO cookie
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let cookie = r.cookie().expect("session cookie");
    let redirect = r.json()["redirect"].as_str().unwrap().to_string();
    assert!(redirect.starts_with(APP_CB));
    let q = query(&redirect);
    assert_eq!(q["state"], "st8");
    assert_eq!(q["iss"], ISSUER);

    // 3. token: a wrong verifier fails and spends that code; the right verifier succeeds once, with a fresh code
    let code = q["code"].clone();
    let bad = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", "wrong"),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert_eq!(bad.json()["error"], "invalid_grant");

    let page = get(
        &w.app,
        &authorize_url("app", APP_CB, &challenge, ""),
        Some(&cookie),
    )
    .await;
    assert_eq!(
        page.status,
        StatusCode::SEE_OTHER,
        "SSO: no login page the second time"
    );
    let code = query(&page.location())["code"].clone();
    let tok = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &verifier),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert_eq!(tok.status, StatusCode::OK, "{}", tok.text());
    assert_eq!(tok.headers[header::CACHE_CONTROL], "no-store");
    let tok = tok.json();
    let replay = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &verifier),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert_eq!(
        replay.json()["error"],
        "invalid_grant",
        "codes are single use"
    );

    // 4. ID token: RS256, audience, nonce, assurance, scoped claims
    let id = verify_rs256(&jwks, tok["id_token"].as_str().unwrap());
    assert_eq!(id["iss"], ISSUER);
    assert_eq!(id["aud"], "app");
    assert_eq!(id["sub"], w.st.did);
    assert_eq!(id["nonce"], "n0nce");
    assert_eq!(id["acr"], "urn:kith:acr:aal2");
    assert_eq!(id["email"], "ada@acme.test");
    assert_eq!(id["name"], "Ada");
    assert_eq!(id["groups"], json!(["staff", "strong"]));
    assert_eq!(id["roles"], json!(["admin"]));

    // 5. access token: RFC 9068, for the client's API audience
    let at = kith_core::token::verify_access_token(
        tok["access_token"].as_str().unwrap(),
        &jwks,
        ISSUER,
        "api://demo",
        kith_core::util::now(),
    )
    .unwrap();
    assert_eq!(at.client_id.as_deref(), Some("app"));
    assert_eq!(at.dev.as_deref(), Some("phone"));

    // 6. userinfo
    let ui = send(
        &w.app,
        Request::get("/oauth/userinfo")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", tok["access_token"].as_str().unwrap()),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ui.json()["email"], "ada@acme.test");

    // 7. refresh rotates; the old refresh token is dead
    let rt = tok["refresh_token"].as_str().unwrap().to_string();
    let r2 = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt),
            ("client_id", "app"),
        ],
        None,
    )
    .await
    .json();
    assert!(r2["access_token"].is_string() && r2["refresh_token"].is_string());
    let again = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert_eq!(again.json()["error"], "invalid_grant");

    // 8. revoke the phone in the KEL: refresh and SSO both stop working
    let mut ev = next_event(
        &w.st,
        EventBody::RevokeDevice {
            device_id: "phone".into(),
            reason: Some("lost".into()),
        },
    );
    ev.sign(&w.root).unwrap();
    let mut log = w.log.clone();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();
    let dead = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", r2["refresh_token"].as_str().unwrap()),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert!(dead.json()["error_description"]
        .as_str()
        .unwrap()
        .contains("revoked"));
    let page = get(
        &w.app,
        &authorize_url("app", APP_CB, &challenge, ""),
        Some(&cookie),
    )
    .await;
    assert_eq!(
        page.status,
        StatusCode::OK,
        "revoked device's SSO session is not reused"
    );
}

#[tokio::test]
async fn prompt_none_step_up_and_errors() {
    let w = world();
    let (_, challenge) = pkce();

    let r = get(
        &w.app,
        &authorize_url("app", APP_CB, &challenge, "&prompt=none"),
        None,
    )
    .await;
    assert_eq!(query(&r.location())["error"], "login_required");

    let r = get(&w.app, "/oauth/authorize?response_type=code&client_id=app&redirect_uri=http%3A%2F%2Fevil.example%2Fcb&scope=openid&code_challenge=x&code_challenge_method=S256", None).await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "unregistered redirect_uri never redirects"
    );

    let r = get(&w.app, "/oauth/authorize?response_type=code&client_id=app&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcb&scope=openid&state=s", None).await;
    assert_eq!(
        query(&r.location())["error"],
        "invalid_request",
        "PKCE is mandatory"
    );

    // acr_values aal3: the AAL2 passkey is not enough → step_up_required with a fresh challenge
    let page = get(
        &w.app,
        &authorize_url(
            "app",
            APP_CB,
            &challenge,
            "&acr_values=urn%3Akith%3Aacr%3Aaal3",
        ),
        None,
    )
    .await;
    assert_eq!(page_data(&page.text())["min_aal"], 3);
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let j = r.json();
    assert_eq!(j["error"], "step_up_required");
    assert_eq!(
        (j["aal"].as_u64(), j["required_aal"].as_u64()),
        (Some(2), Some(3))
    );
    assert!(j["challenge_id"].is_string() && j["message"].is_string());
    assert_eq!(j["totp"], false, "no authenticator enrolled, so the page won't ask for a code");

    // A passkey that isn't this identity's is rejected (and gets a retry challenge).
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let r = login_with_passkey(&w, &page, &LocalSigner::generate(KeyType::P256)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.json()["challenge_id"].is_string());

    // Wrong origin (phishing site relaying the challenge) is rejected.
    let d = page_data(&page.text());
    let evil = post_json(&w.app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": r.json()["challenge_id"], "did": w.st.did, "factors": [passkey_factor(&w.passkey, r.json()["message"].as_str().unwrap(), "https://evil.example")]})).await;
    assert_eq!(evil.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pairwise_confidential_client() {
    let w = world();
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let mut subs = vec![];
    for _ in 0..2 {
        let (verifier, challenge) = pkce();
        let page = get(&w.app, &authorize_url("pw", PW_CB, &challenge, ""), None).await;
        let r = login_with_passkey(&w, &page, &w.passkey).await;
        let code = query(r.json()["redirect"].as_str().unwrap())["code"].clone();
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", PW_CB),
            ("code_verifier", verifier.as_str()),
        ];
        assert_eq!(
            post_form(&w.app, "/oauth/token", &form, Some("pw:wrong"))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        let tok = post_form(&w.app, "/oauth/token", &form, Some("pw:s3cret"))
            .await
            .json();
        let t = jws::decode(tok["id_token"].as_str().unwrap()).unwrap();
        assert_eq!(t.header["alg"], "EdDSA");
        let ed = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == t.header["kid"])
            .unwrap();
        jws::verify(&t, &PublicKey::from_jwk(ed).unwrap()).unwrap();
        assert_ne!(t.claims["sub"], w.st.did, "pairwise subject hides the DID");
        let at = jws::decode(tok["access_token"].as_str().unwrap()).unwrap();
        assert_eq!(at.claims["sub"], t.claims["sub"]);
        assert!(at.claims["attrs"].get("aliases").is_none());
        subs.push(t.claims["sub"].clone());
    }
    assert_eq!(subs[0], subs[1], "pairwise subject is stable per client");
}

#[tokio::test]
async fn browser_passkey_enrollment() {
    let w = world();
    // The CLI authenticates to the hub with its session chain.
    let dev = w.st.device("laptop").unwrap().clone();
    let sk =
        SessionKey::create(&w.st.did, &dev, DeviceSigner::Key(&w.laptop.secret), 3600).unwrap();
    let st_tok = sk.session_token(ISSUER, json!({})).unwrap();
    let tok = post_form(
        &w.app,
        "/oauth/token",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &st_tok),
            ("subject_token_type", TT_SESSION),
        ],
        None,
    )
    .await
    .json();
    let bearer = format!("Bearer {}", tok["access_token"].as_str().unwrap());

    let start = send(
        &w.app,
        Request::post("/v1/enroll")
            .header(header::AUTHORIZATION, &bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"name":"yubikey"}"#))
            .unwrap(),
    )
    .await
    .json();
    let id = start["id"].as_str().unwrap().to_string();
    assert_eq!(start["url"], format!("{ISSUER}/enroll/{id}"));
    let page = get(&w.app, &format!("/enroll/{id}"), None).await;
    assert_eq!(page_data(&page.text())["did"], w.st.did);

    // Browser: create passkey, submit key.
    let new_pk = LocalSigner::generate(KeyType::P256);
    post_json(
        &w.app,
        &format!("/v1/enroll/{id}/key"),
        json!({"key": new_pk.id, "credential_id": "cred1"}),
    )
    .await;

    // CLI: build and sign add_device, hand the message to the browser.
    let device = Device {
        id: "dev_yk".into(),
        key: new_pk.id.clone(),
        name: "yubikey".into(),
        kind: DeviceKind::Passkey,
        aal: 2,
        caps: vec!["session".into()],
        rp_id: Some("localhost".into()),
        xkey: None,
    };
    let mut ev = next_event(&w.st, EventBody::AddDevice { device });
    ev.sign(&w.root).unwrap();
    let message = String::from_utf8(ev.signing_message().unwrap()).unwrap();
    let r = send(
        &w.app,
        Request::post(format!("/v1/enroll/{id}/event"))
            .header(header::AUTHORIZATION, &bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"device_id": "dev_yk", "message": message}).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(r.json()["state"], "waiting_for_signature");

    // Browser: a signature from a different key is refused; the real one is accepted.
    let wrong = webauthn::soft_sign_message(
        &LocalSigner::generate(KeyType::P256),
        "localhost",
        ORIGIN,
        message.as_bytes(),
    )
    .unwrap();
    assert_eq!(
        post_json(
            &w.app,
            &format!("/v1/enroll/{id}/sig"),
            json!({"sig": wrong})
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let pop =
        webauthn::soft_sign_message(&new_pk, "localhost", ORIGIN, message.as_bytes()).unwrap();
    assert_eq!(
        post_json(&w.app, &format!("/v1/enroll/{id}/sig"), json!({"sig": pop}))
            .await
            .json()["state"],
        "signed"
    );

    // CLI: append and publish; the new passkey can now sign in through OIDC.
    let status = get(&w.app, &format!("/v1/enroll/{id}"), None).await.json();
    ev.add_sig(serde_json::from_value(status["sig"].clone()).unwrap());
    let mut log = w.log.clone();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();
    let (_, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let r = login_with_passkey(&w, &page, &new_pk).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // The browser said which credential it made, so the email step can ask for it.
    assert_eq!(w.hub.passkey_credentials(&w.st.did), vec!["cred1".to_string()]);
}

#[tokio::test]
async fn consent_is_asked_remembered_and_can_be_refused() {
    let w = world();
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let (verifier, challenge) = pkce();
    let consent = |request_id: &str, allow: bool, cookie: &str| {
        let body = json!({"request_id": request_id, "allow": allow});
        let (app, cookie) = (w.app.clone(), cookie.to_string());
        async move { post_json_with(&app, "/oauth/consent", body, &[(header::COOKIE, &cookie)]).await }
    };

    // Signing in is not enough: the hub stops at the consent page, with no code yet.
    let page = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email", ""),
        None,
    )
    .await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let cookie = r.cookie().expect("session cookie");
    let next = r.json()["redirect"].as_str().unwrap().to_string();
    assert!(next.starts_with("/oauth/consent?request_id="), "{next}");
    let request_id = query(&next)["request_id"].clone();

    // The page is only for the browser that signed in, and says what would be shared.
    assert_eq!(
        get(&w.app, &next, None).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&w.app, &next, Some("kith_session=someone-elses"))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let page = get(&w.app, &next, Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let d = page_data(&page.text());
    assert_eq!(
        (
            d["client_name"].as_str(),
            d["redirect_host"].as_str(),
            d["did"].as_str()
        ),
        (
            Some("Asking App"),
            Some("localhost"),
            Some(w.st.did.as_str())
        )
    );
    assert_eq!(d["scopes"], json!(["openid", "email"]));
    assert_eq!(
        d["claims"],
        json!({"email": "ada@acme.test", "email_verified": true}),
        "only what the scopes release"
    );

    // Knowing the request id is not enough to answer for the user.
    let stolen = post_json(
        &w.app,
        "/oauth/consent",
        json!({"request_id": request_id, "allow": true}),
    )
    .await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);

    // Deny: the app hears access_denied, and the request is spent.
    let denied = consent(&request_id, false, &cookie).await;
    let q = query(denied.json()["redirect"].as_str().unwrap());
    assert_eq!(
        (q["error"].as_str(), q["state"].as_str(), q["iss"].as_str()),
        ("access_denied", "st8", ISSUER)
    );
    assert!(!q.contains_key("code"));
    assert_eq!(
        consent(&request_id, true, &cookie).await.status,
        StatusCode::BAD_REQUEST
    );

    // SSO skips the login page but not the question; prompt=none cannot ask it.
    let silent = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email", "&prompt=none"),
        Some(&cookie),
    )
    .await;
    assert_eq!(query(&silent.location())["error"], "consent_required");
    let again = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email", ""),
        Some(&cookie),
    )
    .await;
    assert_eq!(again.status, StatusCode::SEE_OTHER);
    assert!(again.location().starts_with("/oauth/consent?request_id="));
    let request_id = query(&again.location())["request_id"].clone();

    // Allow: a code, tokens, and the hub session's public id in the ID token.
    let allowed = consent(&request_id, true, &cookie).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.text());
    let tok = redeem(
        &w,
        "ask",
        allowed.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let id = verify_rs256(&jwks, tok["id_token"].as_str().unwrap());
    assert_eq!(id["email"], "ada@acme.test");
    assert!(id.get("name").is_none() && id.get("groups").is_none());
    let sid = id["sid"].as_str().expect("sid");
    assert!(!cookie.contains(sid), "sid must not be the session cookie");

    // Remembered for those scopes, even silently…
    let silent = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email", "&prompt=none"),
        Some(&cookie),
    )
    .await;
    assert!(
        query(&silent.location()).contains_key("code"),
        "{}",
        silent.location()
    );
    // …but more scopes, or prompt=consent, ask again. Even for a first-party app.
    let wider = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email groups", ""),
        Some(&cookie),
    )
    .await;
    assert!(wider.location().starts_with("/oauth/consent?"));
    let forced = get(
        &w.app,
        &authorize_scoped("ask", APP_CB, &challenge, "openid email", "&prompt=consent"),
        Some(&cookie),
    )
    .await;
    assert!(forced.location().starts_with("/oauth/consent?"));
    let first_party = get(
        &w.app,
        &authorize_url("app", APP_CB, &challenge, "&prompt=consent"),
        Some(&cookie),
    )
    .await;
    assert!(first_party.location().starts_with("/oauth/consent?"));
    let d = get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json();
    assert_eq!(
        d["prompt_values_supported"],
        json!(["none", "login", "consent"])
    );
}

#[tokio::test]
async fn dynamic_registration() {
    // Off by default.
    let w = world();
    let meta = json!({"redirect_uris": [APP_CB], "client_name": "Registered App"});
    assert_eq!(
        post_json(&w.app, "/oauth/register", meta.clone())
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert!(get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json()
        .get("registration_endpoint")
        .is_none());

    let w = world_with(|cfg| cfg.registration_token = Some("let-me-in".into()));
    let d = get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json();
    assert_eq!(
        d["registration_endpoint"],
        format!("{ISSUER}/oauth/register")
    );
    let register = |meta: Value, token: &'static str| {
        let app = w.app.clone();
        async move {
            post_json_with(
                &app,
                "/oauth/register",
                meta,
                &[(header::AUTHORIZATION, token)],
            )
            .await
        }
    };

    // Needs the registration token.
    assert_eq!(
        post_json(&w.app, "/oauth/register", meta.clone())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        register(meta.clone(), "Bearer wrong").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Metadata the hub will not honour is refused, not silently dropped.
    for (bad, error) in [
        (json!({"redirect_uris": []}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["http://evil.example/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": ["https://a.example/cb#frag"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"redirect_uris": [APP_CB], "jwks_uri": "https://a.example/jwks"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [APP_CB], "response_types": ["id_token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [APP_CB], "grant_types": ["implicit"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [APP_CB], "token_endpoint_auth_method": "private_key_jwt"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [APP_CB], "backchannel_logout_uri": "http://internal.example/hook"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": [APP_CB], "id_token_encrypted_response_alg": "RSA-OAEP-256"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": ["https://a.example/cb", "https://b.example/cb"], "subject_type": "pairwise"}),
            "invalid_client_metadata",
        ),
    ] {
        let r = register(bad.clone(), "Bearer let-me-in").await;
        assert_eq!(
            (r.status, r.json()["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some(error)),
            "{bad}"
        );
    }

    let r = register(meta, "Bearer let-me-in").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    let c = r.json();
    let (id, secret) = (
        c["client_id"].as_str().unwrap(),
        c["client_secret"].as_str().unwrap(),
    );
    assert_eq!(
        (
            c["client_name"].as_str(),
            c["token_endpoint_auth_method"].as_str()
        ),
        (Some("Registered App"), Some("client_secret_basic"))
    );
    assert_eq!(
        (
            c["redirect_uris"].clone(),
            c["client_secret_expires_at"].clone()
        ),
        (json!([APP_CB]), json!(0))
    );
    let public = register(
        json!({"redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none"}),
        "Bearer let-me-in",
    )
    .await
    .json();
    assert!(public.get("client_secret").is_none(), "{public}");

    // It works like any client, except that it can never skip the consent page.
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url(id, APP_CB, &challenge, ""), None).await;
    assert_eq!(page_data(&page.text())["client_name"], "Registered App");
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let next = r.json()["redirect"].as_str().unwrap().to_string();
    assert!(next.starts_with("/oauth/consent?"), "{next}");
    let cookie = r.cookie().unwrap();
    let allowed = post_json_with(
        &w.app,
        "/oauth/consent",
        json!({"request_id": query(&next)["request_id"], "allow": true}),
        &[(header::COOKIE, &cookie)],
    )
    .await;
    let redirect = allowed.json()["redirect"].as_str().unwrap().to_string();
    let code = query(&redirect)["code"].clone();
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", APP_CB),
        ("code_verifier", verifier.as_str()),
    ];
    assert_eq!(
        post_form(&w.app, "/oauth/token", &form, Some(&format!("{id}:wrong")))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let tok = redeem(
        &w,
        id,
        &redirect,
        &verifier,
        Some(&format!("{id}:{secret}")),
    )
    .await;
    assert_eq!(
        jws::decode(tok["id_token"].as_str().unwrap())
            .unwrap()
            .claims["aud"],
        id
    );

    // Registrations survive a restart.
    let reopened = Hub::open(HubConfig::new(ISSUER, w.dir.join("data"))).unwrap();
    assert_eq!(
        reopened.client(id).and_then(|c| c.name).as_deref(),
        Some("Registered App")
    );
    assert_eq!(
        reopened.client(id).map(|c| c.consent),
        Some(Consent::Explicit)
    );
}

/// A second authorization for a client the session already agreed to: straight to a code.
async fn allowed_redirect_again(w: &World, client: &str, cookie: &str, challenge: &str) -> String {
    let r = get(
        &w.app,
        &authorize_url(client, APP_CB, challenge, ""),
        Some(cookie),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with(APP_CB), "{}", r.location());
    r.location()
}

#[tokio::test]
async fn logout_tells_the_clients() {
    // A relying party that records the logout tokens it is sent.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rp = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let hook = axum::routing::post(move |axum::Form(f): axum::Form<HashMap<String, String>>| {
        let tx = tx.clone();
        async move {
            tx.send(f["logout_token"].clone())
                .map(|_| StatusCode::OK)
                .unwrap_or(StatusCode::GONE)
        }
    });
    tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/backchannel", hook))
            .await
            .unwrap()
    });

    let w = world_with(|cfg| {
        cfg.clients.push(Client {
            client_id: "notify".into(),
            redirect_uris: vec![APP_CB.into()],
            post_logout_redirect_uris: vec!["http://localhost:3000/".into()],
            consent: Consent::Implied,
            backchannel_logout_uri: Some(format!("{rp}/backchannel")),
            frontchannel_logout_uri: Some(format!("{rp}/frontchannel")),
            ..Default::default()
        })
    });
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let d = get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json();
    for k in [
        "backchannel_logout_supported",
        "backchannel_logout_session_supported",
        "frontchannel_logout_supported",
        "frontchannel_logout_session_supported",
    ] {
        assert_eq!(d[k], true, "{k}");
    }

    // Sign in to both apps in one hub session; only "notify" asked to be told.
    let (verifier, challenge) = pkce();
    let page = get(
        &w.app,
        &authorize_url("notify", APP_CB, &challenge, ""),
        None,
    )
    .await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let cookie = r.cookie().unwrap();
    let tok = redeem(
        &w,
        "notify",
        r.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let id = verify_rs256(&jwks, tok["id_token"].as_str().unwrap());
    let sid = id["sid"].as_str().unwrap().to_string();
    let unredeemed = allowed_redirect_again(&w, "app", &cookie, &challenge).await;

    // Logout: a page that loads the app's front-channel URL, then goes on to the app.
    let out = get(&w.app, "/oauth/logout?client_id=notify&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2F&state=bye", Some(&cookie)).await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.text());
    let page = page_data(&out.text());
    assert_eq!(
        page["frames"],
        json!([format!("{rp}/frontchannel?iss={}&sid={sid}", enc(ISSUER))])
    );
    assert_eq!(page["redirect"], "http://localhost:3000/?state=bye");
    let csp = out.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.ends_with(&format!("; frame-src {rp}")), "{csp}");

    // The back channel got a signed logout token for the same session.
    let token = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("logout token within 5s")
        .unwrap();
    assert_eq!(jws::decode(&token).unwrap().header["typ"], "logout+jwt");
    let c = verify_rs256(&jwks, &token);
    assert_eq!(
        (
            c["iss"].as_str(),
            c["aud"].as_str(),
            c["sub"].as_str(),
            c["sid"].as_str()
        ),
        (
            Some(ISSUER),
            Some("notify"),
            Some(w.st.did.as_str()),
            Some(sid.as_str())
        )
    );
    assert!(c["events"][BACKCHANNEL_LOGOUT_EVENT].is_object() && c["jti"].is_string());
    assert!(
        c.get("nonce").is_none(),
        "a logout token must not carry a nonce"
    );
    assert!(
        rx.try_recv().is_err(),
        "only clients that registered a URI are called"
    );

    // The session is over: no SSO, and its unredeemed code is dead.
    assert_eq!(
        get(
            &w.app,
            &authorize_url("notify", APP_CB, &challenge, ""),
            Some(&cookie)
        )
        .await
        .status,
        StatusCode::OK
    );
    let code = query(&unredeemed)["code"].clone();
    let dead = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &verifier),
            ("client_id", "app"),
        ],
        None,
    )
    .await;
    assert_eq!(dead.json()["error"], "invalid_grant");

    // Without a session there is nobody to tell: the plain redirect.
    let out = get(
        &w.app,
        "/oauth/logout?client_id=notify&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2F",
        None,
    )
    .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn encrypted_id_tokens() {
    use rsa::traits::PublicKeyParts;
    let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let client_jwks = json!({"keys": [{"kty": "RSA", "kid": "rp-enc", "use": "enc", "n": b64u(key.n().to_bytes_be()), "e": b64u(key.e().to_bytes_be())}]});
    let client = Client {
        client_id: "sealed".into(),
        redirect_uris: vec![APP_CB.into()],
        consent: Consent::Implied,
        id_token_encrypted_response_alg: Some("RSA-OAEP-256".into()),
        jwks: Some(client_jwks),
        ..Default::default()
    };
    // Asking for encryption without a usable key is a configuration error.
    assert!(Client {
        jwks: None,
        ..client.clone()
    }
    .validate()
    .is_err());
    assert!(Client {
        id_token_encrypted_response_alg: Some("RSA1_5".into()),
        ..client.clone()
    }
    .validate()
    .is_err());

    let w = world_with(|cfg| cfg.clients.push(client));
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let d = get(&w.app, "/.well-known/openid-configuration", None)
        .await
        .json();
    assert_eq!(
        d["id_token_encryption_alg_values_supported"],
        json!(["RSA-OAEP-256", "ECDH-ES"])
    );
    assert_eq!(
        d["id_token_encryption_enc_values_supported"],
        json!(["A256GCM"])
    );

    let (verifier, challenge) = pkce();
    let page = get(
        &w.app,
        &authorize_url("sealed", APP_CB, &challenge, ""),
        None,
    )
    .await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let tok = redeem(
        &w,
        "sealed",
        r.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;

    // A JWE around the usual signed ID token: nothing readable without the client's key.
    let sealed = tok["id_token"].as_str().unwrap();
    assert_eq!(sealed.split('.').count(), 5);
    let header: Value =
        serde_json::from_slice(&b64u_decode(sealed.split('.').next().unwrap()).unwrap()).unwrap();
    assert_eq!(
        header,
        json!({"alg": "RSA-OAEP-256", "enc": "A256GCM", "cty": "JWT", "kid": "rp-enc"})
    );
    assert!(!sealed.contains(&b64u("ada@acme.test")));
    let other = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    assert!(jwe::decrypt(sealed, &jwe::Secret::Rsa(Box::new(other))).is_err());
    let inner =
        String::from_utf8(jwe::decrypt(sealed, &jwe::Secret::Rsa(Box::new(key))).unwrap()).unwrap();
    let id = verify_rs256(&jwks, &inner);
    assert_eq!(
        (
            id["aud"].as_str(),
            id["email"].as_str(),
            id["nonce"].as_str()
        ),
        (Some("sealed"), Some("ada@acme.test"), Some("n0nce"))
    );
}

#[tokio::test]
async fn state_survives_a_restart() {
    let mut w = world();
    let (verifier, challenge) = pkce();

    // The sign-in request outlives a restart. Only the in-memory challenge is lost:
    // the page is handed a fresh one and retries.
    let page = get(&w.app, &authorize_url("ask", APP_CB, &challenge, ""), None).await;
    let d = page_data(&page.text());
    w.restart();
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    let retry = r.json();
    assert!(
        retry["challenge_id"].is_string() && retry["message"].is_string(),
        "{retry}"
    );
    let factor = passkey_factor(&w.passkey, retry["message"].as_str().unwrap(), ORIGIN);
    let r = post_json(&w.app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": retry["challenge_id"], "did": w.st.did, "factors": [factor]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let cookie = r.cookie().unwrap();
    let next = r.json()["redirect"].as_str().unwrap().to_string();
    assert!(next.starts_with("/oauth/consent?"), "{next}");

    // The consent page still knows the login that is waiting on it.
    w.restart();
    assert_eq!(
        get(&w.app, &next, Some(&cookie)).await.status,
        StatusCode::OK
    );
    let allowed = post_json_with(
        &w.app,
        "/oauth/consent",
        json!({"request_id": query(&next)["request_id"], "allow": true}),
        &[(header::COOKIE, &cookie)],
    )
    .await;
    let redirect = allowed.json()["redirect"].as_str().unwrap().to_string();
    assert!(redirect.starts_with(APP_CB), "{redirect}");

    // The code survives, and so does the refresh token it yields.
    w.restart();
    let tok = redeem(&w, "ask", &redirect, &verifier, None).await;
    let rt = tok["refresh_token"].as_str().unwrap().to_string();
    w.restart();
    let r2 = post_form(
        &w.app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt),
            ("client_id", "ask"),
        ],
        None,
    )
    .await;
    assert_eq!(r2.status, StatusCode::OK, "{}", r2.text());

    // SSO and the remembered consent: straight to a code, no login or consent page.
    let r = get(
        &w.app,
        &authorize_url("ask", APP_CB, &challenge, ""),
        Some(&cookie),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(r.location().starts_with(APP_CB), "{}", r.location());

    // Bearer secrets are stored hashed: the database never holds them in the clear.
    let db = w.dir.join("data").join("hub.sqlite");
    let mut raw = std::fs::read(&db).unwrap();
    raw.extend(std::fs::read(db.with_extension("sqlite-wal")).unwrap_or_default());
    let raw = String::from_utf8_lossy(&raw);
    let cookie_value = cookie.split_once('=').unwrap().1;
    for secret in [
        cookie_value,
        rt.as_str(),
        r2.json()["refresh_token"].as_str().unwrap(),
        query(&redirect)["code"].as_str(),
    ] {
        assert!(
            !raw.contains(secret),
            "a bearer secret is in the database in the clear"
        );
    }
    assert!(raw.contains(&w.st.did), "sanity: the file was read");
}

#[tokio::test]
async fn totp_lockout_survives_a_restart() {
    let mut w = world();
    let bearer = hub_bearer(&w, "laptop", &w.laptop).await;
    let auth = [(header::AUTHORIZATION, bearer.as_str())];
    let enrolled = call(
        &w.app,
        "POST",
        "/v1/totp/enroll",
        &auth,
        None,
        Some(json!({})),
    )
    .await
    .json();
    let secret = totp::from_base32(enrolled["secret"].as_str().unwrap()).unwrap();
    let confirm = |code: String| {
        let app = w.app.clone();
        let auth = auth.clone();
        async move {
            call(
                &app,
                "POST",
                "/v1/totp/confirm",
                &auth,
                None,
                Some(json!({"code": code})),
            )
            .await
        }
    };
    assert_eq!(
        confirm(totp::code_at(&secret, now())).await.status,
        StatusCode::OK
    );

    // Five wrong codes lock the factor; after that even the right code is refused.
    let wrong = || {
        let valid: Vec<String> = [-30, 0, 30]
            .iter()
            .map(|d| totp::code_at(&secret, now() + d))
            .collect();
        ["000000", "000001"]
            .iter()
            .find(|c| !valid.iter().any(|v| v == *c))
            .unwrap()
            .to_string()
    };
    for _ in 0..4 {
        assert_eq!(confirm(wrong()).await.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        confirm(wrong()).await.status,
        StatusCode::UNAUTHORIZED,
        "the fifth failure locks"
    );
    let locked = confirm(totp::code_at(&secret, now() + 30)).await;
    assert_eq!(
        (locked.status, locked.json()["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("locked"))
    );
    assert!(
        locked.json()["retry_after"]
            .as_i64()
            .is_some_and(|s| s > 0 && s <= 900),
        "{}",
        locked.text()
    );

    // A restart does not reset it.
    w.restart();
    let still = call(
        &w.app,
        "POST",
        "/v1/totp/confirm",
        &auth,
        None,
        Some(json!({"code": totp::code_at(&secret, now() + 30)})),
    )
    .await;
    assert_eq!(
        still.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        still.text()
    );
}

#[tokio::test]
async fn login_and_registration_are_rate_limited() {
    let w = world_with(|cfg| {
        cfg.login_limit = RateLimit {
            max: 3,
            window_secs: 60,
        };
        cfg.register_limit = RateLimit {
            max: 1,
            window_secs: 3600,
        };
        cfg.registration_token = Some("let-me-in".into());
    });
    let (_, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let d = page_data(&page.text());
    let bad = json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": w.st.did, "factors": [{"type": "totp", "code": "000000"}]});
    for _ in 0..3 {
        assert_eq!(
            call(
                &w.app,
                "POST",
                "/oauth/login",
                &[],
                Some("203.0.113.7"),
                Some(bad.clone())
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let limited = call(
        &w.app,
        "POST",
        "/oauth/login",
        &[],
        Some("203.0.113.7"),
        Some(bad.clone()),
    )
    .await;
    assert_eq!(
        (limited.status, limited.json()["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "{}",
        limited.text()
    );
    let retry: i64 = limited.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    assert_eq!(limited.json()["retry_after"], retry);

    // Another address is not affected: a real login from it goes through.
    assert_eq!(
        call(
            &w.app,
            "POST",
            "/oauth/login",
            &[],
            Some("203.0.113.8"),
            Some(bad)
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let fresh = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    assert_eq!(
        login_with_passkey(&w, &fresh, &w.passkey).await.status,
        StatusCode::OK
    );

    // Registration: every attempt counts, including ones without the token.
    let meta = json!({"redirect_uris": [APP_CB]});
    assert_eq!(
        call(
            &w.app,
            "POST",
            "/oauth/register",
            &[],
            Some("198.51.100.1"),
            Some(meta.clone())
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &w.app,
            "POST",
            "/oauth/register",
            &[(header::AUTHORIZATION, "Bearer let-me-in")],
            Some("198.51.100.1"),
            Some(meta.clone())
        )
        .await
        .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(
            &w.app,
            "POST",
            "/oauth/register",
            &[(header::AUTHORIZATION, "Bearer let-me-in")],
            Some("198.51.100.2"),
            Some(meta.clone())
        )
        .await
        .status,
        StatusCode::CREATED
    );

    // Behind one reverse proxy, the address is the last X-Forwarded-For entry (the
    // one the proxy appended); whatever the client put in front of it is ignored.
    let w = world_with(|cfg| {
        cfg.behind_proxy = true;
        cfg.register_limit = RateLimit {
            max: 1,
            window_secs: 3600,
        };
        cfg.registration_token = Some("let-me-in".into());
    });
    let via_proxy = |xff: &'static str| {
        let app = w.app.clone();
        let meta = meta.clone();
        async move {
            call(
                &app,
                "POST",
                "/oauth/register",
                &[
                    (header::AUTHORIZATION, "Bearer let-me-in"),
                    (header::HeaderName::from_static("x-forwarded-for"), xff),
                ],
                Some("10.0.0.1"),
                Some(meta),
            )
            .await
            .status
        }
    };
    assert_eq!(via_proxy("1.1.1.1, 203.0.113.9").await, StatusCode::CREATED);
    assert_eq!(
        via_proxy("2.2.2.2, 203.0.113.9").await,
        StatusCode::TOO_MANY_REQUESTS,
        "same real client, a different claimed origin"
    );
    assert_eq!(via_proxy("203.0.113.10").await, StatusCode::CREATED);
}

#[tokio::test]
async fn behind_cloudfront_the_address_is_the_viewers() {
    // Visitor → CloudFront → a proxy that appends its own peer to X-Forwarded-For → hub
    // (spec §7.9). CloudFront adds the shared secret and the viewer's address. Anyone
    // can also reach that proxy directly and send both headers themselves.
    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const NEXT: &str = "fedcba9876543210fedcba9876543210";
    let w = world_with(|cfg| {
        cfg.behind_proxy = true;
        cfg.cloudfront_secrets = vec![SECRET.into(), NEXT.into()];
        cfg.register_limit = RateLimit {
            max: 1,
            window_secs: 3600,
        };
        cfg.registration_token = Some("let-me-in".into());
    });
    let meta = json!({"redirect_uris": [APP_CB]});
    let register = |secret: Option<&'static str>, viewer: &'static str, xff: &'static str| {
        let app = w.app.clone();
        let meta = meta.clone();
        async move {
            let mut headers = vec![
                (header::AUTHORIZATION, "Bearer let-me-in"),
                (
                    header::HeaderName::from_static("cloudfront-viewer-address"),
                    viewer,
                ),
                (header::HeaderName::from_static("x-forwarded-for"), xff),
            ];
            if let Some(s) = secret {
                headers.push((header::HeaderName::from_static("kith-origin-secret"), s));
            }
            call(
                &app,
                "POST",
                "/oauth/register",
                &headers,
                Some("127.0.0.1"),
                Some(meta),
            )
            .await
            .status
        }
    };
    let s = Some(SECRET);
    assert_eq!(
        register(s, "203.0.113.9:46532", "203.0.113.9, 15.158.0.1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        register(s, "203.0.113.9:51234", "203.0.113.9, 15.158.0.2").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the same visitor through another edge, from another port"
    );
    assert_eq!(
        register(s, "203.0.113.10:46532", "203.0.113.10, 15.158.0.1").await,
        StatusCode::CREATED,
        "another visitor through the same edge"
    );
    assert_eq!(
        register(Some(NEXT), "203.0.113.9:40000", "203.0.113.9, 15.158.0.3").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the next secret, while it is rotated in"
    );
    // IPv6: CloudFront writes the address and then ":port", with no brackets.
    assert_eq!(
        register(s, "2001:db8::7:46532", "2001:db8::7, 15.158.0.1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        register(s, "[2001:0db8:0:0::7]:40000", "2001:db8::7, 15.158.0.1").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the same address, written another way"
    );

    // Straight to the proxy, without the secret: the viewer address and the
    // X-Forwarded-For entries the client wrote are ignored, and the address is the one
    // the proxy appended.
    assert_eq!(
        register(None, "198.51.100.1:1", "198.51.100.1, 192.0.2.66").await,
        StatusCode::CREATED
    );
    assert_eq!(
        register(None, "198.51.100.2:1", "198.51.100.2, 192.0.2.66").await,
        StatusCode::TOO_MANY_REQUESTS,
        "a forged viewer address"
    );
    assert_eq!(
        register(
            Some("0123456789abcdef0123456789abcdee"),
            "198.51.100.3:1",
            "198.51.100.3, 192.0.2.66"
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS,
        "a wrong secret"
    );
}

#[tokio::test]
async fn ipv6_rate_limits_count_a_64() {
    // One subscriber usually holds a whole IPv6 /64 and can pick any address in it, so
    // the limit counts the prefix (spec §7.9). IPv4 still counts each address.
    let w = world_with(|cfg| {
        cfg.register_limit = RateLimit {
            max: 1,
            window_secs: 3600,
        };
        cfg.registration_token = Some("let-me-in".into());
    });
    let meta = json!({"redirect_uris": [APP_CB]});
    let register = |peer: &'static str| {
        let app = w.app.clone();
        let meta = meta.clone();
        async move {
            let auth = [(header::AUTHORIZATION, "Bearer let-me-in")];
            call(
                &app,
                "POST",
                "/oauth/register",
                &auth,
                Some(peer),
                Some(meta),
            )
            .await
            .status
        }
    };
    assert_eq!(register("2001:db8:1:2::1").await, StatusCode::CREATED);
    assert_eq!(
        register("2001:db8:1:2:ffff:ffff:ffff:fffe").await,
        StatusCode::TOO_MANY_REQUESTS,
        "another address in the same /64"
    );
    assert_eq!(
        register("2001:db8:1:3::1").await,
        StatusCode::CREATED,
        "the next /64"
    );
    assert_eq!(register("203.0.113.7").await, StatusCode::CREATED);
    assert_eq!(
        register("::ffff:203.0.113.7").await,
        StatusCode::TOO_MANY_REQUESTS,
        "the same IPv4 address, mapped into IPv6"
    );
    assert_eq!(register("203.0.113.8").await, StatusCode::CREATED);
}

#[tokio::test]
async fn admin_api() {
    let w = world_with(|cfg| {
        cfg.admin_token = Some("ops-secret".into());
        // The bundle's "admin" role: members of group "strong" (AAL 2 or better).
        cfg.admin_role = Some("admin".into());
        cfg.registration_token = Some("let-me-in".into());
    });
    let ops = [(header::AUTHORIZATION, "Bearer ops-secret")];
    let admin = |method: &'static str, uri: String| {
        let app = w.app.clone();
        let ops = ops.clone();
        async move { call(&app, method, &uri, &ops, None, None).await }
    };
    assert_eq!(
        call(&w.app, "GET", "/v1/admin/sessions", &[], None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &w.app,
            "GET",
            "/v1/admin/sessions",
            &[(header::AUTHORIZATION, "Bearer nope")],
            None,
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // One hub session, two apps; both get refresh tokens, "ask" after consent.
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let cookie = r.cookie().unwrap();
    let app_tok = redeem(
        &w,
        "app",
        r.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let r = get(
        &w.app,
        &authorize_url("ask", APP_CB, &challenge, ""),
        Some(&cookie),
    )
    .await;
    let consent = r.location();
    let allowed = post_json_with(
        &w.app,
        "/oauth/consent",
        json!({"request_id": query(&consent)["request_id"], "allow": true}),
        &[(header::COOKIE, &cookie)],
    )
    .await;
    let ask_tok = redeem(
        &w,
        "ask",
        allowed.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let refresh = |client: &'static str, rt: String| {
        let app = w.app.clone();
        async move {
            post_form(
                &app,
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &rt),
                    ("client_id", client),
                ],
                None,
            )
            .await
        }
    };

    // Stats and sessions. Cookies are never shown.
    let stats = admin("GET", "/v1/admin/stats".into()).await.json();
    assert_eq!(
        (
            stats["sessions"].as_i64(),
            stats["refresh_tokens"].as_i64(),
            stats["configured_clients"].as_i64(),
            stats["kels"].as_i64()
        ),
        (Some(1), Some(2), Some(3), Some(1)),
        "{stats}"
    );
    let sessions = admin("GET", "/v1/admin/sessions".into()).await.json();
    assert_eq!(sessions.as_array().map(Vec::len), Some(1), "{sessions}");
    let s = &sessions[0];
    assert_eq!(
        (s["did"].as_str(), s["device"].as_str(), s["aal"].as_i64()),
        (Some(w.st.did.as_str()), Some("phone"), Some(2))
    );
    assert_eq!(s["clients"], json!(["app", "ask"]));
    assert!(!sessions
        .to_string()
        .contains(cookie.split_once('=').unwrap().1));
    let sid = s["sid"].as_str().unwrap().to_string();
    assert_eq!(
        jws::decode(app_tok["id_token"].as_str().unwrap())
            .unwrap()
            .claims["sid"],
        sid,
        "the sid clients saw"
    );
    assert_eq!(
        admin("GET", "/v1/admin/sessions?did=did:kith:nobody".into())
            .await
            .json(),
        json!([])
    );

    // Consent: list it, withdraw it. The client's offline access ends; it is asked again.
    let grants = admin("GET", format!("/v1/admin/grants/{}", w.st.did))
        .await
        .json();
    assert_eq!(
        (
            grants[0]["client_id"].as_str(),
            grants[0]["client_name"].as_str()
        ),
        (Some("ask"), Some("Asking App")),
        "{grants}"
    );
    assert_eq!(
        grants[0]["scopes"],
        json!(["email", "groups", "offline_access", "openid", "profile"])
    );
    let out = admin("DELETE", format!("/v1/admin/grants/{}/ask", w.st.did))
        .await
        .json();
    assert_eq!(
        (
            out["revoked"].as_bool(),
            out["refresh_tokens_revoked"].as_i64()
        ),
        (Some(true), Some(1)),
        "{out}"
    );
    assert_eq!(
        refresh("ask", ask_tok["refresh_token"].as_str().unwrap().into())
            .await
            .json()["error"],
        "invalid_grant"
    );
    assert!(get(
        &w.app,
        &authorize_url("ask", APP_CB, &challenge, ""),
        Some(&cookie)
    )
    .await
    .location()
    .starts_with("/oauth/consent?"));
    assert_eq!(
        admin("GET", format!("/v1/admin/grants/{}", w.st.did))
            .await
            .json(),
        json!([])
    );
    let app_rt = refresh("app", app_tok["refresh_token"].as_str().unwrap().into())
        .await
        .json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // End the session: no more SSO, and its refresh tokens are gone too.
    let out = admin("DELETE", format!("/v1/admin/sessions/{sid}"))
        .await
        .json();
    assert_eq!(
        (
            out["ended"][0]["sid"].as_str(),
            out["refresh_tokens_revoked"].as_i64()
        ),
        (Some(sid.as_str()), Some(1)),
        "{out}"
    );
    assert_eq!(
        admin("DELETE", format!("/v1/admin/sessions/{sid}"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(
            &w.app,
            &authorize_url("app", APP_CB, &challenge, ""),
            Some(&cookie)
        )
        .await
        .status,
        StatusCode::OK,
        "back to the login page"
    );
    assert_eq!(
        refresh("app", app_rt).await.json()["error"],
        "invalid_grant"
    );

    // Sign out everywhere: every session of the identity.
    let mut cookies = vec![];
    for _ in 0..2 {
        let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
        cookies.push(
            login_with_passkey(&w, &page, &w.passkey)
                .await
                .cookie()
                .unwrap(),
        );
    }
    let out = admin(
        "DELETE",
        format!("/v1/admin/identities/{}/sessions", w.st.did),
    )
    .await
    .json();
    assert_eq!(out["ended"].as_array().map(Vec::len), Some(2), "{out}");
    for c in &cookies {
        assert_eq!(
            get(
                &w.app,
                &authorize_url("app", APP_CB, &challenge, ""),
                Some(c)
            )
            .await
            .status,
            StatusCode::OK
        );
    }
    assert_eq!(
        admin("GET", "/v1/admin/stats".into()).await.json()["sessions"],
        0
    );

    // Clients: configured ones are read-only here; registered ones can be removed.
    let clients = admin("GET", "/v1/admin/clients".into()).await.json();
    let listed: Vec<(&str, &str, bool)> = clients
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["client_id"].as_str().unwrap(),
                c["source"].as_str().unwrap(),
                c["has_secret"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            ("app", "configured", false),
            ("ask", "configured", false),
            ("pw", "configured", true)
        ]
    );
    assert!(
        !clients.to_string().contains("s3cret"),
        "secrets are never listed"
    );
    assert_eq!(
        admin("DELETE", "/v1/admin/clients/app".into()).await.status,
        StatusCode::CONFLICT
    );
    let reg = post_json_with(
        &w.app,
        "/oauth/register",
        json!({"redirect_uris": [APP_CB], "client_name": "Temp"}),
        &[(header::AUTHORIZATION, "Bearer let-me-in")],
    )
    .await
    .json();
    let id = reg["client_id"].as_str().unwrap().to_string();
    let clients = admin("GET", "/v1/admin/clients".into()).await.json();
    assert!(
        clients
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["client_id"] == id
                && c["source"] == "registered"
                && c["has_secret"] == true),
        "{clients}"
    );
    assert_eq!(
        admin("DELETE", format!("/v1/admin/clients/{id}"))
            .await
            .json()["deleted"],
        id
    );
    assert!(w.hub.client(&id).is_none());
    assert_eq!(
        admin("DELETE", format!("/v1/admin/clients/{id}"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // The role: a hub token for someone in it works; AAL 1 is not "strong", so the
    // laptop's token is refused; a token for another audience is no hub token at all.
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did}))
        .await
        .json();
    let strong = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [passkey_factor(&w.passkey, ch["message"].as_str().unwrap(), ORIGIN)]})).await.json();
    let by_role = call(
        &w.app,
        "GET",
        "/v1/admin/stats",
        &[(
            header::AUTHORIZATION,
            &format!("Bearer {}", strong["access_token"].as_str().unwrap()),
        )],
        None,
        None,
    )
    .await;
    assert_eq!(by_role.status, StatusCode::OK, "{}", by_role.text());
    let laptop = hub_bearer(&w, "laptop", &w.laptop).await;
    assert_eq!(
        call(
            &w.app,
            "GET",
            "/v1/admin/stats",
            &[(header::AUTHORIZATION, &laptop)],
            None,
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did}))
        .await
        .json();
    let elsewhere = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": "api://demo", "factors": [passkey_factor(&w.passkey, ch["message"].as_str().unwrap(), ORIGIN)]})).await.json();
    assert_eq!(
        call(
            &w.app,
            "GET",
            "/v1/admin/stats",
            &[(
                header::AUTHORIZATION,
                &format!("Bearer {}", elsewhere["access_token"].as_str().unwrap())
            )],
            None,
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
}

/// Capabilities gate logins: a device that only has `revoke` (the hub's relay, say)
/// cannot sign in as the identity by signature, by passkey, by session chain, or by
/// minting a delegation. The same calls from a device with `session` still work.
#[tokio::test]
async fn devices_without_the_session_cap_cannot_log_in() {
    let w = world();
    let relay = LocalSigner::generate(KeyType::Ed25519);
    let relay_pk = LocalSigner::generate(KeyType::P256);
    let relay_dev = Device { caps: vec!["revoke".into()], ..device("relay", &relay, DeviceKind::Software, 1) };
    let pk_dev = Device { caps: vec!["revoke".into()], ..device("relay-pk", &relay_pk, DeviceKind::Passkey, 2) };

    let mut log = w.log.clone();
    let mut ev = next_event(&w.st, EventBody::AddDevice { device: relay_dev.clone() });
    ev.sign(&w.root).unwrap();
    ev.sign(&relay).unwrap();
    log.push(ev);
    let st = verify_log(&log, &VerifyOptions::default()).unwrap();
    let mut ev = next_event(&st, EventBody::AddDevice { device: pk_dev });
    ev.sign(&w.root).unwrap();
    let msg = ev.signing_message().unwrap();
    ev.add_sig(webauthn::soft_sign_message(&relay_pk, "localhost", ORIGIN, &msg).unwrap());
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();

    // Challenge login: a fresh challenge per attempt, because each is single use.
    let attempt = |factor: Box<dyn Fn(&str) -> Value>| {
        let app = w.app.clone();
        let did = w.st.did.clone();
        async move {
            let ch = post_json(&app, "/v1/auth/challenge", json!({"did": did})).await.json();
            let factor = factor(ch["message"].as_str().unwrap());
            post_json(&app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [factor]})).await
        }
    };
    let sig_by = |k: LocalSigner| -> Box<dyn Fn(&str) -> Value> { Box::new(move |m| json!({"type": "signature", "sig": k.sign(m.as_bytes()).unwrap()})) };
    let passkey_by = |k: LocalSigner| -> Box<dyn Fn(&str) -> Value> { Box::new(move |m| passkey_factor(&k, m, ORIGIN)) };

    let r = attempt(sig_by(relay.clone())).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "revoke-only device signed in: {}", r.text());
    let r = attempt(passkey_by(relay_pk.clone())).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "revoke-only passkey signed in: {}", r.text());
    assert_eq!(attempt(sig_by(w.laptop.clone())).await.status, StatusCode::OK, "a device with the session cap signs in");
    assert_eq!(attempt(passkey_by(w.passkey.clone())).await.status, StatusCode::OK, "a passkey with the session cap signs in");

    // Session chain, and a delegation issued by the relay's grant, redeemed by a good device.
    let sk = SessionKey::create(&w.st.did, &relay_dev, DeviceSigner::Key(&relay.secret), 3600).unwrap();
    let tok = sk.session_token(ISSUER, json!({})).unwrap();
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION)], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    let delegation = sk.delegate(&w.st.did, ISSUER, vec![Capability::new("*")], 600).unwrap();
    let laptop = w.st.device("laptop").unwrap().clone();
    let actor = SessionKey::create(&w.st.did, &laptop, DeviceSigner::Key(&w.laptop.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
    let r = post_form(
        &w.app,
        "/oauth/token",
        &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &delegation), ("subject_token_type", kith_hub::TT_DELEGATION), ("actor_token", &actor)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a delegation signed through a revoke-only device was honoured: {}", r.text());
}

/// An agent device is a non-human key: it signs in with a signature like a software key,
/// stays at AAL 1, and says so in `amr`, so a policy can tell it from a person's laptop.
#[tokio::test]
async fn an_agent_device_signs_in_and_is_labelled() {
    let w = world();
    let bot = LocalSigner::generate(KeyType::Ed25519);
    let bot_dev = device("bot", &bot, DeviceKind::Agent, 1);
    let mut log = w.log.clone();
    let mut ev = next_event(&w.st, EventBody::AddDevice { device: bot_dev.clone() });
    ev.sign(&w.root).unwrap();
    ev.sign(&bot).unwrap();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();

    let amr_of = |token: &str| jws::decode(token).unwrap().claims["amr"].clone();
    let has = |amr: &Value, v: &str| amr.as_array().unwrap().contains(&json!(v));

    // Challenge login.
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did})).await.json();
    let sig = bot.sign(ch["message"].as_str().unwrap().as_bytes()).unwrap();
    let r = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [{"type": "signature", "sig": sig}]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let claims = jws::decode(r.json()["access_token"].as_str().unwrap()).unwrap().claims;
    assert_eq!(claims["aal"], 1);
    assert!(has(&claims["amr"], "swk") && has(&claims["amr"], "agent"), "{}", claims["amr"]);

    // Session chain, exchanged for a token.
    let tok = SessionKey::create(&w.st.did, &bot_dev, DeviceSigner::Key(&bot.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let amr = amr_of(r.json()["access_token"].as_str().unwrap());
    assert!(has(&amr, "agent"), "{amr}");

    // A person's laptop is not labelled.
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did})).await.json();
    let sig = w.laptop.sign(ch["message"].as_str().unwrap().as_bytes()).unwrap();
    let r = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [{"type": "signature", "sig": sig}]})).await;
    assert!(!has(&amr_of(r.json()["access_token"].as_str().unwrap()), "agent"));
}

/// A swarm under one agent device (spec §3.2.1). The parent certifies each child's key
/// with a label; the child signs in with that and a key it made itself. The key log is
/// never touched, the token says which instance signed in, and revoking the parent ends
/// every child at once.
#[tokio::test]
async fn an_agent_devices_children_sign_in_with_the_label_their_parent_signed() {
    use kith_core::keys::SecretKey;
    use kith_core::session::certify_child;

    let w = world();
    let bot = LocalSigner::generate(KeyType::Ed25519);
    let bot_dev = device("bot", &bot, DeviceKind::Agent, 1);
    let mut log = w.log.clone();
    let mut ev = next_event(&w.st, EventBody::AddDevice { device: bot_dev.clone() });
    ev.sign(&w.root).unwrap();
    ev.sign(&bot).unwrap();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log.clone()).unwrap();
    let kel_events = |w: &World| w.hub.get_kel(&w.st.did).unwrap().len();
    let before = kel_events(&w);

    // A child makes its own key; only the public half goes to the parent.
    let child_login = |label: &str, grant_edit: Option<&dyn Fn(String) -> String>| {
        let key = SecretKey::generate(KeyType::Ed25519);
        let grant = certify_child(&w.st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &key.public(), label, 3600).unwrap();
        let grant = grant_edit.map_or(grant.clone(), |f| f(grant));
        let tok = SessionKey::from_grant(key, &grant).unwrap().session_token(ISSUER, json!({})).unwrap();
        let app = w.app.clone();
        async move { post_form(&app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION)], None).await }
    };
    let claims_of = |r: &Resp| jws::decode(r.json()["access_token"].as_str().unwrap()).unwrap().claims;

    let (a, b) = (child_login("worker-1", None).await, child_login("worker-2", None).await);
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    // The hub tells an instance which one it is, beside its device.
    let bearer = format!("Bearer {}", a.json()["access_token"].as_str().unwrap());
    let me = call(&w.app, "GET", "/v1/whoami", &[(header::AUTHORIZATION, bearer.as_str())], None, None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());
    assert_eq!((me.json()["token"]["dev"].as_str(), me.json()["token"]["inst"].as_str()), (Some("bot"), Some("worker-1")));
    let (a, b) = (claims_of(&a), claims_of(&b));
    assert_eq!((a["inst"].as_str(), b["inst"].as_str()), (Some("worker-1"), Some("worker-2")), "instances are told apart");
    for c in [&a, &b] {
        assert_eq!(c["sub"], json!(w.st.did));
        assert_eq!(c["dev"], "bot", "both rest on the same device");
        assert_eq!(c["aal"], 1);
        let amr = c["amr"].as_array().unwrap();
        assert!(amr.contains(&json!("swk")) && amr.contains(&json!("agent")), "{amr:?}");
    }
    // The label is in the principal a policy sees, and only there from the claim.
    let principal = serde_json::from_value::<kith_core::token::AccessClaims>(a.clone()).unwrap().principal();
    assert_eq!(principal.attrs["inst"], "worker-1");

    // The parent's own session names no instance.
    let own = SessionKey::create(&w.st.did, &bot_dev, DeviceSigner::Key(&bot.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &own), ("subject_token_type", TT_SESSION)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(claims_of(&r).get("inst").is_none(), "{}", claims_of(&r));

    // A label the parent did not sign is refused: a child cannot rename itself.
    let rename = |g: String| {
        let mut parts: Vec<String> = g.split('.').map(String::from).collect();
        let mut claims = jws::decode(&g).unwrap().claims;
        claims["inst"] = json!("admin");
        parts[1] = b64u(serde_json::to_vec(&claims).unwrap());
        parts.join(".")
    };
    let r = child_login("worker-3", Some(&rename)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());

    // A delegation a child signs says which instance's authority it rests on.
    let key = SecretKey::generate(KeyType::Ed25519);
    let grant = certify_child(&w.st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &key.public(), "worker-9", 3600).unwrap();
    let child = SessionKey::from_grant(key, &grant).unwrap();
    let delegation = child.delegate(&w.st.did, ISSUER, vec![Capability::new("*")], 600).unwrap();
    let laptop = w.st.device("laptop").unwrap().clone();
    let actor = SessionKey::create(&w.st.did, &laptop, DeviceSigner::Key(&w.laptop.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &delegation), ("subject_token_type", kith_hub::TT_DELEGATION), ("actor_token", &actor)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let c = claims_of(&r);
    assert_eq!((c["dev"].as_str(), c["inst"].as_str()), (Some("bot"), Some("worker-9")), "{c}");

    assert_eq!(kel_events(&w), before, "no child wrote anything to the key log");

    // Revoke the parent: every child is refused, the ones already running included.
    let st = verify_log(&log, &VerifyOptions::default()).unwrap();
    let mut ev = next_event(&st, EventBody::RevokeDevice { device_id: "bot".into(), reason: None });
    ev.sign(&w.root).unwrap();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();
    for label in ["worker-1", "worker-2", "worker-4"] {
        let r = child_login(label, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{label}: {}", r.text());
    }
    let tok = child.session_token(ISSUER, json!({})).unwrap();
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION)], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

/// Redeem the code behind a login response and return the tokens.
async fn tokens_from_login(w: &World, login: &Resp, verifier: &str) -> Value {
    redeem(w, "app", login.json()["redirect"].as_str().unwrap(), verifier, None).await
}

async fn password_free_hub_token(w: &World) -> String {
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did})).await.json();
    let r = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [passkey_factor(&w.passkey, ch["message"].as_str().unwrap(), ORIGIN)]})).await.json();
    format!("Bearer {}", r["access_token"].as_str().unwrap())
}

/// A one-time code is a second factor. Alone it signs nobody in, on the sign-in page or
/// on the API: the hub looks at a code only once another factor of the same request has
/// verified (spec §2.3). So a guess costs the guesser nothing and gains them nothing,
/// and a stranger can't lock the authenticator by sending wrong codes.
#[tokio::test]
async fn a_one_time_code_alone_does_not_sign_in() {
    let w = world_with(|cfg| cfg.admin_token = Some("ops-secret".into()));
    let bearer = hub_bearer(&w, "laptop", &w.laptop).await;
    let auth = [(header::AUTHORIZATION, bearer.as_str())];
    let enrolled = call(&w.app, "POST", "/v1/totp/enroll", &auth, None, Some(json!({}))).await.json();
    let secret = totp::from_base32(enrolled["secret"].as_str().unwrap()).unwrap();
    assert_eq!(call(&w.app, "POST", "/v1/totp/confirm", &auth, None, Some(json!({"code": totp::code_at(&secret, now())}))).await.status, StatusCode::OK);

    // A weak (AAL 1) bearer with no current code can't reset it.
    let denied = call(&w.app, "DELETE", "/v1/totp", &auth, None, None).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());

    // The right code, alone: refused on the sign-in page and on the API, with no session.
    let code = || totp::code_at(&secret, now() + 30);
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let d = page_data(&page.text());
    let alone = post_json(&w.app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": w.st.did, "factors": [{"type": "totp", "code": code()}]})).await;
    assert_eq!(alone.status, StatusCode::UNAUTHORIZED, "{}", alone.text());
    assert!(alone.json()["error_description"].as_str().unwrap().contains("alone"), "{}", alone.text());
    assert!(alone.cookie().is_none(), "a code alone started a session");
    let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did})).await.json();
    let api = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [{"type": "totp", "code": code()}]})).await;
    assert_eq!(api.status, StatusCode::UNAUTHORIZED, "{}", api.text());
    assert!(api.json()["access_token"].is_null(), "{}", api.text());

    // Wrong codes sent alone are not looked at, so they can't lock the authenticator...
    for _ in 0..=kith_hub::TOTP_MAX_FAILURES {
        let ch = post_json(&w.app, "/v1/auth/challenge", json!({"did": w.st.did})).await.json();
        let r = post_json(&w.app, "/v1/auth/verify", json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [{"type": "totp", "code": "000000"}]})).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    }
    // ...and the code refused above was not spent. Next to the passkey it still counts,
    // wherever it sits in the list.
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let d = page_data(&page.text());
    let both = post_json(&w.app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": w.st.did, "factors": [{"type": "totp", "code": code()}, passkey_factor(&w.passkey, d["message"].as_str().unwrap(), ORIGIN)]})).await;
    assert_eq!(both.status, StatusCode::OK, "{}", both.text());
    let tokens = tokens_from_login(&w, &both, &verifier).await;
    let amr = jws::decode(tokens["access_token"].as_str().unwrap()).unwrap().claims["amr"].clone();
    assert!(amr.as_array().unwrap().contains(&json!("otp")), "the code was not counted: {amr}");

    // The operator can still forget the authenticator.
    let wrong = call(&w.app, "DELETE", "/v1/admin/identities/x/totp", &[(header::AUTHORIZATION, "Bearer nope")], None, None).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let reset = call(&w.app, "DELETE", &format!("/v1/admin/identities/{}/totp", w.st.did), &[(header::AUTHORIZATION, "Bearer ops-secret")], None, None).await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.text());
    assert_eq!(reset.json()["reset"], true);

    // The authenticator can be enrolled again.
    let again = call(&w.app, "POST", "/v1/totp/enroll", &auth, None, Some(json!({}))).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
}

/// Holding the admin role is not enough for the admin API: the sign-in has to be strong
/// too (spec §7.10), whatever level the bundle hands the role out at.
#[tokio::test]
async fn the_admin_role_needs_a_strong_sign_in() {
    let w = world_with(|cfg| {
        // A role that everyone holds, at any assurance level.
        let bundle = cfg.data_dir.with_file_name("everyone-is-ops.json");
        std::fs::write(&bundle, json!({"version": 1, "groups": {}, "roles": {"ops": {"rule": "true"}}, "directory": {}, "policies": ""}).to_string()).unwrap();
        cfg.bundle_path = Some(bundle);
        cfg.admin_role = Some("ops".into());
    });
    let stats = |bearer: String| {
        let app = w.app.clone();
        async move { call(&app, "GET", "/v1/admin/stats", &[(header::AUTHORIZATION, bearer.as_str())], None, None).await }
    };
    // The laptop's key signs in at AAL 1 and holds the role.
    let weak = stats(hub_bearer(&w, "laptop", &w.laptop).await).await;
    assert_eq!(weak.status, StatusCode::FORBIDDEN, "{}", weak.text());
    assert!(weak.json()["error_description"].as_str().unwrap().contains("strong sign-in"), "{}", weak.text());
    // The passkey, with user verification, signs in at AAL 2.
    let strong = stats(password_free_hub_token(&w).await).await;
    assert_eq!(strong.status, StatusCode::OK, "{}", strong.text());
}

/// Whoever holds the authenticator, or a strong sign-in, may reset it.
#[tokio::test]
async fn totp_reset_needs_the_current_code_or_a_strong_sign_in() {
    let w = world();
    let weak = hub_bearer(&w, "laptop", &w.laptop).await;
    let weak = [(header::AUTHORIZATION, weak.as_str())];
    let enroll = || async { call(&w.app, "POST", "/v1/totp/enroll", &weak, None, Some(json!({}))).await.json() };
    let secret = totp::from_base32(enroll().await["secret"].as_str().unwrap()).unwrap();
    assert_eq!(call(&w.app, "POST", "/v1/totp/confirm", &weak, None, Some(json!({"code": totp::code_at(&secret, now())}))).await.status, StatusCode::OK);

    let wrong = call(&w.app, "DELETE", "/v1/totp", &weak, None, Some(json!({"code": "000000"}))).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{}", wrong.text());
    let ok = call(&w.app, "DELETE", "/v1/totp", &weak, None, Some(json!({"code": totp::code_at(&secret, now() + 30)}))).await;
    assert_eq!((ok.status, ok.json()["reset"].as_bool()), (StatusCode::OK, Some(true)), "{}", ok.text());

    // New authenticator; this time a passkey sign-in (AAL 2) resets it with no code.
    let secret = totp::from_base32(enroll().await["secret"].as_str().unwrap()).unwrap();
    assert_eq!(call(&w.app, "POST", "/v1/totp/confirm", &weak, None, Some(json!({"code": totp::code_at(&secret, now())}))).await.status, StatusCode::OK);
    let strong = password_free_hub_token(&w).await;
    let r = call(&w.app, "DELETE", "/v1/totp", &[(header::AUTHORIZATION, strong.as_str())], None, None).await;
    assert_eq!((r.status, r.json()["reset"].as_bool()), (StatusCode::OK, Some(true)), "{}", r.text());
    // Nothing left to reset.
    let r = call(&w.app, "DELETE", "/v1/totp", &[(header::AUTHORIZATION, strong.as_str())], None, None).await;
    assert_eq!((r.status, r.json()["reset"].as_bool()), (StatusCode::OK, Some(false)));
}

async fn post_form_from(app: &Router, ip: &str, uri: &str, form: &[(&str, &str)]) -> Resp {
    let body = form.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&");
    let req = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .extension(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 4000)))
        .body(Body::from(body))
        .unwrap();
    send(app, req).await
}

/// Every place a TOTP code is checked counts against one budget per address.
#[tokio::test]
async fn totp_attempts_are_rate_limited_per_address() {
    let w = world_with(|cfg| cfg.totp_limit = RateLimit { max: 3, window_secs: 60 });
    let verify = |ip: &'static str| {
        let (app, did) = (w.app.clone(), w.st.did.clone());
        async move {
            let ch = post_json(&app, "/v1/auth/challenge", json!({"did": did})).await.json();
            call(&app, "POST", "/v1/auth/verify", &[], Some(ip), Some(json!({"challenge_id": ch["challenge_id"], "audience": ISSUER, "factors": [{"type": "totp", "code": "000000"}]}))).await
        }
    };
    let exchange = |ip: &'static str| {
        let (app, did, laptop, key) = (w.app.clone(), w.st.did.clone(), w.st.device("laptop").unwrap().clone(), w.laptop.clone());
        async move {
            let tok = SessionKey::create(&did, &laptop, DeviceSigner::Key(&key.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
            post_form_from(&app, ip, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION), ("totp", "000000")]).await
        }
    };
    let ip = "203.0.113.9";
    assert_eq!(verify(ip).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(exchange(ip).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(verify(ip).await.status, StatusCode::UNAUTHORIZED);
    let limited = verify(ip).await;
    assert_eq!((limited.status, limited.json()["error"].as_str()), (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")), "{}", limited.text());
    assert!(limited.json()["retry_after"].as_i64().is_some_and(|s| s > 0 && s <= 60), "{}", limited.text());
    assert_eq!(exchange(ip).await.status, StatusCode::TOO_MANY_REQUESTS, "token exchange shares the budget");
    assert_eq!(exchange("203.0.113.10").await.status, StatusCode::UNAUTHORIZED, "another address has its own");

    // Requests that carry no TOTP code don't spend it.
    let tok = SessionKey::create(&w.st.did, &w.st.device("laptop").unwrap().clone(), DeviceSigner::Key(&w.laptop.secret), 3600).unwrap().session_token(ISSUER, json!({})).unwrap();
    let plain = post_form_from(&w.app, ip, "/oauth/token", &[("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"), ("subject_token", &tok), ("subject_token_type", TT_SESSION)]).await;
    assert_eq!(plain.status, StatusCode::OK, "{}", plain.text());
}

/// Registration applies the same rules to logout redirects as to sign-in redirects:
/// they end up in `location.replace` on the sign-out page.
#[tokio::test]
async fn registration_refuses_script_urls_in_logout_redirects() {
    let w = world_with(|cfg| cfg.registration_token = Some("let-me-in".into()));
    let register = |meta: Value| {
        let app = w.app.clone();
        async move { post_json_with(&app, "/oauth/register", meta, &[(header::AUTHORIZATION, "Bearer let-me-in")]).await }
    };
    for bad in ["javascript://example.com/%0Aalert(1)", "HTTP://evil.example/", "data://text/html,x"] {
        let r = register(json!({"redirect_uris": [APP_CB], "post_logout_redirect_uris": [bad]})).await;
        assert_eq!((r.status, r.json()["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_client_metadata")), "{bad}: {}", r.text());
    }
    let r = register(json!({"redirect_uris": [APP_CB], "post_logout_redirect_uris": ["https://app.example/"]})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

/// Signing out at the hub ends offline access too, not just the cookie.
#[tokio::test]
async fn rp_initiated_logout_also_ends_offline_access() {
    let w = world();
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let login = login_with_passkey(&w, &page, &w.passkey).await;
    let cookie = login.cookie().unwrap();
    let tok = tokens_from_login(&w, &login, &verifier).await;
    let rt = tok["refresh_token"].as_str().unwrap().to_string();

    let out = get(&w.app, "/oauth/logout?client_id=app", Some(&cookie)).await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.text());
    let r = post_form(&w.app, "/oauth/token", &[("grant_type", "refresh_token"), ("refresh_token", &rt), ("client_id", "app")], None).await;
    assert_eq!(r.json()["error"], "invalid_grant", "a refresh token outlived the sign-out: {}", r.text());
}


/// A passkey assertion without user verification: possession only, AAL 1.
fn passkey_factor_no_uv(passkey: &LocalSigner, message: &str) -> Value {
    let (data, sig) = webauthn::soft_assert(&passkey.secret, "localhost", ORIGIN, &sha256(message.as_bytes()), false, 1).unwrap();
    json!({"type": "webauthn", "authenticator_data": data.authenticator_data, "client_data_json": data.client_data_json, "signature": b64u(sig)})
}

/// Step-up (spec §7.3.1): an app asks for more than the hub session holds. The login
/// page asks only for what is missing, the hub adds it to the session it has, and the
/// session keeps its `sid` under a new cookie.
#[tokio::test]
async fn step_up_adds_a_factor_to_the_session() {
    let w = world();
    let bearer = hub_bearer(&w, "laptop", &w.laptop).await;
    let auth = [(header::AUTHORIZATION, bearer.as_str())];

    // An AAL 1 session: the passkey, without its PIN.
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let d = page_data(&page.text());
    assert!(d["step_up"].is_null(), "no session, nothing to step up");
    let weak = post_json(&w.app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": w.st.did, "factors": [passkey_factor_no_uv(&w.passkey, d["message"].as_str().unwrap())]})).await;
    assert_eq!(weak.status, StatusCode::OK, "{}", weak.text());
    let weak_cookie = weak.cookie().unwrap();
    let first = tokens_from_login(&w, &weak, &verifier).await;
    let first_id = jws::decode(first["id_token"].as_str().unwrap()).unwrap().claims;
    assert_eq!(first_id["acr"], "urn:kith:acr:aal1");

    // The app wants AAL 2. No authenticator yet: the page asks for a passkey.
    let aal2 = |challenge: &str| authorize_url("app", APP_CB, challenge, "&acr_values=urn%3Akith%3Aacr%3Aaal2");
    let (_, challenge) = pkce();
    let page = get(&w.app, &aal2(&challenge), Some(&weak_cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page_data(&page.text())["step_up"], json!({"did": w.st.did, "totp": false}));

    // Enroll one; now the page asks for a code.
    let enrolled = call(&w.app, "POST", "/v1/totp/enroll", &auth, None, Some(json!({}))).await.json();
    let secret = totp::from_base32(enrolled["secret"].as_str().unwrap()).unwrap();
    assert_eq!(call(&w.app, "POST", "/v1/totp/confirm", &auth, None, Some(json!({"code": totp::code_at(&secret, now())}))).await.status, StatusCode::OK);
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &aal2(&challenge), Some(&weak_cookie)).await;
    let d = page_data(&page.text());
    assert_eq!(d["step_up"], json!({"did": w.st.did, "totp": true}));
    let code = totp::code_at(&secret, now() + 30);
    let step_up = |cookie: Option<String>, d: Value, challenge_id: Value| {
        let app = w.app.clone();
        let did = w.st.did.clone();
        let code = code.clone();
        async move {
            let body = json!({"request_id": d["request_id"], "challenge_id": challenge_id, "did": did, "factors": [{"type": "totp", "code": code}], "step_up": true});
            match cookie {
                Some(c) => post_json_with(&app, "/oauth/login", body, &[(header::COOKIE, c.as_str())]).await,
                None => post_json(&app, "/oauth/login", body).await,
            }
        }
    };

    // Without the session's cookie there is nothing to add the code to.
    let r = step_up(None, d.clone(), d["challenge_id"].clone()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert!(r.cookie().is_none());

    // With it, the code and the passkey together are AAL 2.
    let ok = step_up(Some(weak_cookie.clone()), d.clone(), r.json()["challenge_id"].clone()).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    let strong_cookie = ok.cookie().unwrap();
    assert_ne!(strong_cookie, weak_cookie, "a new cookie for the stronger session");
    let tok = tokens_from_login(&w, &ok, &verifier).await;
    let id = jws::decode(tok["id_token"].as_str().unwrap()).unwrap().claims;
    assert_eq!(id["acr"], "urn:kith:acr:aal2");
    assert_eq!(id["amr"], json!(["hwk", "otp", "mfa"]));
    assert_eq!(id["sid"], first_id["sid"], "the same session, stepped up");

    // The weak cookie is spent; the strong one signs in at AAL 2 without asking.
    let (_, challenge) = pkce();
    assert_eq!(get(&w.app, &aal2(&challenge), Some(&weak_cookie)).await.status, StatusCode::OK, "back to the login page");
    let (_, challenge) = pkce();
    assert!(get(&w.app, &aal2(&challenge), Some(&strong_cookie)).await.location().starts_with(APP_CB));

    // A request that did not offer a step-up cannot be used for one (prompt=login).
    let (_, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, "&acr_values=urn%3Akith%3Aacr%3Aaal3&prompt=login"), Some(&strong_cookie)).await;
    let d = page_data(&page.text());
    assert!(d["step_up"].is_null(), "prompt=login asks for a full sign-in");
    let r = step_up(Some(strong_cookie.clone()), d.clone(), d["challenge_id"].clone()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
}

async fn preflight(app: &Router, path: &str, origin: &str, method: &str, headers: &str) -> Resp {
    call(
        app,
        "OPTIONS",
        path,
        &[
            (header::ORIGIN, origin),
            (header::ACCESS_CONTROL_REQUEST_METHOD, method),
            (header::ACCESS_CONTROL_REQUEST_HEADERS, headers),
        ],
        None,
        None,
    )
    .await
}

fn allow_origin(r: &Resp) -> Option<&str> {
    r.headers
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .map(|v| v.to_str().unwrap())
}

fn varies_by_origin(r: &Resp) -> bool {
    r.headers
        .get_all(header::VARY)
        .iter()
        .any(|v| v.to_str().unwrap().to_ascii_lowercase().contains("origin"))
}

/// A single-page app redeems its code with `fetch` from its own origin (spec §7.1.1).
#[tokio::test]
async fn browser_apps_may_call_the_token_endpoint_from_their_redirect_origin() {
    let w = world_with(|cfg| cfg.registration_token = Some("let-me-in".into()));
    let app_origin = "http://localhost:3000"; // APP_CB's origin
    let redeem_from = |origin: &'static str| {
        let app = w.app.clone();
        async move {
            let req = Request::post("/oauth/token")
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=authorization_code&client_id=app&code=nope&code_verifier=x",
                ))
                .unwrap();
            send(&app, req).await
        }
    };

    // The preflight, and the request itself, from a registered redirect origin.
    let p = preflight(&w.app, "/oauth/token", app_origin, "POST", "content-type").await;
    assert_eq!(p.status, StatusCode::NO_CONTENT);
    assert_eq!(allow_origin(&p), Some(app_origin));
    let methods = p.headers[header::ACCESS_CONTROL_ALLOW_METHODS]
        .to_str()
        .unwrap();
    assert!(methods.contains("POST"), "{methods}");
    let allowed = p.headers[header::ACCESS_CONTROL_ALLOW_HEADERS]
        .to_str()
        .unwrap();
    assert!(allowed.contains("content-type"), "{allowed}");
    assert!(varies_by_origin(&p));
    assert!(p
        .headers
        .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
        .is_none());
    let r = redeem_from(app_origin).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        allow_origin(&r),
        Some(app_origin),
        "errors are readable too"
    );
    assert!(r.json()["error"].is_string());
    assert!(varies_by_origin(&r));

    // Any other origin gets nothing it could read.
    let p = preflight(&w.app, "/oauth/token", "https://evil.example", "POST", "").await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);
    assert_eq!(allow_origin(&p), None);
    let r = redeem_from("https://evil.example").await;
    assert_eq!(allow_origin(&r), None);
    assert!(varies_by_origin(&r));
    // A look-alike of a registered origin is another origin.
    let p = preflight(&w.app, "/oauth/token", "http://localhost:30000", "POST", "").await;
    assert_eq!(allow_origin(&p), None);

    // A registered client's origin is allowed once it is registered; the default port
    // in its redirect URI is not part of the origin a browser sends.
    let spa = "https://spa.example";
    assert_eq!(
        allow_origin(&preflight(&w.app, "/oauth/token", spa, "POST", "").await),
        None
    );
    let reg = post_json_with(
        &w.app,
        "/oauth/register",
        json!({"redirect_uris": ["https://SPA.example:443/callback"], "token_endpoint_auth_method": "none"}),
        &[(header::AUTHORIZATION, "Bearer let-me-in")],
    )
    .await;
    assert_eq!(reg.status, StatusCode::CREATED, "{}", reg.text());
    assert_eq!(
        allow_origin(&preflight(&w.app, "/oauth/token", spa, "POST", "").await),
        Some(spa)
    );

    // Userinfo takes a bearer, so its preflight allows the authorization header, and a
    // 401 shows why.
    let p = preflight(
        &w.app,
        "/oauth/userinfo",
        app_origin,
        "GET",
        "authorization",
    )
    .await;
    assert_eq!(allow_origin(&p), Some(app_origin));
    let allowed = p.headers[header::ACCESS_CONTROL_ALLOW_HEADERS]
        .to_str()
        .unwrap();
    assert!(allowed.contains("authorization"), "{allowed}");
    let r = call(
        &w.app,
        "GET",
        "/oauth/userinfo",
        &[(header::ORIGIN, app_origin)],
        None,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(allow_origin(&r), Some(app_origin));
    let exposed = r.headers[header::ACCESS_CONTROL_EXPOSE_HEADERS]
        .to_str()
        .unwrap();
    assert!(exposed.contains("www-authenticate"), "{exposed}");

    // Discovery and keys are public: any origin, with or without an Origin header.
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/.well-known/jwks.json",
    ] {
        let r = call(
            &w.app,
            "GET",
            path,
            &[(header::ORIGIN, "https://evil.example")],
            None,
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(allow_origin(&r), Some("*"), "{path}");
        assert_eq!(
            allow_origin(&get(&w.app, path, None).await),
            Some("*"),
            "{path}"
        );
        let p = preflight(&w.app, path, "https://evil.example", "GET", "").await;
        assert_eq!(p.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(allow_origin(&p), Some("*"), "{path}");
    }

    // The pages a browser is sent to are not opened to scripts on other origins.
    for path in [
        "/oauth/login",
        "/oauth/consent",
        "/v1/auth/verify",
        "/oauth/register",
    ] {
        let p = preflight(&w.app, path, app_origin, "POST", "content-type").await;
        assert_eq!(allow_origin(&p), None, "{path}");
    }
}

/// The org queue page (spec §8.6.2) uses the hub session, not a token. The session must
/// be in the admin role at AAL 2 or more, and a change must come from the hub's own
/// origin, so another site, even one on the same registrable domain, can't approve.
#[tokio::test]
async fn the_admin_role_works_the_org_queue_from_a_hub_session() {
    let w = world_with(|cfg| cfg.admin_role = Some("admin".into()));
    let (_, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let cookie = login_with_passkey(&w, &page, &w.passkey).await.cookie().unwrap();

    assert_eq!(get(&w.app, "/v1/admin/org-requests", None).await.status, StatusCode::UNAUTHORIZED);
    let r = get(&w.app, "/v1/admin/org-requests", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["requests"], json!([]));
    assert_eq!(get(&w.app, "/admin/orgs", Some(&cookie)).await.status, StatusCode::OK);

    let approve = |origin: Option<&'static str>| {
        let app = w.app.clone();
        let cookie = cookie.clone();
        async move {
            let mut headers = vec![(header::COOKIE, cookie.as_str())];
            if let Some(o) = origin {
                headers.push((header::ORIGIN, o));
            }
            call(&app, "POST", "/v1/admin/org-requests/nope/approve", &headers, None, Some(json!({}))).await
        }
    };
    let r = approve(None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "no Origin: {}", r.text());
    let r = approve(Some("https://kb.localhost")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "another origin: {}", r.text());
    let r = approve(Some(ORIGIN)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "past the checks, to a request that isn't there: {}", r.text());
}

/// `login_hint` (OIDC Core 3.1.2.1) says who the app expects. A hub session of someone else
/// is not reused for it, so a shared browser does not hand the app the wrong account; a
/// hint that names nobody this hub knows is only a hint, and changes nothing.
#[tokio::test]
async fn login_hint_keeps_sso_from_signing_in_someone_else() {
    let w = world();
    let (_, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let cookie = r.cookie().expect("session cookie");

    // Another identity this hub holds a log for.
    let root = LocalSigner::generate(KeyType::Ed25519);
    let next = SignerPolicy::single(LocalSigner::generate(KeyType::Ed25519).id);
    let mut inc = new_inception(SignerPolicy::single(&root.id), &next, vec![]);
    inc.sign(&root).unwrap();
    let log = vec![inc];
    let bob = verify_log(&log, &VerifyOptions::default()).unwrap();
    w.hub.put_kel(&bob.did, log).unwrap();

    let hinted = |hint: &str, extra: &str| authorize_url("app", APP_CB, &challenge, &format!("&login_hint={}{extra}", enc(hint)));

    // The session's own identity: SSO as before.
    let r = get(&w.app, &hinted(&w.st.did, ""), Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(query(&r.location()).contains_key("code"));

    // Someone else: the login page, which knows who is expected.
    let r = get(&w.app, &hinted(&bob.did, ""), Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK, "the login page, not a code for the wrong account");
    let d = page_data(&r.text());
    assert_eq!(d["hint"]["identifier"], bob.did);
    assert_eq!(d["hint"]["did"], bob.did);
    assert!(d["step_up"].is_null(), "a session of someone else is not stepped up either");
    let r = get(&w.app, &hinted(&bob.did, "&prompt=none"), Some(&cookie)).await;
    assert_eq!(query(&r.location())["error"], "login_required");

    // A hint the hub can't place is only a hint.
    let r = get(&w.app, &hinted("nobody@example.com", ""), Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(query(&r.location()).contains_key("code"));
    let page = get(&w.app, &hinted("nobody@example.com", ""), None).await;
    let d = page_data(&page.text());
    assert_eq!(d["hint"]["identifier"], "nobody@example.com");
    assert!(d["hint"]["did"].is_null());

    // Too long to be anyone's address: ignored.
    let page = get(&w.app, &hinted(&"a".repeat(300), ""), None).await;
    assert!(page_data(&page.text())["hint"].is_null());
}

/// The email step (spec 7.4.1) narrows the passkey prompt to the account it found: the hub
/// remembers the credential id the browser sent with a passkey that verified, and answers
/// it while that device is active in the log.
#[tokio::test]
async fn the_email_step_narrows_the_passkey_prompt_to_that_account() {
    let w = world();
    let (_, challenge) = pkce();
    let hinted = || authorize_url("app", APP_CB, &challenge, &format!("&login_hint={}", enc(&w.st.did)));
    let login = |cred: &str, passkey: &LocalSigner| {
        let (app, did, cred, passkey) = (w.app.clone(), w.st.did.clone(), cred.to_string(), passkey.clone());
        let url = authorize_url("app", APP_CB, &challenge, "");
        async move {
            let page = get(&app, &url, None).await;
            let d = page_data(&page.text());
            let mut factor = passkey_factor(&passkey, d["message"].as_str().unwrap(), ORIGIN);
            factor["credential_id"] = json!(cred);
            post_json(&app, "/oauth/login", json!({"request_id": d["request_id"], "challenge_id": d["challenge_id"], "did": did, "factors": [factor]})).await
        }
    };

    // Nothing known yet: the page asks for any passkey, as before.
    let d = page_data(&get(&w.app, &hinted(), None).await.text());
    assert_eq!(d["hint"]["did"], w.st.did);
    assert_eq!(d["hint"]["credentials"], json!([]));

    // A passkey that does not verify teaches the hub nothing, and neither does a malformed id.
    assert_eq!(login("ZXZpbA", &LocalSigner::generate(KeyType::P256)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login("not an id!", &w.passkey).await.status, StatusCode::OK);
    assert_eq!(login(&"A".repeat(2000), &w.passkey).await.status, StatusCode::OK);
    assert!(w.hub.passkey_credentials(&w.st.did).is_empty());

    let r = login("cGhvbmUtY3JlZA", &w.passkey).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let d = page_data(&get(&w.app, &hinted(), None).await.text());
    assert_eq!(d["hint"]["credentials"], json!(["cGhvbmUtY3JlZA"]));
    let r = post_json(&w.app, "/oauth/login/identify", json!({"request_id": d["request_id"], "identifier": w.st.did})).await;
    assert_eq!(r.json(), json!({"did": w.st.did, "credentials": ["cGhvbmUtY3JlZA"]}));

    // Revoking the device in the log takes its credential out of the answer.
    let mut ev = next_event(&w.st, EventBody::RevokeDevice { device_id: "phone".into(), reason: None });
    ev.sign(&w.root).unwrap();
    let mut log = w.log.clone();
    log.push(ev);
    w.hub.put_kel(&w.st.did, log).unwrap();
    assert!(w.hub.passkey_credentials(&w.st.did).is_empty());
    let d = page_data(&get(&w.app, &hinted(), None).await.text());
    assert_eq!(d["hint"]["credentials"], json!([]));
}

/// A client that reads its own claim, such as DigitalOcean's `team_role`, gets it from
/// the client's `claims` in clients.json: renamed, its values mapped, one value picked.
#[tokio::test]
async fn per_client_claims_rename_and_map_roles() {
    // Ada signs in with her passkey: roles ["admin"], groups ["staff", "strong"].
    let client: Client = serde_json::from_value(json!({
        "client_id": "do",
        "redirect_uris": [APP_CB],
        "consent": "implied",
        "claims": {
            // First match wins: the most powerful role first.
            "team_role": {
                "source": "roles",
                "values": [
                    {"when": "owner", "value": "Owner"},
                    {"when": "admin", "value": "Modifier"},
                    {"when": "billing", "value": "Biller"}
                ],
                "default": "Member"
            },
            // A plain rename: every group, as a list.
            "do_groups": {"source": "groups", "multiple": true},
            // Every match, mapped, in the order of `values`.
            "tiers": {
                "source": "groups",
                "multiple": true,
                "values": [
                    {"when": "strong", "value": "gold"},
                    {"when": "nobody", "value": "silver"},
                    {"when": "staff", "value": "bronze"}
                ]
            },
            // No match: the default.
            "fallback": {
                "source": "roles",
                "values": [{"when": "billing", "value": "Biller"}],
                "default": "Member"
            },
            // No match and no default: the claim is left out.
            "absent": {"source": "roles", "values": [{"when": "billing", "value": "Biller"}]}
        }
    }))
    .unwrap();
    client.validate().unwrap();

    let w = world_with(|cfg| cfg.clients.push(client));
    let jwks = get(&w.app, "/.well-known/jwks.json", None).await.json();
    let (verifier, challenge) = pkce();
    // Not the groups scope: a client's own claims come with `openid`.
    let page = get(
        &w.app,
        &authorize_scoped("do", APP_CB, &challenge, "openid email", ""),
        None,
    )
    .await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let tok = redeem(
        &w,
        "do",
        r.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let id = verify_rs256(&jwks, tok["id_token"].as_str().unwrap());
    assert_eq!(id["team_role"], json!("Modifier"));
    assert_eq!(id["do_groups"], json!(["staff", "strong"]));
    assert_eq!(id["tiers"], json!(["gold", "bronze"]));
    assert_eq!(id["fallback"], json!("Member"));
    assert!(id.get("absent").is_none(), "{id}");
    // The defaults are untouched: no groups scope, no groups or roles.
    assert!(
        id.get("roles").is_none() && id.get("groups").is_none(),
        "{id}"
    );

    // userinfo says the same.
    let ui = send(
        &w.app,
        Request::get("/oauth/userinfo")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", tok["access_token"].as_str().unwrap()),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .json();
    assert_eq!(ui["team_role"], json!("Modifier"));
    assert_eq!(ui["tiers"], json!(["gold", "bronze"]));

    // Other clients see none of it.
    let (verifier, challenge) = pkce();
    let page = get(&w.app, &authorize_url("app", APP_CB, &challenge, ""), None).await;
    let r = login_with_passkey(&w, &page, &w.passkey).await;
    let tok = redeem(
        &w,
        "app",
        r.json()["redirect"].as_str().unwrap(),
        &verifier,
        None,
    )
    .await;
    let id = verify_rs256(&jwks, tok["id_token"].as_str().unwrap());
    assert!(id.get("team_role").is_none(), "{id}");
    assert_eq!(id["roles"], json!(["admin"]));
}

#[test]
fn per_client_claims_are_checked() {
    let with = |claims: Value| -> Result<(), String> {
        let c: Client = serde_json::from_value(json!({
            "client_id": "do",
            "redirect_uris": [APP_CB],
            "claims": claims
        }))
        .map_err(|e| e.to_string())?;
        c.validate().map_err(|e| e.to_string())
    };
    let one = json!({"source": "roles", "values": [{"when": "admin", "value": "Modifier"}]});
    assert!(with(json!({"team_role": one})).is_ok());
    // A claim the hub sets itself cannot be replaced.
    for name in [
        "sub", "iss", "aud", "exp", "nonce", "acr", "email", "groups", "roles", "",
    ] {
        assert!(with(json!({ (name): one })).is_err(), "{name}");
    }
    // Only roles and groups are sources.
    assert!(with(json!({"x": {"source": "attrs", "multiple": true}})).is_err());
    // One value needs `values` to say which one.
    assert!(with(json!({"x": {"source": "roles"}})).is_err());
    assert!(with(json!({"x": {"source": "roles", "default": "Member"}})).is_err());
    // Empty names and values are mistakes.
    assert!(
        with(json!({"x": {"source": "roles", "values": [{"when": "", "value": "A"}]}})).is_err()
    );
    assert!(
        with(json!({"x": {"source": "roles", "values": [{"when": "a", "value": ""}]}})).is_err()
    );
    // Unknown keys are typos, not ignored.
    assert!(with(json!({"x": {"source": "roles", "multiple": true, "defualt": "A"}})).is_err());
}
