//! Discord: plain OAuth 2.0 (no ID token), linked from the account page, with the
//! account's membership and roles in one server as attributes. A stand-in Discord on a
//! loopback port answers the token endpoint, `/users/@me` and the member lookup the
//! way Discord documents them.

#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use kith_core::jws;
use kith_core::kel::{new_inception, verify_log, Device, DeviceKind};
use kith_core::keys::{KeyType, LocalSigner, VerifyOptions};
use kith_core::policy::SignerPolicy;
use kith_core::util::{b64u, random_id, sha256};
use kith_hub::oidc::{Client, Consent, SubjectType};
use kith_hub::upstream::{DiscordGuild, Protocol, Upstream};
use kith_hub::{Hub, HubConfig};

const ISSUER: &str = "http://localhost:7777";
const APP_CB: &str = "http://localhost:3000/cb";
const CLIENT_ID: &str = "1300000000000000000";
const SECRET: &str = "discord-secret";
const GUILD: &str = "339469406964940811";
const MOD_ROLE: &str = "400000000000000001";
const OTHER_ROLE: &str = "400000000000000002";

/// The stand-in: one Discord account, whose server membership a test can change.
struct Discord {
    base: String,
    /// code → (PKCE challenge, account id)
    codes: Mutex<HashMap<String, (String, String)>>,
    /// access token → account id
    tokens: Mutex<HashMap<String, String>>,
    /// account id → roles in the server; absent means not a member.
    members: Mutex<HashMap<String, Vec<String>>>,
    /// Extra members `/users/@me` returns, to check the hub ignores them.
    extra: Mutex<Value>,
}

async fn token(State(d): State<Arc<Discord>>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> (StatusCode, Json<Value>) {
    use base64::Engine;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{SECRET}"));
    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(&format!("Basic {basic}")) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"})));
    }
    let issued = d.codes.lock().unwrap().remove(f.get("code").map(String::as_str).unwrap_or_default());
    let Some((_, user)) = issued.filter(|(c, _)| f.get("code_verifier").is_some_and(|v| b64u(sha256(v.as_bytes())) == *c)) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"})));
    };
    let at = random_id();
    d.tokens.lock().unwrap().insert(at.clone(), user);
    // Discord's answer: no id_token.
    (StatusCode::OK, Json(json!({"access_token": at, "token_type": "Bearer", "expires_in": 604800, "refresh_token": "r", "scope": "identify guilds.members.read"})))
}

fn who(d: &Discord, headers: &HeaderMap) -> Option<String> {
    let at = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
    d.tokens.lock().unwrap().get(at).cloned()
}

async fn me(State(d): State<Arc<Discord>>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    let Some(id) = who(&d, &headers) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "401: Unauthorized", "code": 0})));
    };
    let mut v = json!({"id": id, "username": format!("user{id}"), "global_name": "Ada", "avatar": null, "discriminator": "0"});
    if let Value::Object(extra) = d.extra.lock().unwrap().clone() {
        v.as_object_mut().unwrap().extend(extra);
    }
    (StatusCode::OK, Json(v))
}

async fn member(State(d): State<Arc<Discord>>, Path(guild): Path<String>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    let Some(id) = who(&d, &headers) else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"message": "401: Unauthorized", "code": 0})));
    };
    match d.members.lock().unwrap().get(&id) {
        Some(roles) if guild == GUILD => (StatusCode::OK, Json(json!({"roles": roles, "nick": null, "joined_at": "2017-07-01T00:00:00+00:00"}))),
        _ => (StatusCode::NOT_FOUND, Json(json!({"message": "Unknown Guild", "code": 10004}))),
    }
}

async fn start_discord() -> Arc<Discord> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let d = Arc::new(Discord { base, codes: Default::default(), tokens: Default::default(), members: Default::default(), extra: Mutex::new(json!({})) });
    let app = Router::new()
        .route("/api/oauth2/token", post(token))
        .route("/api/users/@me", get(me))
        .route("/api/users/@me/guilds/{guild}/member", get(member))
        .with_state(d.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    d
}

fn discord_upstream(d: &Discord) -> Upstream {
    let mut u = Upstream::discord(CLIENT_ID, SECRET, Some(GUILD));
    u.authorization_endpoint = Some(format!("{}/oauth2/authorize", d.base));
    u.token_endpoint = Some(format!("{}/api/oauth2/token", d.base));
    u.userinfo_endpoint = Some(format!("{}/api/users/@me", d.base));
    let g = u.discord_guild.as_mut().unwrap();
    g.api = Some(format!("{}/api", d.base));
    g.roles.insert(MOD_ROLE.into(), "mod".into());
    u
}

struct Person {
    did: String,
    laptop: LocalSigner,
}

fn person(hub: &Hub) -> Person {
    let root = LocalSigner::generate(KeyType::Ed25519);
    let laptop = LocalSigner::generate(KeyType::Ed25519);
    let next = SignerPolicy::single(LocalSigner::generate(KeyType::Ed25519).id);
    let dev = Device { id: "laptop".into(), key: laptop.id.clone(), name: "laptop".into(), kind: DeviceKind::Software, aal: 1, caps: vec!["session".into(), "alias".into()], rp_id: None, xkey: None };
    let mut inc = new_inception(SignerPolicy::single(&root.id), &next, vec![dev]);
    inc.sign(&root).unwrap();
    inc.sign(&laptop).unwrap();
    let did = verify_log(std::slice::from_ref(&inc), &VerifyOptions::default()).unwrap().did;
    hub.put_kel(&did, vec![inc]).unwrap();
    Person { did, laptop }
}

struct World {
    app: Router,
    hub: Arc<Hub>,
    discord: Arc<Discord>,
}

async fn world() -> World {
    let dir = std::env::temp_dir().join(format!("kith-discord-{}", random_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let discord = start_discord().await;
    // A group for the server's moderators, and one for anyone in the server.
    let bundle = json!({
        "version": 1,
        "groups": {
            "discord-mods": {"rule": "principal has discord_roles && principal.discord_roles.contains(\"mod\")"},
            "discord": {"rule": "principal has discord_member && principal.discord_member"}
        },
        "roles": {},
        "directory": {},
        "policies": ""
    });
    std::fs::write(dir.join("bundle.json"), bundle.to_string()).unwrap();
    let mut cfg = HubConfig::new(ISSUER, dir.join("data"));
    cfg.bundle_path = Some(dir.join("bundle.json"));
    cfg.clients = vec![Client {
        client_id: "app".into(),
        client_secret: None,
        redirect_uris: vec![APP_CB.into()],
        name: Some("Demo App".into()),
        audience: None,
        subject_type: SubjectType::Public,
        id_token_signed_response_alg: "EdDSA".into(),
        consent: Consent::Implied,
        ..Default::default()
    }];
    cfg.upstreams = vec![discord_upstream(&discord)];
    let hub = Hub::open(cfg).unwrap();
    World { app: kith_hub::router(hub.clone()), hub, discord }
}

#[derive(Debug)]
struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_string()
    }
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap().to_string()).find(|c| c.starts_with(&format!("{name}=")) && !c.ends_with('='))
    }
}

/// A request, from `cookie`'s browser, with the hub's own Origin when `own_page`.
async fn call(app: &Router, method: &str, uri: &str, cookie: Option<&str>, own_page: bool, body: Option<Value>) -> Resp {
    let mut b = Request::builder().method(method).uri(uri).extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4000))));
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if own_page {
        b = b.header(header::ORIGIN, ISSUER);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let r = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    Resp { status, headers, body: r.into_body().collect().await.unwrap().to_bytes().to_vec() }
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn dec(s: &str) -> String {
    let (mut out, b, mut i) = (vec![], s.as_bytes(), 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn query(url: &str) -> HashMap<String, String> {
    url.split_once('?').map(|(_, q)| q).unwrap_or_default().split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), dec(v))).collect()
}

fn page_data(html: &str) -> Value {
    let start = html.find(r#"<script id="kith-data" type="application/json">"#).unwrap() + 47;
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

/// Sign in on the account page with the laptop key; the hub session cookie.
async fn account_session(w: &World, p: &Person) -> String {
    let d = page_data(&call(&w.app, "GET", "/whoami", None, false, None).await.text());
    let sig = p.laptop.sign(d["message"].as_str().unwrap().as_bytes()).unwrap();
    let r = call(&w.app, "POST", "/whoami", None, false, Some(json!({"challenge_id": d["challenge_id"], "did": p.did, "factors": [{"type": "signature", "sig": sig}]}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.cookie("kith_session").expect("session cookie")
}

/// The browser at Discord: approve as `user`, and come back with a code. `to` is
/// where the hub sent the browser.
async fn approve(w: &World, to: &Resp, user: &str, cookie: Option<&str>) -> Resp {
    let url = destination(to);
    assert!(url.starts_with(&format!("{}/oauth2/authorize?", w.discord.base)), "{url}");
    let q = query(&url);
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["scope"], "identify guilds.members.read");
    assert_eq!(q["redirect_uri"], format!("{ISSUER}/oauth/upstream/discord/callback"));
    assert!(!q.contains_key("nonce"), "no ID token, so no nonce");
    let code = random_id();
    w.discord.codes.lock().unwrap().insert(code.clone(), (q["code_challenge"].clone(), user.into()));
    let state_cookie = to.cookie("kith_upstream").expect("state cookie");
    let cookies = match cookie {
        Some(c) => format!("{c}; {state_cookie}"),
        None => state_cookie,
    };
    call(&w.app, "GET", &format!("/oauth/upstream/discord/callback?code={code}&state={}", q["state"]), Some(&cookies), false, None).await
}

/// Where the hub sends the browser: a redirect for sign-in, `{"url"}` for linking.
fn destination(r: &Resp) -> String {
    match r.status {
        StatusCode::SEE_OTHER => r.location(),
        StatusCode::OK => serde_json::from_slice::<Value>(&r.body).unwrap()["url"].as_str().unwrap().to_string(),
        s => panic!("{s}: {}", r.text()),
    }
}

fn account_page(r: &Resp) -> Value {
    page_data(&r.text())
}

/// A hub access token for the account page's session, as an app sees one: sign in
/// to `app` with the session cookie (SSO) and redeem the code.
async fn app_token(w: &World, cookie: &str) -> Value {
    let verifier = format!("{}{}", random_id(), random_id());
    let challenge = b64u(sha256(verifier.as_bytes()));
    let url = format!("/oauth/authorize?response_type=code&client_id=app&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256", enc(APP_CB));
    let r = call(&w.app, "GET", &url, Some(cookie), false, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    redeem(w, &r.location(), &verifier).await
}

async fn redeem(w: &World, redirect: &str, verifier: &str) -> Value {
    let code = query(redirect)["code"].clone();
    let body = [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", APP_CB), ("code_verifier", verifier), ("client_id", "app")]
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&");
    let r = w.app.clone().oneshot(Request::post("/oauth/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(Body::from(body)).unwrap()).await.unwrap();
    let tok: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    jws::decode(tok["access_token"].as_str().expect("access token")).unwrap().claims
}

fn alias(user: &str) -> String {
    format!("https://discord.com#{user}")
}

#[tokio::test]
async fn link_from_the_account_page_with_server_roles() {
    let w = world().await;
    let ada = person(&w.hub);
    w.discord.members.lock().unwrap().insert("111".into(), vec![MOD_ROLE.into(), OTHER_ROLE.into()]);
    let cookie = account_session(&w, &ada).await;

    // The page offers Discord, not yet linked.
    let page = account_page(&call(&w.app, "GET", "/whoami", Some(&cookie), false, None).await);
    assert_eq!(page["providers"][0]["id"], "discord");
    assert!(page["providers"][0]["alias"].is_null());

    // Link: out to Discord and back to the account page.
    let to = call(&w.app, "POST", "/whoami/link/discord", Some(&cookie), true, None).await;
    assert_eq!(query(&destination(&to))["prompt"], "consent");
    let back = approve(&w, &to, "111", Some(&cookie)).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.text());
    assert_eq!(back.location(), "/whoami");

    let page = account_page(&call(&w.app, "GET", "/whoami", Some(&cookie), false, None).await);
    let p = &page["providers"][0];
    assert_eq!(p["alias"], alias("111"));
    assert_eq!(p["attrs"]["discord_username"], "user111");
    assert_eq!(p["attrs"]["discord_member"], true);
    assert_eq!(p["attrs"]["discord_roles"], json!(["mod", OTHER_ROLE]));
    assert!(page["linked"].as_array().unwrap().contains(&json!(alias("111"))));

    // A passkey/device sign-in now carries the Discord attributes, and group rules see them.
    let at = app_token(&w, &cookie).await;
    assert_eq!(at["attrs"]["discord_id"], "111");
    assert_eq!(at["attrs"]["discord_member"], true);
    let groups: Vec<&str> = at["groups"].as_array().unwrap().iter().filter_map(|g| g.as_str()).collect();
    assert!(groups.contains(&"discord-mods") && groups.contains(&"discord"), "{groups:?}");

    // Signing in with Discord works too, and refreshes what the hub remembers: the
    // account has since left the server.
    w.discord.members.lock().unwrap().clear();
    let verifier = format!("{}{}", random_id(), random_id());
    let challenge = b64u(sha256(verifier.as_bytes()));
    let url = format!("/oauth/authorize?response_type=code&client_id=app&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256&prompt=login", enc(APP_CB));
    let login = page_data(&call(&w.app, "GET", &url, None, false, None).await.text());
    assert_eq!(login["upstreams"][0]["name"], "Discord");
    let to = call(&w.app, "GET", &format!("/oauth/upstream/discord/start?request_id={}", login["request_id"].as_str().unwrap()), None, false, None).await;
    assert!(!query(&destination(&to)).contains_key("prompt"));
    let back = approve(&w, &to, "111", None).await;
    assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.text());
    assert!(back.location().starts_with(APP_CB), "{}", back.location());
    let discord_session = back.cookie("kith_session").expect("Discord login session");
    let at = redeem(&w, &back.location(), &verifier).await;
    assert_eq!(at["sub"], ada.did);
    assert_eq!(at["attrs"]["discord_member"], false);
    assert_eq!(at["attrs"]["discord_roles"], json!([]));
    let page = account_page(&call(&w.app, "GET", "/whoami", Some(&cookie), false, None).await);
    assert_eq!(page["providers"][0]["attrs"]["discord_member"], false);

    // Until then, the Discord login's session signs in to apps without asking.
    let sso = format!("/oauth/authorize?response_type=code&client_id=app&redirect_uri={}&scope=openid&state=s&nonce=n&code_challenge={challenge}&code_challenge_method=S256", enc(APP_CB));
    assert_eq!(call(&w.app, "GET", &sso, Some(&discord_session), false, None).await.status, StatusCode::SEE_OTHER);

    // Unlink: the attributes go with it, and the account no longer signs in as Ada.
    let r = call(&w.app, "POST", "/v1/account/unlink", Some(&cookie), true, Some(json!({"alias": alias("111")}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let page = account_page(&call(&w.app, "GET", "/whoami", Some(&cookie), false, None).await);
    assert!(page["providers"][0]["alias"].is_null());
    // The session that came through Discord ends with the link (as with `alias_unlink`).
    let r = call(&w.app, "GET", &sso, Some(&discord_session), false, None).await;
    assert_eq!(r.status, StatusCode::OK, "unlinked Discord session is not reused: {}", r.headers.get(header::LOCATION).map(|v| v.to_str().unwrap()).unwrap_or_default());
    let at = app_token(&w, &cookie).await;
    assert!(at["attrs"].get("discord_member").is_none(), "{}", at["attrs"]);
}

#[tokio::test]
async fn linking_needs_the_account_page_and_one_identity_per_account() {
    let w = world().await;
    let (ada, bob) = (person(&w.hub), person(&w.hub));
    let ada_cookie = account_session(&w, &ada).await;

    // No session, or another site's form: refused before leaving for Discord.
    let r = call(&w.app, "POST", "/whoami/link/discord", None, true, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = call(&w.app, "POST", "/whoami/link/discord", Some(&ada_cookie), false, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = call(&w.app, "POST", "/whoami/link/nope", Some(&ada_cookie), true, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let to = call(&w.app, "POST", "/whoami/link/discord", Some(&ada_cookie), true, None).await;
    assert_eq!(approve(&w, &to, "222", Some(&ada_cookie)).await.status, StatusCode::SEE_OTHER);

    // Bob can't take the same Discord account.
    let bob_cookie = account_session(&w, &bob).await;
    let to = call(&w.app, "POST", "/whoami/link/discord", Some(&bob_cookie), true, None).await;
    let r = approve(&w, &to, "222", Some(&bob_cookie)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());

    // Nor unlink Ada's.
    let r = call(&w.app, "POST", "/v1/account/unlink", Some(&bob_cookie), true, Some(json!({"alias": alias("222")}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Linking another Discord account replaces Ada's first one.
    let to = call(&w.app, "POST", "/whoami/link/discord", Some(&ada_cookie), true, None).await;
    assert_eq!(approve(&w, &to, "333", Some(&ada_cookie)).await.status, StatusCode::SEE_OTHER);
    let page = account_page(&call(&w.app, "GET", "/whoami", Some(&ada_cookie), false, None).await);
    assert_eq!(page["providers"][0]["alias"], alias("333"));
    assert!(!page["linked"].as_array().unwrap().contains(&json!(alias("222"))));
}

#[tokio::test]
async fn only_the_server_check_sets_membership() {
    let w = world().await;
    let ada = person(&w.hub);
    // Not a member, but the profile claims otherwise: the hub drops what it didn't check.
    *w.discord.extra.lock().unwrap() = json!({"discord_member": true, "discord_roles": ["mod"]});
    let cookie = account_session(&w, &ada).await;
    let to = call(&w.app, "POST", "/whoami/link/discord", Some(&cookie), true, None).await;
    assert_eq!(approve(&w, &to, "444", Some(&cookie)).await.status, StatusCode::SEE_OTHER);
    let at = app_token(&w, &cookie).await;
    assert_eq!(at["attrs"]["discord_member"], false);
    assert_eq!(at["attrs"]["discord_roles"], json!([]));
    assert!(!at["groups"].as_array().unwrap().contains(&json!("discord-mods")));
}

#[test]
fn discord_config_checks() {
    let ok = Upstream::discord(CLIENT_ID, SECRET, Some(GUILD));
    ok.validate().unwrap();
    assert_eq!(ok.protocol, Protocol::Oauth2);
    Upstream::discord(CLIENT_ID, SECRET, None).validate().unwrap();

    // Plain OAuth needs every endpoint spelled out: there is no discovery.
    let mut u = ok.clone();
    u.userinfo_endpoint = None;
    assert!(u.validate().is_err());
    // The member lookup needs its scope.
    let mut u = ok.clone();
    u.scope = "identify".into();
    assert!(u.validate().is_err());
    let mut u = ok.clone();
    u.discord_guild = Some(DiscordGuild { id: "not-a-snowflake".into(), roles: Default::default(), api: None });
    assert!(u.validate().is_err());
    // No claim map may produce the server attributes.
    let mut u = ok.clone();
    u.attributes.insert("verified".into(), "discord_member".into());
    assert!(u.validate().is_err());

    // A JSON file for `kith hub serve --upstreams` round-trips.
    let v = serde_json::to_value(&ok).unwrap();
    assert_eq!(v["protocol"], "oauth2");
    let back: Upstream = serde_json::from_value(v).unwrap();
    assert_eq!(back.discord_guild.unwrap().id, GUILD);
}
