//! Kith for native phone apps (Android, iOS): one Rust core, exported through UniFFI.
//!
//! The app keeps the device key where the platform keeps keys (StrongBox or the TEE on
//! Android, the Secure Enclave on iOS), asks for a fingerprint or a face before every
//! signature, and does the HTTP. This crate does the protocol: it says what to send,
//! checks what the hub sent back, and decides what the device key may sign.
//!
//! The device key signs only through [`DeviceKeySigner`], and only these messages, each
//! checked first (spec §1.6, §2.2, §2.3, §7.13, §7.15):
//!
//! | Call | The key signs | Checked |
//! |------|---------------|---------|
//! | [`JoinToSign::sign`] | the `add_device` event that adds this key | the event is the next one on the identity's log and adds exactly this device |
//! | [`start_session`] | a grant for a new session key | the device is active in the log, holds `session`, and has this key |
//! | [`sign_login`] | a sign-in challenge | it is plainly a sign-in challenge for this identity, and current |
//! | [`HandoffToApprove::approve_body`] | a handoff's message | it names this hub's handoff, and is current |
//!
//! A hub that sent a grant's signing input as a "challenge" would get back a grant for a
//! session key of its choosing, so nothing here signs bytes it was handed unchecked.
//!
//! The key is P-256. The platform signs SHA-256 ECDSA over the message, as Android's
//! `SHA256withECDSA` and iOS's `ecdsaSignatureMessageX962SHA256` do, and may return the
//! signature DER-encoded (both platforms do) or as raw `r || s`.

use std::sync::Arc;

use kith_core::kel::{verify_log, DeviceKind, Event, EventBody, KeyState};
use kith_core::keys::{key_sig_alg, KeyType, PublicKey, SecretKey, Sig, VerifyOptions};
use kith_core::session::{self, DeviceSigner, SessionKey};
use kith_core::util::{b64u, now};
use serde_json::{json, Value};

uniffi::setup_scaffolding!();

/// What a phone app gets back when something is wrong.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KithError {
    /// The hub sent something this device will not sign. Show it; don't retry blindly.
    #[error("refused: {reason}")]
    Refused { reason: String },
    /// Input the app passed in is malformed.
    #[error("invalid: {reason}")]
    Invalid { reason: String },
    /// The platform's signer failed, or the person cancelled the prompt.
    #[error("signer: {reason}")]
    Signer { reason: String },
}

type Result<T> = std::result::Result<T, KithError>;

fn invalid(e: impl std::fmt::Display) -> KithError {
    KithError::Invalid { reason: e.to_string() }
}

fn refused(reason: impl Into<String>) -> KithError {
    KithError::Refused { reason: reason.into() }
}

/// The platform's key store. Implemented in Kotlin or Swift.
#[uniffi::export(with_foreign)]
pub trait DeviceKeySigner: Send + Sync {
    /// Sign `message` with the device's P-256 key: ECDSA over SHA-256 of `message`.
    /// Return the signature DER-encoded or as raw `r || s`. This is where the platform
    /// shows its biometric prompt; return [`KithError::Signer`] if the person cancels.
    /// Called on the thread that called into this crate, so never call in from the UI
    /// thread.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>>;
}

/// Sign through the platform and turn what it returns into a raw, low-S `r || s` that
/// verifies under `key`, so a key mix-up shows here and not as a refused request.
fn platform_sign(signer: &dyn DeviceKeySigner, key: &PublicKey, message: &[u8]) -> Result<Vec<u8>> {
    let out = signer.sign(message.to_vec())?;
    let sig = if out.len() == 64 {
        p256::ecdsa::Signature::from_slice(&out)
    } else {
        p256::ecdsa::Signature::from_der(&out)
    }
    .map_err(|e| KithError::Signer { reason: format!("not a P-256 signature: {e}") })?;
    let sig = sig.normalize_s().unwrap_or(sig).to_bytes().to_vec();
    key.verify(message, &sig)
        .map_err(|_| KithError::Signer { reason: "the signature does not verify under this device's key".into() })?;
    Ok(sig)
}

fn sig_json(key: &str, raw: &[u8]) -> Sig {
    Sig { signer: key.into(), alg: key_sig_alg(KeyType::P256).into(), sig: b64u(raw), webauthn: None }
}

fn p256_key(key: &str) -> Result<PublicKey> {
    let k = PublicKey::from_did_key(key).map_err(invalid)?;
    if k.kty != KeyType::P256 {
        return Err(invalid("the device key must be P-256"));
    }
    Ok(k)
}

fn parse<T: serde::de::DeserializeOwned>(what: &str, s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| invalid(format!("{what}: {e}")))
}

fn log_state(kel_json: &str) -> Result<KeyState> {
    let events: Vec<Event> = parse("key log", kel_json)?;
    verify_log(&events, &VerifyOptions::default()).map_err(|e| refused(format!("the key log does not verify: {e}")))
}

// ------------------------------------------------------------------ keys

/// The device key's id, a `did:key:zDn…`, from its public key as the platform gives it:
/// SubjectPublicKeyInfo DER (Android's `PublicKey.getEncoded()`) or an uncompressed or
/// compressed SEC1 point (iOS's `SecKeyCopyExternalRepresentation`).
#[uniffi::export]
pub fn device_key_id(public_key: Vec<u8>) -> Result<String> {
    let k = if public_key.first() == Some(&0x30) {
        PublicKey::p256_from_spki_der(&public_key)
    } else {
        p256::PublicKey::from_sec1_bytes(&public_key)
            .map_err(|e| kith_core::Error::Invalid(e.to_string()))
            .and_then(|p| PublicKey::p256_from_spki_der(p256::pkcs8::EncodePublicKey::to_public_key_der(&p).map_err(|e| kith_core::Error::Invalid(e.to_string()))?.as_bytes()))
    }
    .map_err(invalid)?;
    Ok(k.to_did_key())
}

/// The short code a person compares between the phone and the page that approves it
/// (spec §7.13), e.g. `1a2b-3c4d-5e6f`.
#[uniffi::export]
pub fn fingerprint(key: String) -> String {
    kith_core::util::key_fingerprint(&key)
}

// ------------------------------------------------------------------ joining (§7.13)

fn check_aal(aal: u8) -> Result<()> {
    if !(1..=3).contains(&aal) {
        return Err(invalid("aal is 1, 2 or 3"));
    }
    Ok(())
}

/// The body of `POST /v1/join`: this device, a `hardware` key at `aal`. A key that needs
/// a biometric for every signature is `aal` 3 (spec §1.3.3); one that doesn't is 1.
#[uniffi::export]
pub fn join_request_body(key: String, name: String, aal: u8) -> Result<String> {
    p256_key(&key)?;
    check_aal(aal)?;
    Ok(json!({"device": {"key": key, "name": name, "kind": "hardware", "aal": aal}}).to_string())
}

/// A join request that an identity claimed, checked and ready for the device's proof.
#[derive(uniffi::Object)]
pub struct JoinToSign {
    did: String,
    device_id: String,
    device_count: u32,
    key: String,
    message: Vec<u8>,
}

#[uniffi::export]
impl JoinToSign {
    /// The identity that claimed this device. Show it and ask before signing.
    pub fn did(&self) -> String {
        self.did.clone()
    }
    /// This device's id in the identity's log, once added.
    pub fn device_id(&self) -> String {
        self.device_id.clone()
    }
    /// How many devices the identity has now, before this one.
    pub fn device_count(&self) -> u32 {
        self.device_count
    }
    /// Sign the event (the platform asks for a fingerprint) and return the body of
    /// `POST /v1/join/{id}/pop`.
    pub fn sign(&self, signer: Arc<dyn DeviceKeySigner>) -> Result<String> {
        let sig = platform_sign(signer.as_ref(), &p256_key(&self.key)?, &self.message)?;
        Ok(json!({"sig": sig_json(&self.key, &sig)}).to_string())
    }
}

/// Check a claimed join request before the device signs it: `status_json` is
/// `GET /v1/join/{id}`, `kel_json` is `GET /v1/kel/{did}` for the DID it names. The event
/// must be the next one on that log, unsigned, and add exactly the device this app asked
/// for (key, name, `hardware`, `aal`, caps `session` and `alias`), and the message must be
/// the event's.
#[uniffi::export]
pub fn check_join(status_json: String, kel_json: String, key: String, name: String, aal: u8) -> Result<Arc<JoinToSign>> {
    let s: Value = parse("join request", &status_json)?;
    if s["state"] == "failed" {
        return Err(refused(format!("the hub couldn't add the device: {}", s["error"].as_str().unwrap_or("unknown error"))));
    }
    let did = s["did"].as_str().ok_or_else(|| refused("no identity has claimed this device yet"))?;
    let st = log_state(&kel_json)?;
    if st.did != did {
        return Err(refused("the key log is for another identity"));
    }
    let ev: Event = serde_json::from_value(s["event"].clone()).map_err(|e| refused(format!("the hub's event: {e}")))?;
    if ev.did.as_deref() != Some(did) || ev.seq != st.seq + 1 || ev.prev.as_deref() != Some(st.digest.as_str()) || !ev.sigs.is_empty() {
        return Err(refused(format!("the hub's event is not the next one on {did}'s log")));
    }
    let EventBody::AddDevice { device } = &ev.body else {
        return Err(refused("the hub's event does not add a device"));
    };
    let caps = ["session", "alias"];
    if device.key != key
        || device.name != name
        || device.kind != DeviceKind::Hardware
        || device.aal != aal
        || device.caps != caps
        || device.rp_id.is_some()
        || device.xkey.is_some()
    {
        return Err(refused("the hub's event describes this device differently than it asked"));
    }
    let message = ev.signing_message().map_err(invalid)?;
    if s["message"].as_str().map(str::as_bytes) != Some(&message[..]) {
        return Err(refused("the hub's message does not match its event"));
    }
    Ok(Arc::new(JoinToSign {
        did: did.into(),
        device_id: device.id.clone(),
        device_count: st.devices.len() as u32,
        key,
        message,
    }))
}

/// Once the request is `done`: the identity's log (`GET /v1/kel/{did}`) must have this
/// device, with this key, active.
#[uniffi::export]
pub fn check_joined(kel_json: String, did: String, device_id: String, key: String) -> Result<()> {
    let st = log_state(&kel_json)?;
    if st.did != did {
        return Err(refused("the key log is for another identity"));
    }
    if st.device(&device_id).map(|d| d.key.as_str()) != Some(key.as_str()) {
        return Err(refused("the hub says the device was added, but its log does not have it"));
    }
    Ok(())
}

// ------------------------------------------------------------------ sessions (§2.2)

/// A form field of a request body.
#[derive(uniffi::Record)]
pub struct FormField {
    pub name: String,
    pub value: String,
}

/// A session key, certified by the device key, held only in memory.
#[derive(uniffi::Object)]
pub struct Session {
    key: SessionKey,
    aal: u8,
    expires_at: i64,
}

#[uniffi::export]
impl Session {
    pub fn did(&self) -> String {
        self.key.did.clone()
    }
    /// The grant: a JWS the device key signed over the session key.
    pub fn grant(&self) -> String {
        self.key.grant.clone()
    }
    /// The AAL the grant claims: the device's.
    pub fn aal(&self) -> u8 {
        self.aal
    }
    /// When the grant ends, in Unix seconds.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
    /// A single-use session token for `aud` (a hub's issuer), good for two minutes.
    pub fn session_token(&self, aud: String) -> Result<String> {
        self.key.session_token(&aud, json!({})).map_err(invalid)
    }
    /// The form for `POST {hub}/v1/oauth/token` (RFC 8693): this session's token for
    /// the hub `hub`, exchanged for an access token for `audience`.
    pub fn token_exchange_form(&self, hub: String, audience: String) -> Result<Vec<FormField>> {
        let f = |n: &str, v: &str| FormField { name: n.into(), value: v.into() };
        Ok(vec![
            f("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            f("subject_token", &self.session_token(hub)?),
            f("subject_token_type", "urn:kith:params:oauth:token-type:session"),
            f("audience", &audience),
        ])
    }
}

/// The longest a phone's grant lasts. Every grant takes a fingerprint, and the session
/// key lives only in memory, so keep them short.
pub const MAX_SESSION_TTL: i64 = 3600;

/// Start a session (spec §2.2): the device key, behind a fingerprint, signs a grant for a
/// new Ed25519 session key. `kel_json` is the identity's log; the device must be active
/// in it with this key and the `session` cap. `ttl_secs` is 1 to [`MAX_SESSION_TTL`].
#[uniffi::export]
pub fn start_session(kel_json: String, device_id: String, key: String, ttl_secs: i64, signer: Arc<dyn DeviceKeySigner>) -> Result<Arc<Session>> {
    if !(1..=MAX_SESSION_TTL).contains(&ttl_secs) {
        return Err(invalid(format!("a phone's session lasts 1 to {MAX_SESSION_TTL} seconds")));
    }
    let st = log_state(&kel_json)?;
    let dev = st.device(&device_id).ok_or_else(|| refused(format!("device {device_id} is not active in the log")))?.clone();
    if dev.key != key {
        return Err(refused("the log has another key for this device"));
    }
    if !dev.has_cap("session") {
        return Err(refused("this device may not start sessions"));
    }
    let pk = p256_key(&key)?;
    let sign = |msg: &[u8]| -> kith_core::Result<Vec<u8>> {
        platform_sign(signer.as_ref(), &pk, msg).map_err(|e| kith_core::Error::Invalid(e.to_string()))
    };
    let start = now();
    let sk = SessionKey::create(&st.did, &dev, DeviceSigner::External { kty: KeyType::P256, sign: &sign }, ttl_secs)
        .map_err(|e| KithError::Signer { reason: e.to_string() })?;
    Ok(Arc::new(Session { key: sk, aal: dev.aal, expires_at: start.saturating_add(ttl_secs) }))
}

// ------------------------------------------------------------------ challenge login (§2.3)

/// Sign a hub's sign-in challenge (`POST /v1/auth/challenge`'s `message`) and return the
/// factor for `POST /v1/auth/verify`: `{"type": "signature", "sig": …}`. Refuses anything
/// that is not plainly a current sign-in challenge for `did`.
#[uniffi::export]
pub fn sign_login(challenge_message: String, did: String, key: String, signer: Arc<dyn DeviceKeySigner>) -> Result<String> {
    session::check_login_challenge(&challenge_message, &did, now()).map_err(|e| refused(e.to_string()))?;
    let sig = platform_sign(signer.as_ref(), &p256_key(&key)?, challenge_message.as_bytes())?;
    Ok(json!({"type": "signature", "sig": sig_json(&key, &sig)}).to_string())
}

// ------------------------------------------------------------------ handoff (§7.15)

/// A computer's request to be signed in by this phone, checked.
#[derive(uniffi::Object)]
pub struct HandoffToApprove {
    id: String,
    challenge_id: String,
    message: String,
    page: Value,
}

#[uniffi::export]
impl HandoffToApprove {
    /// The app the computer is signing in to, or `None` for the hub's own account page.
    pub fn client_name(&self) -> Option<String> {
        self.page["client_name"].as_str().map(String::from)
    }
    /// The computer's browser, as the hub saw it.
    pub fn browser(&self) -> String {
        self.page["browser"].as_str().unwrap_or("").into()
    }
    /// The computer's address, as the hub saw it.
    pub fn ip(&self) -> String {
        self.page["ip"].as_str().unwrap_or("").into()
    }
    /// This phone's address, as the hub saw it. When it equals [`Self::ip`] the two are
    /// likely on the same network.
    pub fn phone_ip(&self) -> String {
        self.page["phone_ip"].as_str().unwrap_or("").into()
    }
    pub fn expires_at(&self) -> i64 {
        self.page["expires_at"].as_i64().unwrap_or(0)
    }
    /// The AAL the app asks for. Above [`Self::max_aal`] the hub will refuse the approval.
    pub fn min_aal(&self) -> u8 {
        self.page["min_aal"].as_u64().unwrap_or(1).min(3) as u8
    }
    /// The most a sign-in by phone is worth (2): a QR code can be relayed.
    pub fn max_aal(&self) -> u8 {
        self.page["max_aal"].as_u64().unwrap_or(2).min(3) as u8
    }
    /// Sign the handoff's message (the platform asks for a fingerprint) and return the
    /// body of `POST {hub}/v1/handoff/{id}/approve`.
    pub fn approve_body(&self, did: String, key: String, signer: Arc<dyn DeviceKeySigner>) -> Result<String> {
        check_handoff_message(&self.message, &self.id_url(), now())?;
        let sig = platform_sign(signer.as_ref(), &p256_key(&key)?, self.message.as_bytes())?;
        Ok(json!({
            "challenge_id": self.challenge_id,
            "did": did,
            "factors": [{"type": "signature", "sig": sig_json(&key, &sig)}],
        })
        .to_string())
    }
    /// The handoff's id, for `POST {hub}/v1/handoff/{id}/approve` or `/deny`.
    pub fn id(&self) -> String {
        self.id.clone()
    }
}

impl HandoffToApprove {
    fn id_url(&self) -> String {
        self.page["uri"].as_str().unwrap_or_default().to_string()
    }
}

/// The handoff's message must be the hub's sign-in-by-phone text for this hub's handoff
/// `uri`, current, and nothing else: no JWS signing input has spaces or newlines.
fn check_handoff_message(message: &str, uri: &str, now: i64) -> Result<()> {
    let bad = |why: &str| Err(refused(format!("not a sign-in request from this hub: {why}")));
    let lines: Vec<&str> = message.split('\n').collect();
    let [head, blank, u, version, nonce, iat, exp] = lines[..] else { return bad("wrong number of lines") };
    let field = |line: &str, name: &str| line.strip_prefix(name).and_then(|v| v.strip_prefix(": ")).map(str::to_string);
    let Some((rp, rest)) = head.split_once(" wants you to sign in to ") else { return bad("unexpected text") };
    if rp.is_empty() || rp.contains(char::is_whitespace) || !rest.contains(" on another device with your ") || !rest.ends_with(" identity.") || !blank.is_empty() {
        return bad("unexpected text");
    }
    if field(u, "URI").as_deref() != Some(uri) || version != "Version: 1" {
        return bad("it is for another page");
    }
    if field(nonce, "Nonce").is_none_or(|n| n.is_empty() || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return bad("bad nonce");
    }
    let (Some(iat), Some(exp)) = (field(iat, "Issued At").and_then(|v| v.parse::<i64>().ok()), field(exp, "Expiration Time").and_then(|v| v.parse::<i64>().ok())) else {
        return bad("bad times");
    };
    if iat > now.saturating_add(session::LEEWAY) || exp < now.saturating_sub(session::LEEWAY) || exp < iat || exp.saturating_sub(iat) > 600 {
        return bad("expired, not yet valid, or too long-lived");
    }
    Ok(())
}

/// Check a handoff the phone scanned: `hub` is the identity's hub (`https://hub.example`,
/// as the app joined it), `url` is the link in the QR code, and `page_json` is what
/// `GET {url}` with `Accept: application/json` returned. The link must be this hub's
/// `/handoff/{id}`, and the message the hub's sign-in-by-phone text for it.
#[uniffi::export]
pub fn check_handoff(hub: String, url: String, page_json: String) -> Result<Arc<HandoffToApprove>> {
    let hub = hub.trim_end_matches('/');
    let Some(id) = url.strip_prefix(&format!("{hub}/handoff/")) else {
        return Err(refused("that code is not a sign-in request from this identity's hub"));
    };
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(refused("that code is not a sign-in request"));
    }
    let mut page: Value = parse("handoff", &page_json)?;
    if page["id"] != id {
        return Err(refused("the hub answered for another sign-in request"));
    }
    let message = page["message"].as_str().ok_or_else(|| refused("the hub sent no message to sign"))?.to_string();
    let challenge_id = page["challenge_id"].as_str().ok_or_else(|| refused("the hub sent no challenge"))?.to_string();
    let uri = format!("{hub}/handoff/{id}");
    check_handoff_message(&message, &uri, now())?;
    page["uri"] = json!(uri);
    Ok(Arc::new(HandoffToApprove { id: id.into(), challenge_id, message, page }))
}

// ------------------------------------------------------------------ for tests

/// A software P-256 key behind the [`DeviceKeySigner`] interface, returning DER as the
/// platforms do. For tests and the emulator's demo mode only: the key is in memory.
#[derive(uniffi::Object)]
pub struct SoftwareSigner {
    secret: SecretKey,
}

#[uniffi::export]
impl SoftwareSigner {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(SoftwareSigner { secret: SecretKey::generate(KeyType::P256) })
    }
    pub fn key_id(&self) -> String {
        self.secret.public().to_did_key()
    }
}

#[uniffi::export]
impl DeviceKeySigner for SoftwareSigner {
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>> {
        let raw = self.secret.sign(&message);
        let sig = p256::ecdsa::Signature::from_slice(&raw).map_err(|e| KithError::Signer { reason: e.to_string() })?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePublicKey;

    /// Answers with whatever the test hands it.
    struct Fixed(Vec<u8>);
    impl DeviceKeySigner for Fixed {
        fn sign(&self, _: Vec<u8>) -> Result<Vec<u8>> {
            Ok(self.0.clone())
        }
    }

    fn keypair() -> (p256::ecdsa::SigningKey, String) {
        let sk = p256::ecdsa::SigningKey::random(&mut rand_core());
        let id = device_key_id(sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec()).unwrap();
        (sk, id)
    }

    fn rand_core() -> p256::elliptic_curve::rand_core::OsRng {
        p256::elliptic_curve::rand_core::OsRng
    }

    #[test]
    fn a_key_has_one_id_however_the_platform_encodes_it() {
        let (sk, id) = keypair();
        let vk = sk.verifying_key();
        assert!(id.starts_with("did:key:zDn"));
        assert_eq!(device_key_id(vk.to_encoded_point(false).as_bytes().to_vec()).unwrap(), id);
        assert_eq!(device_key_id(vk.to_encoded_point(true).as_bytes().to_vec()).unwrap(), id);
        assert!(device_key_id(vec![4, 1, 2]).is_err());
        let ed = SecretKey::generate(KeyType::Ed25519).public().to_did_key();
        assert!(join_request_body(ed, "x".into(), 3).is_err(), "P-256 only");
        assert!(join_request_body(id.clone(), "x".into(), 4).is_err());
        assert!(join_request_body(id, "x".into(), 0).is_err());
    }

    #[test]
    fn signatures_come_back_raw_and_low_s_whatever_the_platform_sends() {
        use p256::ecdsa::signature::Signer;
        let (sk, id) = keypair();
        let pk = p256_key(&id).unwrap();
        let msg = b"message";
        let sig: p256::ecdsa::Signature = sk.sign(msg);
        // The same signature with s negated: valid ECDSA, but high-S.
        let (r, s) = (sig.r(), sig.s());
        let high = p256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s.as_ref()).to_bytes()).unwrap();
        let want = sig.normalize_s().unwrap_or(sig).to_bytes().to_vec();
        for answer in [sig.to_der().as_bytes().to_vec(), sig.to_bytes().to_vec(), high.to_der().as_bytes().to_vec(), high.to_bytes().to_vec()] {
            assert_eq!(platform_sign(&Fixed(answer), &pk, msg).unwrap(), want);
        }
        assert!(matches!(platform_sign(&Fixed(vec![1; 10]), &pk, msg), Err(KithError::Signer { .. })));
        let (other, _) = keypair();
        let theirs: p256::ecdsa::Signature = other.sign(msg);
        assert!(matches!(platform_sign(&Fixed(theirs.to_der().as_bytes().to_vec()), &pk, msg), Err(KithError::Signer { .. })));
    }

    fn handoff_message(uri: &str, iat: i64, exp: i64) -> String {
        format!("hub.example wants you to sign in to Demo App on another device with your Kith identity.\n\nURI: {uri}\nVersion: 1\nNonce: abc123\nIssued At: {iat}\nExpiration Time: {exp}")
    }

    #[test]
    fn a_handoff_message_must_be_this_hubs_and_current() {
        let uri = "https://hub.example/handoff/h1";
        let t = now();
        assert!(check_handoff_message(&handoff_message(uri, t, t + 300), uri, t).is_ok());
        for bad in [
            handoff_message("https://evil.example/handoff/h1", t, t + 300),
            handoff_message("https://hub.example/handoff/h2", t, t + 300),
            handoff_message(uri, t - 900, t - 600),
            handoff_message(uri, t, t + 3600),
            handoff_message(uri, t, t + 300) + "\nextra",
            handoff_message(uri, t, t + 300).replace("hub.example wants", "hub example wants"),
            "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJ4In0".into(),
        ] {
            assert!(matches!(check_handoff_message(&bad, uri, t), Err(KithError::Refused { .. })), "{bad}");
        }
    }

    #[test]
    fn a_scanned_code_must_be_this_hubs_handoff() {
        let t = now();
        let page = |id: &str, uri: &str| json!({"id": id, "challenge_id": "c", "message": handoff_message(uri, t, t + 300)}).to_string();
        let hub = "https://hub.example".to_string();
        let ok = check_handoff(hub.clone(), "https://hub.example/handoff/h1".into(), page("h1", "https://hub.example/handoff/h1")).unwrap();
        assert_eq!((ok.id(), ok.max_aal()), ("h1".to_string(), 2));
        for (url, p) in [
            ("https://evil.example/handoff/h1", page("h1", "https://hub.example/handoff/h1")),
            ("https://hub.example/handoff/h1", page("h2", "https://hub.example/handoff/h1")),
            ("https://hub.example/handoff/h1", page("h1", "https://hub.example/handoff/h2")),
            ("https://hub.example/handoff/h1/../x", page("h1/../x", "https://hub.example/handoff/h1/../x")),
        ] {
            assert!(matches!(check_handoff(hub.clone(), url.into(), p), Err(KithError::Refused { .. })), "{url}");
        }
    }

    #[test]
    fn a_session_is_short() {
        let s = SoftwareSigner::new();
        for ttl in [0, MAX_SESSION_TTL + 1] {
            assert!(matches!(start_session("[]".into(), "d".into(), s.key_id(), ttl, s.clone()), Err(KithError::Invalid { .. })));
        }
    }
}
