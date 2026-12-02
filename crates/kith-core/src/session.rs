//! Device → session key chains, session tokens and delegation.
//!
//! ```text
//! did:kith (KEL) ──lists──▶ device key ──signs──▶ grant JWT { cnf.jwk = session key }
//!                                                      │
//!                            session key ──signs──▶ session / delegation JWT
//!                                                   header.kith_grant = grant JWT
//! ```
//!
//! A verifier resolves the DID's KEL, checks the device is currently active, checks
//! the grant, then checks the outer token with the session key the grant certifies.
//!
//! The session key need not have been made by the process that holds the device key:
//! [`certify_child`] signs a grant for a public key another process made and names it
//! with an instance label (spec §3.2.1), so one agent device can vouch for a swarm of
//! short-lived children without a single key log event.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::jws;
use crate::kel::{Device, KeyState};
use crate::keys::{KeyType, PublicKey, SecretKey};
use crate::util::{now, random_id};
use crate::{Error, Result};

pub const TYP_GRANT: &str = "kith-grant+jwt";
pub const TYP_SESSION: &str = "kith-session+jwt";
pub const TYP_DELEGATION: &str = "kith-delegation+jwt";
/// Allowed clock skew, seconds.
pub const LEEWAY: i64 = 60;
/// Session proofs are single-use and short lived.
pub const MAX_SESSION_TOKEN_TTL: i64 = 300;
/// The longest a device grant may live (spec §3.2).
pub const MAX_GRANT_TTL: i64 = 24 * 3600;
/// The longest instance label, in characters (spec §3.2.1).
pub const MAX_INST_LEN: usize = 64;

/// Refuse an instance label that is not 1 to [`MAX_INST_LEN`] characters of `A-Z a-z 0-9
/// . _ : -` (spec §3.2.1). Labels reach policies, logs and URLs, so they stay plain
/// ASCII: no whitespace, no control or bidirectional characters, nothing a log line or
/// a `like` pattern could mistake for structure.
pub fn check_instance_label(label: &str) -> Result<()> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    if label.is_empty() || label.len() > MAX_INST_LEN || !label.bytes().all(plain) {
        return Err(Error::Token(format!("an instance label is 1 to {MAX_INST_LEN} characters of A-Z a-z 0-9 . _ : -")));
    }
    Ok(())
}

/// The sign-in challenge a hub hands out (spec §2.3).
pub fn login_challenge(rp: &str, did: &str, iss: &str, nonce: &str, iat: i64, exp: i64) -> String {
    format!("{rp} wants you to sign in with your Kith identity:\n{did}\n\nURI: {iss}\nVersion: 1\nNonce: {nonce}\nIssued At: {iat}\nExpiration Time: {exp}")
}

/// The longest a sign-in challenge may claim to be good for.
const MAX_CHALLENGE_TTL: i64 = 600;

/// Refuse to sign a "challenge" unless it is a sign-in challenge for `did` that is
/// current. A device key signs grants too, so a hub that sent a grant's signing input
/// as the challenge would get back a grant for a session key of its choosing. The
/// sign-in text has spaces and newlines, which a JWS signing input never does.
pub fn check_login_challenge(message: &str, did: &str, now: i64) -> Result<()> {
    let bad = |why: &str| Err(Error::Token(format!("not a sign-in challenge: {why}")));
    let lines: Vec<&str> = message.split('\n').collect();
    let [head, who, blank, uri, version, nonce, iat, exp] = lines[..] else { return bad("wrong number of lines") };
    let field = |line: &str, name: &str| line.strip_prefix(name).and_then(|v| v.strip_prefix(": ")).map(str::to_string);
    let rp = head.strip_suffix(" wants you to sign in with your Kith identity:");
    if rp.is_none_or(|r| r.is_empty() || r.contains(char::is_whitespace)) || !blank.is_empty() {
        return bad("unexpected text");
    }
    if who != did {
        return bad("it names another identity");
    }
    if field(uri, "URI").is_none_or(|u| u.is_empty()) || version != "Version: 1" {
        return bad("unexpected URI or version");
    }
    if field(nonce, "Nonce").is_none_or(|n| n.is_empty() || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return bad("bad nonce");
    }
    let (Some(iat), Some(exp)) = (field(iat, "Issued At").and_then(|v| v.parse::<i64>().ok()), field(exp, "Expiration Time").and_then(|v| v.parse::<i64>().ok())) else {
        return bad("bad times");
    };
    if iat > now.saturating_add(LEEWAY) || exp < now.saturating_sub(LEEWAY) || exp < iat || exp.saturating_sub(iat) > MAX_CHALLENGE_TTL {
        return bad("expired, not yet valid, or too long-lived");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cnf {
    pub jwk: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantClaims {
    pub iss: String,
    pub dev: String,
    pub cnf: Cnf,
    pub aal: u8,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    /// The instance this grant certifies (spec §3.2.1): a label the device holder chose for
    /// a key another process made. A device's own session grant has none. Present, it
    /// must pass [`check_instance_label`], and `null` is not "absent".
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "crate::authz::present")]
    pub inst: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// Action name or glob: `Query.invoices`, `Invoice.*`, `*`.
    pub action: String,
    /// Resource (`Type::"id"`) or `*`.
    #[serde(default = "star")]
    pub resource: String,
}

fn star() -> String {
    "*".into()
}

fn glob(pattern: &str, value: &str) -> bool {
    pattern == "*" || pattern == value || pattern.strip_suffix('*').is_some_and(|p| value.starts_with(p))
}

impl Capability {
    pub fn new(action: impl Into<String>) -> Self {
        Capability { action: action.into(), resource: star() }
    }
    pub fn allows(&self, action: &str, resource: &str) -> bool {
        glob(&self.action, action) && glob(&self.resource, resource)
    }
}

pub fn caps_allow(caps: &[Capability], action: &str, resource: &str) -> bool {
    caps.iter().any(|c| c.allows(action, resource))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub cap: Vec<Capability>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// Something that can turn a DID into verified key state (a hub, a local cache, …).
pub trait KelResolver {
    fn resolve(&self, did: &str) -> Result<KeyState>;
}

impl KelResolver for HashMap<String, KeyState> {
    fn resolve(&self, did: &str) -> Result<KeyState> {
        self.get(did).cloned().ok_or_else(|| Error::NotFound(did.into()))
    }
}

/// How a device signs a grant.
pub enum DeviceSigner<'a> {
    Key(&'a SecretKey),
    /// A passkey: signs through WebAuthn (software authenticator here).
    /// `user_verified` is what the authenticator reports about the user (PIN or
    /// biometric, not just presence); verifiers cap the grant's AAL without it.
    Passkey { key: &'a SecretKey, rp_id: &'a str, origin: &'a str, user_verified: bool },
    /// A key that never enters this process (Secure Enclave, TPM, PKCS#11, an
    /// agent): `sign` returns the raw signature a `kty` key produces.
    External { kty: KeyType, sign: &'a dyn Fn(&[u8]) -> Result<Vec<u8>> },
}

/// A session key certified by a device.
#[derive(Clone)]
pub struct SessionKey {
    pub did: String,
    pub secret: SecretKey,
    pub grant: String,
}

/// A grant from `device` for `key`: the one place a grant is signed, whoever made the key.
fn sign_grant(did: &str, device: &Device, signer: DeviceSigner, key: &PublicKey, inst: Option<&str>, ttl: i64) -> Result<String> {
    let iat = now();
    let claims = GrantClaims {
        iss: did.into(),
        dev: device.id.clone(),
        // Rebuilt from the key, so nothing else a caller's JWK carried (a private
        // member, say) can end up in a grant that travels.
        cnf: Cnf { jwk: key.to_jwk() },
        aal: device.aal,
        iat,
        exp: iat.saturating_add(ttl),
        jti: random_id(),
        inst: inst.map(String::from),
    };
    let header = json!({"typ": TYP_GRANT, "kid": format!("{did}#{}", device.id)});
    let claims = serde_json::to_value(&claims)?;
    match signer {
        DeviceSigner::Key(k) => jws::sign(header, &claims, k),
        DeviceSigner::Passkey { key, rp_id, origin, user_verified } => jws::sign_webauthn_with(header, &claims, key, rp_id, origin, user_verified),
        DeviceSigner::External { kty, sign } => jws::sign_with(header, &claims, kty, sign),
    }
}

/// Certify a key another process made (spec §3.2.1): the parent holds `device`'s key, the
/// child made `child` and sent only its public half, and the grant this returns names it,
/// labelled `inst`. The child signs in with the grant and its own key, as a session does.
/// No key log event is written, and none could be needed: a grant never is.
///
/// The grant is capped like any other: `ttl` is 1 second to [`MAX_GRANT_TTL`] (a day), and
/// it is worth what `device` is worth, which for an agent device is AAL 1. `device` must
/// hold the `session` cap, and `child` must be an Ed25519 key, as session tokens are
/// signed with EdDSA. Nothing proves the child holds `child`: a grant only helps whoever
/// does, and the parent decides whom to certify.
pub fn certify_child(did: &str, device: &Device, signer: DeviceSigner, child: &PublicKey, inst: &str, ttl: i64) -> Result<String> {
    check_instance_label(inst)?;
    if !device.has_cap("session") {
        return Err(Error::Token("device is not allowed to create sessions".into()));
    }
    if !(1..=MAX_GRANT_TTL).contains(&ttl) {
        return Err(Error::Token(format!("a grant lasts 1 to {MAX_GRANT_TTL} seconds")));
    }
    if child.kty != KeyType::Ed25519 {
        return Err(Error::Unsupported("a child's key must be Ed25519".into()));
    }
    sign_grant(did, device, signer, child, Some(inst), ttl)
}

impl SessionKey {
    pub fn create(did: &str, device: &Device, signer: DeviceSigner, ttl: i64) -> Result<Self> {
        let secret = SecretKey::generate(KeyType::Ed25519);
        let grant = sign_grant(did, device, signer, &secret.public(), None, ttl)?;
        Ok(SessionKey { did: did.into(), secret, grant })
    }

    /// The child's side of [`certify_child`]: the key it made and the grant its parent
    /// signed for it. Refuses a grant that names another key, so a mix-up shows here and
    /// not as a refused login.
    pub fn from_grant(secret: SecretKey, grant: &str) -> Result<Self> {
        let g = jws::decode(grant)?;
        if g.header["typ"] != TYP_GRANT {
            return Err(Error::Token("not a grant".into()));
        }
        let gc: GrantClaims = serde_json::from_value(g.claims).map_err(|e| Error::Token(format!("grant: {e}")))?;
        if PublicKey::from_jwk(&gc.cnf.jwk)? != secret.public() {
            return Err(Error::Token("the grant certifies another key".into()));
        }
        Ok(SessionKey { did: gc.iss, secret, grant: grant.into() })
    }

    fn sign(&self, typ: &str, claims: Value) -> Result<String> {
        jws::sign(json!({"typ": typ, "kith_grant": self.grant}), &claims, &self.secret)
    }

    /// A short-lived, single-use proof of possession for `aud` (e.g. a hub).
    pub fn session_token(&self, aud: &str, extra: Value) -> Result<String> {
        let iat = now();
        let mut claims = json!({"iss": self.did, "aud": aud, "iat": iat, "exp": iat + 120, "jti": random_id()});
        if let Value::Object(m) = extra {
            for (k, v) in m {
                claims[k] = v;
            }
        }
        self.sign(TYP_SESSION, claims)
    }

    /// Delegate `caps` to another identity (`to`), redeemable at `aud`.
    pub fn delegate(&self, to: &str, aud: &str, caps: Vec<Capability>, ttl: i64) -> Result<String> {
        let iat = now();
        let claims = DelegationClaims { iss: self.did.clone(), sub: to.into(), aud: aud.into(), cap: caps, iat, exp: iat.saturating_add(ttl), jti: random_id() };
        self.sign(TYP_DELEGATION, serde_json::to_value(claims)?)
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedChain {
    pub did: String,
    pub device: Device,
    pub aal: u8,
    pub session_key: PublicKey,
    pub header: Value,
    pub claims: Value,
    pub grant: GrantClaims,
}

/// Claim times are signed but not trusted: arithmetic on them saturates, so an extreme
/// value is rejected or capped instead of panicking or wrapping around a limit.
fn check_times(iat: i64, exp: i64, now: i64) -> Result<()> {
    if exp.saturating_add(LEEWAY) <= now || iat.saturating_sub(LEEWAY) > now || exp < iat {
        return Err(Error::Expired);
    }
    Ok(())
}

/// Verify a session-key-signed token of type `typ` and its device grant.
pub fn verify_chain(token: &str, typ: &str, resolver: &dyn KelResolver, now: i64) -> Result<VerifiedChain> {
    let outer = jws::decode(token)?;
    if outer.header["typ"] != typ {
        return Err(Error::Token(format!("expected typ {typ}")));
    }
    let grant_jwt = outer.header["kith_grant"].as_str().ok_or_else(|| Error::Token("missing kith_grant".into()))?;
    let grant = jws::decode(grant_jwt)?;
    if grant.header["typ"] != TYP_GRANT {
        return Err(Error::Token("kith_grant has wrong typ".into()));
    }
    let gc: GrantClaims = serde_json::from_value(grant.claims.clone()).map_err(|e| Error::Token(format!("grant: {e}")))?;
    let state = resolver.resolve(&gc.iss)?;
    let device = state
        .device(&gc.dev)
        .cloned()
        .ok_or_else(|| Error::Token(format!("device {} is not active for {}", gc.dev, gc.iss)))?;
    // Every chain starts with a grant, so this covers delegations as well as sessions.
    if !device.has_cap("session") {
        return Err(Error::Token("device is not allowed to create sessions".into()));
    }
    // A passkey grant is bound to the relying party the device was enrolled with.
    let asserted = jws::verify_info(&grant, &PublicKey::from_did_key(&device.key)?, device.rp_id.as_deref())?;
    check_times(gc.iat, gc.exp, now)?;
    // A grant certifies a session key. Bound its life, so a grant obtained by trickery,
    // or a stolen session key, stops working within a day even before revocation.
    if gc.exp.saturating_sub(gc.iat) > MAX_GRANT_TTL {
        return Err(Error::Token("grant lifetime too long".into()));
    }

    // A label that is not plain is refused, not ignored: dropping it would make an
    // instance look like the device's own session.
    if let Some(inst) = &gc.inst {
        check_instance_label(inst)?;
    }

    let session_key = PublicKey::from_jwk(&gc.cnf.jwk)?;
    jws::verify(&outer, &session_key)?;
    let iat = outer.claims["iat"].as_i64().ok_or_else(|| Error::Token("missing iat".into()))?;
    let exp = outer.claims["exp"].as_i64().ok_or_else(|| Error::Token("missing exp".into()))?;
    check_times(iat, exp, now)?;
    if exp > gc.exp.saturating_add(LEEWAY) {
        return Err(Error::Token("token outlives its grant".into()));
    }
    if typ == TYP_SESSION && exp.saturating_sub(iat) > MAX_SESSION_TOKEN_TTL {
        return Err(Error::Token("session token lifetime too long".into()));
    }
    if outer.claims["iss"] != gc.iss {
        return Err(Error::Token("iss does not match grant".into()));
    }
    // What the grant is worth is what the device proved when it signed it: a passkey
    // that only reported presence, not user verification, is single-factor.
    let mut aal = gc.aal.min(device.aal);
    if asserted.is_some_and(|a| !a.user_verified) {
        aal = aal.min(1);
    }
    Ok(VerifiedChain { did: gc.iss.clone(), aal, device, session_key, header: outer.header, claims: outer.claims, grant: gc })
}

pub fn verify_session_token(token: &str, aud: &str, resolver: &dyn KelResolver, now: i64) -> Result<VerifiedChain> {
    let v = verify_chain(token, TYP_SESSION, resolver, now)?;
    if v.claims["aud"] != aud {
        return Err(Error::Token("audience mismatch".into()));
    }
    Ok(v)
}

pub fn verify_delegation(token: &str, aud: &str, resolver: &dyn KelResolver, now: i64) -> Result<(VerifiedChain, DelegationClaims)> {
    let v = verify_chain(token, TYP_DELEGATION, resolver, now)?;
    let d: DelegationClaims = serde_json::from_value(v.claims.clone()).map_err(|e| Error::Token(format!("delegation: {e}")))?;
    if d.aud != aud {
        return Err(Error::Token("delegation audience mismatch".into()));
    }
    Ok((v, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kel::{tests::fixture, verify_log};
    use crate::keys::VerifyOptions;

    #[test]
    fn session_chain_roundtrip() {
        let f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let dev = st.device(&f.device_id).unwrap().clone();
        let sk = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), 3600).unwrap();
        let tok = sk.session_token("https://hub.example", json!({})).unwrap();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st.clone());
        let v = verify_session_token(&tok, "https://hub.example", &r, now()).unwrap();
        assert_eq!(v.did, st.did);
        assert_eq!(v.aal, 2);
        assert!(verify_session_token(&tok, "https://other", &r, now()).is_err());
        assert!(verify_session_token(&tok, "https://hub.example", &r, now() + 7200).is_err());
    }

    #[test]
    fn grants_have_a_maximum_lifetime() {
        let f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let dev = st.device(&f.device_id).unwrap().clone();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st.clone());
        let ok = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), MAX_GRANT_TTL).unwrap();
        assert!(verify_session_token(&ok.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_ok());
        let long = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), 10 * 365 * 86400).unwrap();
        assert!(verify_session_token(&long.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err(), "a ten-year grant");
        let del = long.delegate("did:kith:someone", "aud", vec![Capability::new("*")], 600).unwrap();
        assert!(verify_delegation(&del, "aud", &r, now()).is_err(), "delegations rest on the same grant");
    }

    #[test]
    fn login_challenges_are_checked_before_signing() {
        let (did, iss, t) = ("did:kith:abc", "http://127.0.0.1:7777", now());
        let good = login_challenge("localhost", did, iss, "n0nce", t, t + 300);
        assert!(check_login_challenge(&good, did, t).is_ok(), "{good}");
        // What a hub would send to have a device sign a grant for a key it holds.
        let grant_input = format!("{}.{}", crate::util::b64u(br#"{"typ":"kith-grant+jwt"}"#), crate::util::b64u(br#"{"iss":"did:kith:abc"}"#));
        assert!(check_login_challenge(&grant_input, did, t).is_err(), "a JWS signing input");
        assert!(check_login_challenge(&login_challenge("localhost", "did:kith:other", iss, "n", t, t + 300), did, t).is_err(), "someone else's DID");
        assert!(check_login_challenge(&login_challenge("localhost", did, iss, "n", t - 900, t - 600), did, t).is_err(), "expired");
        assert!(check_login_challenge(&login_challenge("localhost", did, iss, "n", t, t + 86400), did, t).is_err(), "lives too long");
        assert!(check_login_challenge(&login_challenge("localhost", did, iss, "", t, t + 300), did, t).is_err(), "no nonce");
        assert!(check_login_challenge(&format!("{good}\nextra"), did, t).is_err(), "trailing lines");
        assert!(check_login_challenge(&good.replacen("Version: 1", "Version: 2", 1), did, t).is_err());
    }

    #[test]
    fn revoked_device_breaks_chain() {
        let mut f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let dev = st.device(&f.device_id).unwrap().clone();
        let sk = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), 3600).unwrap();
        let mut ev = crate::kel::next_event(&st, crate::kel::EventBody::RevokeDevice { device_id: dev.id.clone(), reason: None });
        ev.sign(&f.root).unwrap();
        f.log.push(ev);
        let st2 = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let mut r = HashMap::new();
        r.insert(st2.did.clone(), st2);
        let tok = sk.session_token("aud", json!({})).unwrap();
        assert!(verify_session_token(&tok, "aud", &r, now()).is_err());
    }

    #[test]
    fn delegation_verifies_and_caps_glob() {
        let f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let dev = st.device(&f.device_id).unwrap().clone();
        let sk = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), 3600).unwrap();
        let tok = sk.delegate("did:kith:someone", "hub", vec![Capability::new("Query.invoice*")], 600).unwrap();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st);
        let (_, d) = verify_delegation(&tok, "hub", &r, now()).unwrap();
        assert!(caps_allow(&d.cap, "Query.invoices", "*"));
        assert!(!caps_allow(&d.cap, "Mutation.payInvoice", "*"));
    }

    /// A device without the `session` cap (a revoke-only relay, say) can't vouch for an
    /// identity: not for a session token, and not for a delegation either.
    #[test]
    fn grants_need_the_session_cap() {
        use crate::kel::{next_event, Device, DeviceKind, EventBody};
        let mut f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let relay = crate::keys::LocalSigner::generate(KeyType::Ed25519);
        let dev = Device { id: "relay".into(), key: relay.id.clone(), name: "relay".into(), kind: DeviceKind::Software, aal: 1, caps: vec!["revoke".into()], rp_id: None, xkey: None };
        let mut ev = next_event(&st, EventBody::AddDevice { device: dev.clone() });
        ev.sign(&f.root).unwrap();
        ev.sign(&relay).unwrap();
        f.log.push(ev);
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st.clone());

        let sk = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&relay.secret), 3600).unwrap();
        assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err());
        let del = sk.delegate("did:kith:someone", "hub", vec![Capability::new("*")], 600).unwrap();
        assert!(verify_delegation(&del, "hub", &r, now()).is_err());

        // The same calls from a device that has the cap still work.
        let ok = st.device(&f.device_id).unwrap().clone();
        let sk = SessionKey::create(&st.did, &ok, DeviceSigner::Key(&f.device.secret), 3600).unwrap();
        let del = sk.delegate("did:kith:someone", "hub", vec![Capability::new("*")], 600).unwrap();
        assert!(verify_delegation(&del, "hub", &r, now()).is_ok());
    }

    /// A passkey grant is worth what its assertion proved: with user verification the
    /// device's AAL, without it AAL 1 (as on the challenge-login path). It also has
    /// to be for the relying party the device was enrolled with.
    #[test]
    fn passkey_grants_carry_what_the_assertion_proved() {
        use crate::kel::{next_event, Device, DeviceKind, EventBody};
        let mut f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let passkey = crate::keys::LocalSigner::generate(KeyType::P256);
        let dev = Device { id: "pk".into(), key: passkey.id.clone(), name: "pk".into(), kind: DeviceKind::Passkey, aal: 3, caps: vec!["session".into()], rp_id: Some("example.com".into()), xkey: None };
        let mut ev = next_event(&st, EventBody::AddDevice { device: dev.clone() });
        ev.sign(&f.root).unwrap();
        let msg = ev.signing_message().unwrap();
        ev.add_sig(crate::webauthn::soft_sign_message(&passkey, "example.com", "https://example.com", &msg).unwrap());
        f.log.push(ev);
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st.clone());

        let aal_of = |rp_id: &str, user_verified: bool| -> Result<u8> {
            let signer = DeviceSigner::Passkey { key: &passkey.secret, rp_id, origin: "https://example.com", user_verified };
            let sk = SessionKey::create(&st.did, &dev, signer, 3600)?;
            Ok(verify_session_token(&sk.session_token("aud", json!({}))?, "aud", &r, now())?.aal)
        };
        assert_eq!(aal_of("example.com", true).unwrap(), 3, "user verified: the device's level");
        assert_eq!(aal_of("example.com", false).unwrap(), 1, "only present: AAL 1");
        assert!(aal_of("evil.example", true).is_err(), "a grant for another relying party");
    }

    /// Times come from signed but untrusted claims; extreme ones are rejected, and
    /// neither panic nor wrap around the lifetime limit.
    #[test]
    fn extreme_times_cannot_dodge_the_lifetime_limit() {
        let f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let dev = st.device(&f.device_id).unwrap().clone();
        let mut r = HashMap::new();
        r.insert(st.did.clone(), st.clone());
        // A grant that lasts until the end of time, and a token inside it that does too.
        let sk = SessionKey::create(&st.did, &dev, DeviceSigner::Key(&f.device.secret), i64::MAX - 1000 - now()).unwrap();
        let tok = sk.session_token("aud", json!({"iat": i64::MIN + 1000, "exp": i64::MAX - 1000})).unwrap();
        assert!(verify_session_token(&tok, "aud", &r, now()).is_err(), "a token valid for 2^64 seconds");
        let tok = sk.session_token("aud", json!({"iat": 0, "exp": i64::MAX})).unwrap();
        assert!(verify_session_token(&tok, "aud", &r, now()).is_err(), "exp at the end of the range");
        let tok = sk.session_token("aud", json!({"iat": i64::MIN, "exp": 0})).unwrap();
        assert!(verify_session_token(&tok, "aud", &r, now()).is_err(), "iat at the start of the range");
    }

    // ---- ephemeral children of an agent device (spec §3.2.1) ----

    use crate::kel::{next_event, tests::Fixture, DeviceKind, EventBody};
    use crate::keys::{LocalSigner, Scheme};

    /// An identity with the laptop (AAL 2) and an agent device `bot`: software, AAL 1,
    /// the `session` cap and nothing else.
    fn with_agent() -> (Fixture, KeyState, Device, LocalSigner) {
        let mut f = fixture();
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let bot = LocalSigner::generate(KeyType::Ed25519);
        let dev = Device { id: "bot".into(), key: bot.id.clone(), name: "bot".into(), kind: DeviceKind::Agent, aal: 1, caps: vec!["session".into()], rp_id: None, xkey: None };
        let mut ev = next_event(&st, EventBody::AddDevice { device: dev.clone() });
        ev.sign(&f.root).unwrap();
        ev.sign(&bot).unwrap();
        f.log.push(ev);
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        (f, st, dev, bot)
    }

    fn resolver(st: &KeyState) -> HashMap<String, KeyState> {
        HashMap::from([(st.did.clone(), st.clone())])
    }

    /// What a child does with what its parent sent back: its own key and one grant.
    fn child_token(child: &SecretKey, grant: &str) -> String {
        SessionKey::from_grant(child.clone(), grant).unwrap().session_token("aud", json!({})).unwrap()
    }

    /// A grant signed by hand with whatever claims `edit` leaves, as a careless or hostile
    /// device holder could. Verifiers have to refuse what `certify_child` would not make.
    fn hand_signed(did: &str, dev: &Device, signer: &LocalSigner, child: &SecretKey, edit: impl FnOnce(&mut Value)) -> SessionKey {
        let iat = now();
        let mut claims = json!({"iss": did, "dev": dev.id, "cnf": {"jwk": child.public().to_jwk()}, "aal": dev.aal, "iat": iat, "exp": iat + 3600, "jti": "j", "inst": "worker-7"});
        edit(&mut claims);
        let grant = jws::sign(json!({"typ": TYP_GRANT, "kid": format!("{did}#{}", dev.id)}), &claims, &signer.secret).unwrap();
        SessionKey { did: did.into(), secret: child.clone(), grant }
    }

    /// The child makes its key and sends the public half. The parent signs a grant for
    /// it, and the child signs in with that, exactly as a session does. The identity's
    /// key log is not an input of any of it.
    #[test]
    fn a_parent_certifies_a_key_it_never_held() {
        let (_f, st, bot_dev, bot) = with_agent();
        let r = resolver(&st);
        let child = SecretKey::generate(KeyType::Ed25519);
        let grant = certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), "worker-7", 3600).unwrap();

        let v = verify_session_token(&child_token(&child, &grant), "aud", &r, now()).unwrap();
        assert_eq!(v.did, st.did);
        assert_eq!(v.device.id, "bot", "the grant rests on the parent's device");
        assert_eq!(v.grant.inst.as_deref(), Some("worker-7"));
        assert_eq!(v.session_key, child.public(), "the grant names the key the child made");
        assert_eq!(v.aal, 1);
        assert!(!st.is_authentication_signer(&child.public().to_did_key()), "the child's key is not a key of the identity");

        // The grant a device signs for its own session names no instance.
        let own = SessionKey::create(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), 3600).unwrap();
        let own = verify_session_token(&own.session_token("aud", json!({})).unwrap(), "aud", &r, now()).unwrap();
        assert_eq!(own.grant.inst, None);
        // Nothing but the label differs between the two, and the label is signed.
        let mut grant_claims = jws::decode(&grant).unwrap().claims;
        grant_claims["inst"] = json!("worker-8");
        let swapped = format!("{}.{}.{}", grant.split('.').next().unwrap(), crate::util::b64u(serde_json::to_vec(&grant_claims).unwrap().as_slice()), grant.rsplit('.').next().unwrap());
        assert!(verify_session_token(&child_token(&child, &swapped), "aud", &r, now()).is_err(), "a child cannot rename itself");
    }

    #[test]
    fn a_child_holds_only_a_grant_for_the_key_it_made() {
        let (_f, st, bot_dev, bot) = with_agent();
        let (child, other) = (SecretKey::generate(KeyType::Ed25519), SecretKey::generate(KeyType::Ed25519));
        let grant = certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), "worker-7", 3600).unwrap();
        assert!(SessionKey::from_grant(other.clone(), &grant).is_err(), "a grant for another key");
        // Taking the grant and signing with another key is refused where it counts.
        let stolen = SessionKey { did: st.did.clone(), secret: other, grant: grant.clone() };
        assert!(verify_session_token(&stolen.session_token("aud", json!({})).unwrap(), "aud", &resolver(&st), now()).is_err(), "the grant is useless without the key it names");
        for junk in ["", "x", "a.b.c", "....", "e30.e30.AA"] {
            assert!(SessionKey::from_grant(child.clone(), junk).is_err(), "{junk:?}");
        }
        // Only an Ed25519 key can be certified: session tokens are signed with EdDSA.
        let p256 = SecretKey::generate(KeyType::P256);
        assert!(certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &p256.public(), "worker-7", 3600).is_err());
    }

    #[test]
    fn instance_labels_are_short_and_plain() {
        let (_f, st, bot_dev, bot) = with_agent();
        let r = resolver(&st);
        let child = SecretKey::generate(KeyType::Ed25519);
        let certify = |label: &str| certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), label, 3600);
        let long = "a".repeat(MAX_INST_LEN);
        assert_eq!(MAX_INST_LEN, 64);
        for ok in ["a", "worker-7", "Az09._:-", "run_2026-12-01.3", long.as_str()] {
            assert!(certify(ok).is_ok(), "{ok}");
            assert!(check_instance_label(ok).is_ok(), "{ok}");
        }
        let too_long = "a".repeat(MAX_INST_LEN + 1);
        let odd = ["", too_long.as_str(), "worker 7", " worker", "worker\t", "a\nb", "a\0b", "swarm/worker", "w\u{f6}rker", "\u{1f916}", "a\u{202e}b", "a,b", "a\"b"];
        for bad in odd {
            assert!(certify(bad).is_err(), "{bad:?} certified");
            assert!(check_instance_label(bad).is_err(), "{bad:?}");
            // A grant signed by hand with it is refused when it arrives, not ignored: ignoring
            // a label would make the child look like the device's own session.
            let sk = hand_signed(&st.did, &bot_dev, &bot, &child, |c| c["inst"] = json!(bad));
            assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err(), "{bad:?} verified");
        }
        for bad in [json!(7), json!(null), json!(["worker-7"]), json!({"a": 1}), json!(true)] {
            let sk = hand_signed(&st.did, &bot_dev, &bot, &child, |c| c["inst"] = bad.clone());
            assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err(), "inst {bad}");
        }
        // No label at all is the device's own session, and still verifies.
        let sk = hand_signed(&st.did, &bot_dev, &bot, &child, |c| {
            c.as_object_mut().unwrap().remove("inst");
        });
        assert_eq!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).unwrap().grant.inst, None);
    }

    /// A child's grant is a grant like any other: a day at most, and worth what the
    /// device is worth, which for an agent is AAL 1.
    #[test]
    fn a_childs_grant_is_capped_like_any_grant() {
        let (f, st, bot_dev, bot) = with_agent();
        let r = resolver(&st);
        let child = SecretKey::generate(KeyType::Ed25519);
        let certify = |ttl: i64| certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), "worker-7", ttl);
        let day = certify(MAX_GRANT_TTL).unwrap();
        assert!(verify_session_token(&child_token(&child, &day), "aud", &r, now()).is_ok(), "exactly a day");
        for ttl in [MAX_GRANT_TTL + 1, 10 * 365 * 86400, i64::MAX, 0, -1, i64::MIN] {
            assert!(certify(ttl).is_err(), "ttl {ttl} certified");
        }
        // Signed by hand, a longer one is refused when it arrives, with times that wrap too.
        for (iat, exp) in [(now(), now() + MAX_GRANT_TTL + 120), (0, i64::MAX), (i64::MIN, i64::MAX), (now(), now() - 10)] {
            let sk = hand_signed(&st.did, &bot_dev, &bot, &child, |c| {
                c["iat"] = json!(iat);
                c["exp"] = json!(exp);
            });
            let tok = sk.session_token("aud", json!({})).unwrap();
            assert!(verify_session_token(&tok, "aud", &r, now()).is_err(), "grant from {iat} to {exp}");
        }
        // The grant says what the device is worth; a verifier never takes more than that.
        let claims = jws::decode(&day).unwrap().claims;
        assert_eq!(claims["aal"], 1);
        for claimed in [1, 2, 3] {
            let sk = hand_signed(&st.did, &bot_dev, &bot, &child, |c| c["aal"] = json!(claimed));
            let v = verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).unwrap();
            assert_eq!(v.aal, 1, "a grant claiming AAL {claimed} on an agent device");
        }
        // And the other way: a grant that claims less than its device is worth less.
        let laptop = st.device("laptop").unwrap().clone();
        let sk = hand_signed(&st.did, &laptop, &f.device, &child, |c| c["aal"] = json!(1));
        assert_eq!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).unwrap().aal, 1);
    }

    #[test]
    fn only_a_device_with_the_session_cap_certifies() {
        let (mut f, st, bot_dev, bot) = with_agent();
        let relay = LocalSigner::generate(KeyType::Ed25519);
        let relay_dev = Device { id: "relay".into(), key: relay.id.clone(), name: "relay".into(), kind: DeviceKind::Software, aal: 1, caps: vec!["revoke".into()], rp_id: None, xkey: None };
        let mut ev = next_event(&st, EventBody::AddDevice { device: relay_dev.clone() });
        ev.sign(&f.root).unwrap();
        ev.sign(&relay).unwrap();
        f.log.push(ev);
        let st = verify_log(&f.log, &VerifyOptions::default()).unwrap();
        let r = resolver(&st);
        let child = SecretKey::generate(KeyType::Ed25519);

        assert!(certify_child(&st.did, &relay_dev, DeviceSigner::Key(&relay.secret), &child.public(), "worker-7", 3600).is_err(), "a revoke-only device certifies nothing");
        let sk = hand_signed(&st.did, &relay_dev, &relay, &child, |_| {});
        assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err(), "and a grant it signs by hand is refused");

        // The agent device holds the session cap and nothing else, so a child is never
        // worth more than that: it signs no revocation and no alias, and neither does it.
        assert_eq!(bot_dev.caps, ["session"]);
        let grant = certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), "worker-7", 3600).unwrap();
        let v = verify_session_token(&child_token(&child, &grant), "aud", &r, now()).unwrap();
        assert_eq!(v.device.caps, ["session"]);
        let as_child = LocalSigner::from_secret(child.clone(), Scheme::Raw, None).unwrap();
        for signer in [&as_child, &bot] {
            let mut ev = next_event(&st, EventBody::RevokeDevice { device_id: "laptop".into(), reason: None });
            ev.sign(signer).unwrap();
            let mut log = f.log.clone();
            log.push(ev);
            assert!(verify_log(&log, &VerifyOptions::default()).is_err(), "{} revoked a device", signer.id);
        }
    }

    /// Re-delegation is future work (§3.3): the grant must be signed by a device in the
    /// key log, and a child holds a session key, which is not one.
    #[test]
    fn a_child_cannot_certify_a_grandchild() {
        let (_f, st, bot_dev, bot) = with_agent();
        let r = resolver(&st);
        let child = SecretKey::generate(KeyType::Ed25519);
        let grant = certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &child.public(), "worker-7", 3600).unwrap();
        let grandchild = SecretKey::generate(KeyType::Ed25519);
        let claims = |extra: Value| {
            let iat = now();
            let mut c = json!({"iss": st.did, "dev": "bot", "cnf": {"jwk": grandchild.public().to_jwk()}, "aal": 1, "iat": iat, "exp": iat + 3600, "jti": "j", "inst": "worker-7.1"});
            c.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            c
        };
        let kid = format!("{}#bot", st.did);
        let attempts = [
            // The child signs a grant naming the parent's device.
            jws::sign(json!({"typ": TYP_GRANT, "kid": kid}), &claims(json!({})), &child).unwrap(),
            // The same, carrying its own grant as the proof of its authority.
            jws::sign(json!({"typ": TYP_GRANT, "kid": kid, "kith_grant": grant}), &claims(json!({})), &child).unwrap(),
            // Or naming the child's key as the signer.
            jws::sign(json!({"typ": TYP_GRANT, "kid": kid}), &claims(json!({"dev": child.public().to_did_key()})), &child).unwrap(),
        ];
        for forged in attempts {
            let sk = SessionKey { did: st.did.clone(), secret: grandchild.clone(), grant: forged };
            assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err());
        }
        // And a token the child signed is not a grant, whatever header it is given.
        let tok = SessionKey::from_grant(child.clone(), &grant).unwrap().session_token("aud", json!({"cnf": {"jwk": grandchild.public().to_jwk()}})).unwrap();
        let sk = SessionKey { did: st.did.clone(), secret: grandchild, grant: tok };
        assert!(verify_session_token(&sk.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err());
    }

    /// Every child rests on its parent's device being active, so revoking it ends them
    /// all at once, and what they delegated with it.
    #[test]
    fn revoking_the_parent_device_ends_every_child() {
        let (mut f, st, bot_dev, bot) = with_agent();
        let r = resolver(&st);
        let kids: Vec<SessionKey> = (0..3)
            .map(|i| {
                let key = SecretKey::generate(KeyType::Ed25519);
                let grant = certify_child(&st.did, &bot_dev, DeviceSigner::Key(&bot.secret), &key.public(), &format!("worker-{i}"), 3600).unwrap();
                SessionKey::from_grant(key, &grant).unwrap()
            })
            .collect();
        let delegation = kids[0].delegate("did:kith:someone", "hub", vec![Capability::new("Query.*")], 600).unwrap();
        let laptop = SessionKey::create(&st.did, st.device("laptop").unwrap(), DeviceSigner::Key(&f.device.secret), 3600).unwrap();
        for k in &kids {
            assert!(verify_session_token(&k.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_ok());
        }
        assert!(verify_delegation(&delegation, "hub", &r, now()).is_ok(), "a child may delegate, as any session may");

        let mut ev = next_event(&st, EventBody::RevokeDevice { device_id: "bot".into(), reason: None });
        ev.sign(&f.root).unwrap();
        f.log.push(ev);
        let r = resolver(&verify_log(&f.log, &VerifyOptions::default()).unwrap());
        for k in &kids {
            assert!(verify_session_token(&k.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_err());
        }
        assert!(verify_delegation(&delegation, "hub", &r, now()).is_err(), "what a child delegated ends with it");
        assert!(verify_session_token(&laptop.session_token("aud", json!({})).unwrap(), "aud", &r, now()).is_ok(), "other devices are not touched");
    }
}
