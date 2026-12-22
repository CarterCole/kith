//! Domain-separated signatures, for `kith sign` (spec §3.6).
//!
//! A payload is never signed bare. The signed bytes are
//!
//! ```text
//! kith-sign/v1\n<context>\n<payload>
//! ```
//!
//! so a signature made here can't be replayed as a grant, a session token, a sign-in
//! challenge, a revocation or any other protocol object, which all have their own
//! framing. The `context` names what the payload is (`zeroflip/msg`, `crawl/record`, …).
//! It must be non-empty, at most 128 bytes, and must not contain a newline.
//!
//! The signer is a device key, or a session key (`kith sign --session`). A session key
//! is Ed25519, and a hub access token from that session names it in `cnf.jkt` (spec
//! §3.5), so a verifier that holds such a token checks the signature with the key the
//! token is bound to ([`crate::token::AccessClaims::check_bound`]).

use crate::keys::{PublicKey, Sig};
use crate::util::b64u_decode;
use crate::{Error, Result};

/// The first line of every framed message.
pub const PREFIX: &str = "kith-sign/v1";

/// The longest context accepted.
pub const MAX_CONTEXT: usize = 128;

/// A context is 1 to [`MAX_CONTEXT`] bytes with no newline, so the framing is unambiguous.
pub fn check_context(context: &str) -> Result<()> {
    if context.is_empty() || context.len() > MAX_CONTEXT || context.contains('\n') {
        return Err(Error::Signature(format!(
            "context must be 1 to {MAX_CONTEXT} bytes with no newline"
        )));
    }
    Ok(())
}

/// The bytes a key signs for `payload` in `context`.
pub fn framed(context: &str, payload: &[u8]) -> Result<Vec<u8>> {
    check_context(context)?;
    let mut out = Vec::with_capacity(PREFIX.len() + context.len() + payload.len() + 2);
    out.extend_from_slice(PREFIX.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(context.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload);
    Ok(out)
}

/// Check a base64url signature over `payload` in `context`, made by `key`.
pub fn verify(key: &PublicKey, sig_b64u: &str, context: &str, payload: &[u8]) -> Result<()> {
    let raw = b64u_decode(sig_b64u).map_err(|_| Error::Signature("signature is not base64url".into()))?;
    key.verify(&framed(context, payload)?, &raw)
}

/// Check a [`Sig`] made by `kith sign`: it must be a plain key signature, not a
/// WebAuthn or wallet scheme.
pub fn verify_sig(key: &PublicKey, sig: &Sig, context: &str, payload: &[u8]) -> Result<()> {
    if sig.webauthn.is_some() || sig.alg == "WebAuthn" {
        return Err(Error::Signature("only plain key signatures are framed".into()));
    }
    verify(key, &sig.sig, context, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyType, LocalSigner, SecretKey};
    use crate::util::b64u;

    #[test]
    fn framed_prefixes_context_and_payload() {
        assert_eq!(framed("zeroflip/msg", b"x").unwrap(), b"kith-sign/v1\nzeroflip/msg\nx".to_vec());
    }

    #[test]
    fn framed_rejects_bad_contexts() {
        assert!(framed("", b"x").is_err());
        assert!(framed("a\nb", b"x").is_err());
        assert!(framed(&"c".repeat(MAX_CONTEXT + 1), b"x").is_err());
        assert!(framed(&"c".repeat(MAX_CONTEXT), b"x").is_ok());
    }

    #[test]
    fn a_device_signature_verifies_in_its_context_only() {
        let signer = LocalSigner::generate(KeyType::Ed25519);
        let key = signer.secret.public();
        let sig = signer.sign(&framed("crawl/record", b"payload").unwrap()).unwrap();
        verify_sig(&key, &sig, "crawl/record", b"payload").unwrap();
        assert!(verify_sig(&key, &sig, "crawl/manifest", b"payload").is_err());
        assert!(verify_sig(&key, &sig, "crawl/record", b"other").is_err());
    }

    #[test]
    fn a_session_key_signature_verifies_by_its_raw_key() {
        // What `kith sign --session` prints: `x`, the raw Ed25519 key, and `sig`.
        let secret = SecretKey::generate(KeyType::Ed25519);
        let sig = b64u(secret.sign(&framed("zeroflip/msg", b"body").unwrap()));
        let x = secret.public().to_jwk()["x"].as_str().unwrap().to_string();
        let key = PublicKey::from_jwk(&serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": x})).unwrap();
        verify(&key, &sig, "zeroflip/msg", b"body").unwrap();
        assert!(verify(&key, &sig, "zeroflip/other", b"body").is_err());
    }

    #[test]
    fn a_bare_signature_is_not_accepted_as_framed() {
        // The domain separation: a key's signature over the raw payload (what a grant
        // or challenge signer makes) must not pass as a `kith sign` signature.
        let signer = LocalSigner::generate(KeyType::Ed25519);
        let key = signer.secret.public();
        let bare = signer.sign(b"payload").unwrap();
        assert!(verify_sig(&key, &bare, "crawl/record", b"payload").is_err());
    }
}
