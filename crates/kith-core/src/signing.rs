//! Domain-separated signatures by device keys, for `kith sign`.
//!
//! A payload is never signed bare. The signed bytes are
//!
//! ```text
//! kith-sign/v1\n<context>\n<payload>
//! ```
//!
//! so a signature made here can't be replayed as a grant, a sign-in challenge, a
//! revocation or any other protocol object, which all have their own framing. The
//! `context` names what the payload is (`crawl/record`, `crawl/manifest`, …). It
//! must be non-empty, at most 128 bytes, and must not contain a newline.

use crate::keys::{PublicKey, Sig};
use crate::util::b64u_decode;
use crate::{Error, Result};

/// The first line of every framed message.
pub const PREFIX: &str = "kith-sign/v1";

/// The longest context accepted.
pub const MAX_CONTEXT: usize = 128;

/// A context is 1 to [`MAX_CONTEXT`] bytes with no newline, so the framing is unambiguous.
pub(crate) fn check_context(context: &str) -> Result<()> {
    if context.is_empty() || context.len() > MAX_CONTEXT || context.contains('\n') {
        return Err(Error::Signature(format!(
            "context must be 1 to {MAX_CONTEXT} bytes with no newline"
        )));
    }
    Ok(())
}

/// The bytes a device key signs for `payload` in `context`.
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

/// Check a [`Sig`] made by `kith sign`: `alg` must be the key's own algorithm, not
/// a WebAuthn or wallet scheme.
pub fn verify_sig(key: &PublicKey, sig: &Sig, context: &str, payload: &[u8]) -> Result<()> {
    if sig.webauthn.is_some() || sig.alg == "WebAuthn" {
        return Err(Error::Signature("only plain key signatures are framed".into()));
    }
    verify(key, &sig.sig, context, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyType, LocalSigner};

    #[test]
    fn framed_prefixes_context_and_payload() {
        assert_eq!(
            framed("crawl/record", b"x").unwrap(),
            b"kith-sign/v1\ncrawl/record\nx".to_vec()
        );
    }

    #[test]
    fn framed_rejects_bad_contexts() {
        assert!(framed("", b"x").is_err());
        assert!(framed("a\nb", b"x").is_err());
        assert!(framed(&"c".repeat(MAX_CONTEXT + 1), b"x").is_err());
        assert!(framed(&"c".repeat(MAX_CONTEXT), b"x").is_ok());
    }

    #[test]
    fn signed_payload_verifies_in_its_context() {
        let signer = LocalSigner::generate(KeyType::Ed25519);
        let key = signer.secret.public();
        let sig = signer.sign(&framed("crawl/record", b"payload").unwrap()).unwrap();
        verify_sig(&key, &sig, "crawl/record", b"payload").unwrap();
    }

    #[test]
    fn signature_does_not_verify_in_another_context_or_payload() {
        let signer = LocalSigner::generate(KeyType::Ed25519);
        let key = signer.secret.public();
        let sig = signer.sign(&framed("crawl/record", b"payload").unwrap()).unwrap();
        assert!(verify_sig(&key, &sig, "crawl/manifest", b"payload").is_err());
        assert!(verify_sig(&key, &sig, "crawl/record", b"other").is_err());
    }

    #[test]
    fn bare_signature_is_not_accepted_as_framed() {
        // The domain separation: a key's signature over the raw payload (what a
        // grant or challenge signer makes) must not pass as a `kith sign` signature.
        let signer = LocalSigner::generate(KeyType::Ed25519);
        let key = signer.secret.public();
        let bare = signer.sign(b"payload").unwrap();
        assert!(verify_sig(&key, &bare, "crawl/record", b"payload").is_err());
    }
}
