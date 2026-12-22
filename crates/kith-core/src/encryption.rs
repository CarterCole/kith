//! Encryption to a device's exchange key, for `kith encrypt` and `kith decrypt`.
//!
//! The recipient is named by an X25519 `did:key` (their device's `xkey`, as listed
//! in their KEL). The payload is sealed with [`crate::vault::seal`]. The AAD is
//!
//! ```text
//! kith-encrypt/v1\n<context>
//! ```
//!
//! so a box made for one context won't open under another. The output is JSON that
//! names the format and context, so a reader can tell what it's for before opening it.

use serde::{Deserialize, Serialize};

use crate::signing::check_context;
use crate::vault::{self, ExchangeKey, SealedBox};
use crate::{Error, Result};

/// The format name written into every encrypted box.
pub const FORMAT: &str = "kith-encrypt/v1";

/// An encrypted payload: the format, the context it is bound to, and the sealed box.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encrypted {
    pub format: String,
    pub context: String,
    #[serde(flatten)]
    pub sealed: SealedBox,
}

fn aad(context: &str) -> Vec<u8> {
    format!("{FORMAT}\n{context}").into_bytes()
}

/// Seal `plaintext` to the device exchange key `to_xkey` (a `did:key:z6LS…`).
pub fn encrypt(to_xkey: &str, context: &str, plaintext: &[u8]) -> Result<Encrypted> {
    check_context(context)?;
    let sealed = vault::seal(to_xkey, &aad(context), plaintext)?;
    Ok(Encrypted { format: FORMAT.into(), context: context.into(), sealed })
}

/// Open an [`Encrypted`] box with the recipient's exchange key.
pub fn decrypt(key: &ExchangeKey, boxed: &Encrypted) -> Result<Vec<u8>> {
    if boxed.format != FORMAT {
        return Err(Error::Encoding(format!("not a {FORMAT} box")));
    }
    check_context(&boxed.context)?;
    vault::open(key, &aad(&boxed.context), &boxed.sealed)
}

/// [`decrypt`], but only for a box sealed in `expected` context. The context in the box
/// is whatever the sender wrote, so a reader that knows what it is reading must say so.
pub fn decrypt_in(key: &ExchangeKey, boxed: &Encrypted, expected: &str) -> Result<Vec<u8>> {
    if boxed.context != expected {
        return Err(Error::Encoding(format!(
            "box is for context {:?}, not {expected:?}",
            boxed.context
        )));
    }
    decrypt(key, boxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipient() -> (ExchangeKey, String) {
        let k = ExchangeKey::generate();
        let did = k.public_did_key();
        (k, did)
    }

    #[test]
    fn round_trips_to_the_recipient() {
        let (k, did) = recipient();
        let boxed = encrypt(&did, "crawl/batch", b"secret records").unwrap();
        assert_eq!(decrypt(&k, &boxed).unwrap(), b"secret records".to_vec());
    }

    #[test]
    fn another_key_cannot_open_it() {
        let (_, did) = recipient();
        let (other, _) = recipient();
        let boxed = encrypt(&did, "crawl/batch", b"x").unwrap();
        assert!(decrypt(&other, &boxed).is_err());
    }

    #[test]
    fn the_context_is_bound() {
        let (k, did) = recipient();
        let mut boxed = encrypt(&did, "crawl/batch", b"x").unwrap();
        boxed.context = "crawl/other".into();
        assert!(decrypt(&k, &boxed).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let (k, did) = recipient();
        let mut boxed = encrypt(&did, "crawl/batch", b"payload").unwrap();
        let mut ct = crate::util::b64u_decode(&boxed.sealed.ct).unwrap();
        ct[0] ^= 1;
        boxed.sealed.ct = crate::util::b64u(ct);
        assert!(decrypt(&k, &boxed).is_err());
    }

    #[test]
    fn a_different_format_is_refused() {
        let (k, did) = recipient();
        let mut boxed = encrypt(&did, "crawl/batch", b"x").unwrap();
        boxed.format = "kith-encrypt/v0".into();
        assert!(decrypt(&k, &boxed).is_err());
    }

    #[test]
    fn bad_contexts_and_recipients_are_refused() {
        let (_, did) = recipient();
        assert!(encrypt(&did, "", b"x").is_err());
        assert!(encrypt(&did, "a\nb", b"x").is_err());
        assert!(encrypt("did:key:zNotAnXkey", "crawl/batch", b"x").is_err());
        assert!(encrypt("did:kith:abc", "crawl/batch", b"x").is_err());
    }

    #[test]
    fn decrypting_in_the_wrong_expected_context_is_refused() {
        // The context in a box is the sender's claim; a reader that expects one
        // context must not accept a box sealed for another.
        let (k, did) = recipient();
        let boxed = encrypt(&did, "crawl/batch", b"x").unwrap();
        assert_eq!(decrypt_in(&k, &boxed, "crawl/batch").unwrap(), b"x".to_vec());
        assert!(decrypt_in(&k, &boxed, "crawl/other").is_err());
    }

    #[test]
    fn each_encryption_is_fresh() {
        let (_, did) = recipient();
        let a = encrypt(&did, "crawl/batch", b"same").unwrap();
        let b = encrypt(&did, "crawl/batch", b"same").unwrap();
        assert_ne!(a.sealed.ct, b.sealed.ct);
        assert_ne!(a.sealed.epk, b.sealed.epk);
    }

    #[test]
    fn the_json_round_trips_with_flattened_fields() {
        let (k, did) = recipient();
        let boxed = encrypt(&did, "crawl/batch", b"x").unwrap();
        let v = serde_json::to_value(&boxed).unwrap();
        assert_eq!(v["format"], FORMAT);
        assert_eq!(v["context"], "crawl/batch");
        assert!(v["ct"].is_string() && v["epk"].is_string());
        let back: Encrypted = serde_json::from_value(v).unwrap();
        assert_eq!(decrypt(&k, &back).unwrap(), b"x".to_vec());
    }
}
