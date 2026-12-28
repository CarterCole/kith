//! Keys inside a TPM 2.0 (spec §1.3.3): on Windows, and on Linux with the `tpm` feature.
//!
//! A key is a P-256 ECDSA signing key. The TPM makes it and never lets the private half
//! out: what Kith keeps is a blob, the public half and the private half encrypted by the
//! TPM, which opens only in the TPM that made it. Nothing is stored in the TPM. The two
//! systems wrap that blob differently, so it does not move between them, even on one
//! machine. `linux` and `windows` hold the parts that differ.
//!
//! A key may have a PIN. The TPM then signs only when the PIN is given, and counts wrong
//! PINs against its dictionary-attack lockout, so a thief who can run code on the machine
//! still can't guess it quickly. A key without a PIN has nothing to guess and is `noDA`:
//! it neither counts towards the lockout nor stops working during one.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::TpmKey;
#[cfg(windows)]
pub use windows::TpmKey;

use anyhow::{anyhow, bail, Context as _, Result};
use kith_core::keys::{KeyType, PublicKey};

/// Where the PIN comes from when the CLI is not asked interactively: scripts and tests.
pub const PIN_ENV: &str = "KITH_TPM_PIN";

impl TpmKey {
    /// ECDSA P-256 over SHA-256(msg), as the raw 64-byte `r||s` Kith uses. A key with a
    /// PIN asks for it ([`PIN_ENV`], or the terminal).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let pin = if self.has_pin { Some(read_pin(&format!("PIN for TPM key {}: ", short(&self.id)))?) } else { None };
        self.sign_with(msg, pin.as_deref())
    }
}

/// The `did:key` of an uncompressed SEC1 point, `04 || X || Y`.
fn point_id(point: &[u8]) -> Result<String> {
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .map_err(|e| anyhow!("tpm: public key: {e}"))?;
    Ok(PublicKey {
        kty: KeyType::P256,
        bytes: vk.to_encoded_point(true).as_bytes().to_vec(),
    }
    .to_did_key())
}

/// A raw `r||s` signature with a low s, as verifiers expect; a TPM may return either.
fn low_s(raw: &[u8]) -> Result<Vec<u8>> {
    let s = p256::ecdsa::Signature::from_slice(raw).map_err(|e| anyhow!("tpm: signature: {e}"))?;
    Ok(s.normalize_s().unwrap_or(s).to_bytes().to_vec())
}

fn short(id: &str) -> &str {
    &id[id.len().saturating_sub(8)..]
}

/// A PIN from [`PIN_ENV`], or typed at the terminal without echo.
pub fn read_pin(prompt: &str) -> Result<String> {
    if let Ok(p) = std::env::var(PIN_ENV) {
        return Ok(p);
    }
    rpassword::prompt_password(prompt).context("reading the PIN")
}

/// A new PIN, typed twice.
pub fn new_pin() -> Result<String> {
    if let Ok(p) = std::env::var(PIN_ENV) {
        return Ok(p);
    }
    let a = rpassword::prompt_password("New PIN for the TPM key (at least 6 characters): ")?;
    if a.chars().count() < 6 {
        bail!("use at least 6 characters");
    }
    if rpassword::prompt_password("The same PIN again: ")? != a {
        bail!("the PINs differ");
    }
    Ok(a)
}

/// Whether to run the tests that talk to a real TPM. They run only when asked:
/// `KITH_TPM_TESTS=1 cargo test -p kith-cli tpm::`, with `--features tpm` on Linux. They
/// make transient keys, store nothing in the TPM, and never send a wrong PIN to a key
/// that counts it towards the lockout.
#[cfg(test)]
fn tpm_tests() -> bool {
    let on = std::env::var("KITH_TPM_TESTS").is_ok();
    if !on {
        eprintln!("skipped: set KITH_TPM_TESTS=1 to use the TPM");
    }
    on
}

#[cfg(test)]
mod tests {
    use super::*;
    use kith_core::keys::{verify_sig, Sig, VerifyOptions};
    use kith_core::util::b64u;

    #[test]
    fn a_tpm_key_signs_and_reopens_from_its_blob() {
        if !tpm_tests() {
            return;
        }
        // The last PIN is longer than the 32 bytes a TPM's authValue may have.
        for pin in [None, Some("correct horse"), Some("correct horse battery staple, and more")] {
            if cfg!(target_os = "linux") && pin.is_some_and(|p| p.len() > 32) {
                continue;
            }
            let k = TpmKey::generate(pin).unwrap();
            assert!(k.id.starts_with("did:key:zDn"), "{}", k.id);
            let again = TpmKey::from_blob(&k.blob().unwrap()).unwrap();
            assert_eq!(again.id, k.id);
            assert_eq!(again.has_pin, pin.is_some());
            let msg = b"kith tpm test";
            let raw = again.sign_with(msg, pin).unwrap();
            assert_eq!(raw.len(), 64);
            let sig = Sig {
                signer: k.id.clone(),
                alg: kith_core::keys::key_sig_alg(KeyType::P256).into(),
                sig: b64u(&raw),
                webauthn: None,
            };
            verify_sig(&sig, msg, &VerifyOptions::default()).unwrap();
            assert!(verify_sig(&sig, b"another message", &VerifyOptions::default()).is_err());
        }
    }

    #[test]
    fn a_blob_from_elsewhere_is_refused() {
        for blob in [&b"not json"[..], br#"{"v":1,"pin":false}"#] {
            assert!(TpmKey::from_blob(blob).is_err());
        }
    }
}
