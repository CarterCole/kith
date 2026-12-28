//! The TPM on Windows, through CNG's Microsoft Platform Crypto Provider.
//!
//! A key is made without a name, so Windows keeps nothing of it. The provider hands out
//! its opaque key blob instead: the public half, and the private half encrypted by the
//! TPM's storage root key. The format is the provider's own, so Kith stores it as it is
//! and reads the public half back through CNG. A blob opens only in the TPM that made it,
//! and only until that TPM is cleared.
//!
//! The key is never exportable: `fixedTPM` and `fixedParent` are set, and the provider
//! refuses every private-key format.
//!
//! A PIN is the key's usage authorization. The provider takes 20 or 32 bytes there, so it
//! gets SHA-256 of the PIN, which lets a PIN have any length.

use std::ptr::{null, null_mut};

use anyhow::{anyhow, bail, Context as _, Result};
use serde_json::{json, Value};
use windows_sys::core::{HRESULT, PCWSTR};
use windows_sys::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
    NCryptImportKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
    BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_OPAQUE_KEY_BLOB,
    MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY,
    NCRYPT_PCP_USAGEAUTH_PROPERTY, NCRYPT_SILENT_FLAG,
};

use kith_core::util::{b64u, b64u_decode, sha256};

use super::{low_s, point_id};

pub struct TpmKey {
    /// The provider's opaque key blob.
    opaque: Vec<u8>,
    /// Whether the key has a PIN; asked for on each signature.
    pub has_pin: bool,
    /// The `did:key` of the public half.
    pub id: String,
}

/// A CNG handle, to the provider or to a key.
struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from CNG and is freed once, here.
        unsafe { NCryptFreeObject(self.0) };
    }
}

/// A CNG status as an error with Windows' own words for it.
fn check(status: HRESULT, what: &str) -> Result<()> {
    if status == 0 {
        return Ok(());
    }
    Err(anyhow!("tpm: {what}: {}", std::io::Error::from_raw_os_error(status)))
}

fn provider() -> Result<Handle> {
    let mut h = 0;
    // SAFETY: `h` outlives the call, and the name is a constant wide string.
    let status = unsafe { NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    check(status, "opening Windows' TPM provider (is there a TPM 2.0, and is it turned on in the firmware settings?)")?;
    Ok(Handle(h))
}

fn set(key: &Handle, property: PCWSTR, value: &[u8]) -> HRESULT {
    // SAFETY: the pointer and length describe `value`.
    unsafe { NCryptSetProperty(key.0, property, value.as_ptr(), value.len() as u32, 0) }
}

fn set_pin(key: &Handle, pin: &str) -> Result<()> {
    check(set(key, NCRYPT_PCP_USAGEAUTH_PROPERTY, &sha256(pin.as_bytes())), "setting the PIN")
}

fn export(key: &Handle, format: PCWSTR, what: &str) -> Result<Vec<u8>> {
    let mut n = 0;
    // SAFETY: with no output buffer CNG only writes the size it needs to `n`.
    let status = unsafe { NCryptExportKey(key.0, 0, format, null(), null_mut(), 0, &mut n, 0) };
    check(status, what)?;
    let mut out = vec![0u8; n as usize];
    // SAFETY: `out` has room for the `n` bytes CNG is told about.
    let status = unsafe { NCryptExportKey(key.0, 0, format, null(), out.as_mut_ptr(), n, &mut n, 0) };
    check(status, what)?;
    out.truncate(n as usize);
    Ok(out)
}

/// Load a blob into the TPM. The provider rejects bytes that are not one of its blobs.
fn open(opaque: &[u8]) -> Result<Handle> {
    let p = provider()?;
    let mut h = 0;
    // SAFETY: the pointer and length describe `opaque`, and `h` outlives the call.
    let status = unsafe {
        NCryptImportKey(p.0, 0, BCRYPT_OPAQUE_KEY_BLOB, null(), &mut h, opaque.as_ptr(), opaque.len() as u32, 0)
    };
    check(status, "opening the key (it was made by another TPM, or this one was cleared)")?;
    Ok(Handle(h))
}

/// The `did:key` of a key's public half: a BCRYPT_ECCKEY_BLOB, which is a magic number and
/// a length, both little-endian, then X and Y.
fn did_key(key: &Handle) -> Result<String> {
    let b = export(key, BCRYPT_ECCPUBLIC_BLOB, "reading the public key")?;
    if b.len() != 72 || b[..4] != BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes() {
        bail!("tpm: the key is not an ECDSA P-256 key");
    }
    let mut point = vec![0x04];
    point.extend_from_slice(&b[8..]);
    point_id(&point)
}

impl TpmKey {
    /// Make a new key in the TPM, with `pin` as its PIN if one is given.
    pub fn generate(pin: Option<&str>) -> Result<Self> {
        // Wrong PINs count towards the lockout; a key with no PIN has nothing to guess.
        Self::make(pin, pin.is_none())
    }

    fn make(pin: Option<&str>, no_da: bool) -> Result<Self> {
        let p = provider()?;
        let mut h = 0;
        // SAFETY: `h` outlives the call; a null name makes a key that Windows does not keep.
        let status = unsafe { NCryptCreatePersistedKey(p.0, &mut h, NCRYPT_ECDSA_P256_ALGORITHM, null(), 0, 0) };
        check(status, "making the key")?;
        let key = Handle(h);
        let no_da = u32::from(no_da).to_le_bytes();
        check(set(&key, NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY, &no_da), "choosing the lockout")?;
        if let Some(pin) = pin {
            set_pin(&key, pin)?;
        }
        // SAFETY: `key` is a key that is not finalized yet.
        check(unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) }, "making the key")?;
        Ok(TpmKey {
            opaque: export(&key, BCRYPT_OPAQUE_KEY_BLOB, "saving the key")?,
            has_pin: pin.is_some(),
            id: did_key(&key)?,
        })
    }

    /// Re-open a key from the blob [`TpmKey::blob`] returned. The TPM loads it once here,
    /// so a key it can't use is refused now and not at the first signature.
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let v: Value = serde_json::from_slice(blob).context("tpm: the key blob is not JSON")?;
        let Some(opaque) = v["cng"].as_str() else {
            bail!("tpm: the key blob is not one that kith made on Windows");
        };
        let opaque = b64u_decode(opaque)?;
        let id = did_key(&open(&opaque)?)?;
        Ok(TpmKey {
            opaque,
            has_pin: v["pin"].as_bool().unwrap_or(false),
            id,
        })
    }

    /// The provider's blob. Useless without this TPM.
    pub fn blob(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&json!({
            "v": 1,
            "cng": b64u(&self.opaque),
            "pin": self.has_pin,
        }))?)
    }

    /// ECDSA P-256 over SHA-256(msg), as the raw 64-byte `r||s` Kith uses.
    pub fn sign_with(&self, msg: &[u8], pin: Option<&str>) -> Result<Vec<u8>> {
        let key = open(&self.opaque)?;
        if let Some(pin) = pin {
            set_pin(&key, pin)?;
        }
        let digest = sha256(msg);
        let mut sig = [0u8; 64];
        let mut n = 0;
        // SAFETY: the pointers and lengths describe `digest` and `sig`; ECDSA takes no
        // padding info. Silent: Windows must not put up a PIN window of its own.
        let status = unsafe {
            NCryptSignHash(
                key.0,
                null(),
                digest.as_ptr(),
                digest.len() as u32,
                sig.as_mut_ptr(),
                sig.len() as u32,
                &mut n,
                NCRYPT_SILENT_FLAG,
            )
        };
        check(status, match pin {
            Some(_) => "signing failed (a wrong PIN counts towards the TPM's lockout)",
            None => "signing failed",
        })?;
        low_s(&sig[..n as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::super::tpm_tests;
    use super::*;
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_ECCPRIVATE_BLOB, NCRYPT_PKCS8_PRIVATE_KEY_BLOB,
    };

    /// The key's TPMA_OBJECT attributes, as the TPM made it. They sit in the TPM2B_PUBLIC
    /// that follows the blob's header: a size, a type and a name algorithm, 2 bytes each,
    /// then the attributes.
    fn attributes(k: &TpmKey) -> u32 {
        assert_eq!(&k.opaque[..4], b"PCPM", "an unknown blob format");
        let header = u32::from_le_bytes(k.opaque[4..8].try_into().unwrap()) as usize;
        u32::from_be_bytes(k.opaque[header + 6..header + 10].try_into().unwrap())
    }

    const FIXED_TPM: u32 = 1 << 1;
    const FIXED_PARENT: u32 = 1 << 4;
    const NO_DA: u32 = 1 << 10;

    #[test]
    fn the_private_half_cannot_be_exported() {
        if !tpm_tests() {
            return;
        }
        let k = TpmKey::generate(None).unwrap();
        assert_eq!(attributes(&k) & (FIXED_TPM | FIXED_PARENT), FIXED_TPM | FIXED_PARENT);
        let h = open(&k.opaque).unwrap();
        for format in [BCRYPT_ECCPRIVATE_BLOB, NCRYPT_PKCS8_PRIVATE_KEY_BLOB] {
            assert!(export(&h, format, "exporting the private key").is_err());
        }
    }

    /// The TPM counts wrong PINs for a key with a PIN, and only for those.
    #[test]
    fn only_a_key_with_a_pin_counts_towards_the_lockout() {
        if !tpm_tests() {
            return;
        }
        assert_ne!(attributes(&TpmKey::generate(None).unwrap()) & NO_DA, 0);
        assert_eq!(attributes(&TpmKey::generate(Some("correct horse")).unwrap()) & NO_DA, 0);
    }

    #[test]
    fn a_wrong_or_missing_pin_is_refused() {
        if !tpm_tests() {
            return;
        }
        // Not how `generate` makes one: this key is outside the lockout, so a wrong PIN
        // here costs the machine nothing.
        let k = TpmKey::make(Some("correct horse"), true).unwrap();
        assert_ne!(attributes(&k) & NO_DA, 0, "won't send a wrong PIN to a key that counts it");
        assert!(k.sign_with(b"m", None).is_err());
        assert!(k.sign_with(b"m", Some("wrong horse")).is_err());
        assert!(k.sign_with(b"m", Some("correct horse")).is_ok());
    }
}
