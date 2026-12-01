//! A type for holding secret material.
//!
//! `SecretValue` never reveals plaintext through `Debug`, `Display` or
//! `Serialize`. Plaintext can only be read through [`SecretValue::expose`],
//! which makes every read site greppable and reviewable. Memory is zeroized
//! on drop (best effort; see THREAT_MODEL.md for limits).

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use zeroize::Zeroize;

/// Placeholder emitted wherever a secret would otherwise be rendered.
pub const REDACTED: &str = "[REDACTED]";

/// Secret material (password, token, key, ...).
///
/// `Clone` is implemented because configuration IR nodes carry raw values; every
/// copy keeps the same redaction guarantees and is zeroized on drop.
pub struct SecretValue {
    inner: SecretString,
}

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        let mut s: String = value.into();
        let inner = SecretString::from(s.as_str());
        s.zeroize();
        SecretValue { inner }
    }

    /// Read the plaintext. Every call site must be justified in review.
    pub fn expose(&self) -> &str {
        self.inner.expose_secret()
    }

    /// Explicit copy of the secret.
    pub fn duplicate(&self) -> Self {
        SecretValue::new(self.expose())
    }

    pub fn len(&self) -> usize {
        self.expose().len()
    }

    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }

    /// Keyed, non-reversible fingerprint suitable for correlation within one run
    /// (e.g. reuse detection) without storing the secret or a plain hash of it.
    pub fn fingerprint(&self, key: &FingerprintKey) -> SecretFingerprint {
        let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts any key length");
        mac.update(self.expose().as_bytes());
        let out = mac.finalize().into_bytes();
        SecretFingerprint(hex::encode(&out[..12]))
    }

    /// Constant-time-ish equality (length leak only).
    pub fn ct_eq(&self, other: &SecretValue) -> bool {
        let a = self.expose().as_bytes();
        let b = other.expose().as_bytes();
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl Clone for SecretValue {
    fn clone(&self) -> Self {
        self.duplicate()
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretValue {}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue({REDACTED})")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(SecretValue::new(s))
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        SecretValue::new(value)
    }
}

impl From<&str> for SecretValue {
    fn from(value: &str) -> Self {
        SecretValue::new(value)
    }
}

/// Per-run key for [`SecretValue::fingerprint`]. Supplied by the caller (the
/// domain crate performs no I/O, so it does not gather randomness itself).
#[derive(Clone)]
pub struct FingerprintKey([u8; 32]);

impl FingerprintKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        FingerprintKey(bytes)
    }
}

impl Drop for FingerprintKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for FingerprintKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FingerprintKey({REDACTED})")
    }
}

/// Opaque keyed fingerprint of a secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretFingerprint(pub String);

impl fmt::Display for SecretFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fp:{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key() -> FingerprintKey {
        FingerprintKey::from_bytes([7u8; 32])
    }

    #[test]
    fn expose_returns_plaintext() {
        let s = SecretValue::new("hunter2");
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(s.len(), 7);
    }

    #[test]
    fn fingerprint_is_keyed_and_stable() {
        let a = SecretValue::new("admin123");
        let b = SecretValue::new("admin123");
        assert_eq!(a.fingerprint(&key()), b.fingerprint(&key()));
        let other = FingerprintKey::from_bytes([8u8; 32]);
        assert_ne!(a.fingerprint(&key()), a.fingerprint(&other));
    }

    #[test]
    fn ct_eq_works() {
        assert!(SecretValue::new("abc").ct_eq(&SecretValue::new("abc")));
        assert!(!SecretValue::new("abc").ct_eq(&SecretValue::new("abd")));
        assert!(!SecretValue::new("abc").ct_eq(&SecretValue::new("abcd")));
    }

    #[derive(Debug, Serialize)]
    struct Holder {
        name: &'static str,
        secret: SecretValue,
    }

    proptest! {
        #[test]
        fn never_leaks_via_debug_display_or_serde(secret in "[A-Za-z0-9!@#%^&*]{6,40}") {
            // Avoid trivially matching the placeholder or field names.
            prop_assume!(!REDACTED.contains(&secret) && !"Holder name secret SecretValue".contains(&secret));
            let v = SecretValue::new(secret.clone());
            let dbg = format!("{:?}", v);
            let pretty = format!("{:#?}", v);
            let disp = v.to_string();
            prop_assert!(!dbg.contains(&secret));
            prop_assert!(!pretty.contains(&secret));
            prop_assert!(!disp.contains(&secret));
            let h = Holder { name: "x", secret: v };
            let hdbg = format!("{:?}", h);
            prop_assert!(!hdbg.contains(&secret));
            prop_assert!(!serde_json::to_string(&h).unwrap().contains(&secret));
            prop_assert!(!h.secret.fingerprint(&key()).to_string().contains(&secret));
        }
    }
}
