//! Per-run context: capability gate, redactor and fingerprint key.

use configguard_domain::FingerprintKey;

use crate::capabilities::{CapabilityGate, Profile};
use crate::logging::SharedRedactor;

#[derive(Debug, Clone)]
pub struct RunContext {
    pub gate: CapabilityGate,
    pub redactor: SharedRedactor,
    pub fingerprint_key: FingerprintKey,
}

impl RunContext {
    pub fn new(profile: Profile, redactor: SharedRedactor) -> Self {
        RunContext {
            gate: CapabilityGate::for_profile(profile),
            redactor,
            fingerprint_key: random_fingerprint_key(),
        }
    }
}

/// Fresh per-run HMAC key from the OS CSPRNG.
pub fn random_fingerprint_key() -> FingerprintKey {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random number generator unavailable");
    FingerprintKey::from_bytes(bytes)
}
