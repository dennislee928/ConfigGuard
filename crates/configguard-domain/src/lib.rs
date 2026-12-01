//! ConfigGuard domain model.
//!
//! This crate is intentionally free of I/O: no filesystem, network, process,
//! Docker, CLI or IDE dependencies. Everything here can be unit tested and
//! reasoned about in isolation.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod capability;
pub mod contract;
pub mod error;
pub mod evidence;
pub mod finding;
pub mod location;
pub mod redaction;
pub mod secret_value;
pub mod severity;

pub use capability::{Capability, CapabilityError, CapabilityGate, Profile};
pub use contract::{
    CredentialBinding, CredentialContract, CredentialRole, CredentialSource,
    DefaultCredentialState, DefaultStrength, ImageIdentity, ImageProvenance, LifecycleStrategy,
    SecurityClaim, SecurityPredicate,
};
pub use error::DomainError;
pub use evidence::{EvidenceRef, EvidenceSource, EvidenceStatus};
pub use finding::{Finding, FindingId, RemediationEligibility, RuleId};
pub use location::SourceSpan;
pub use redaction::Redactor;
pub use secret_value::{FingerprintKey, SecretFingerprint, SecretValue};
pub use severity::Severity;
