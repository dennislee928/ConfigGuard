//! ConfigGuard domain model.
//!
//! This crate is intentionally free of I/O: no filesystem, network, process,
//! Docker, CLI or IDE dependencies. Everything here can be unit tested and
//! reasoned about in isolation.

pub mod capability;
pub mod error;
pub mod evidence;
pub mod finding;
pub mod location;
pub mod redaction;
pub mod secret_value;
pub mod severity;

pub use capability::{Capability, CapabilityError, CapabilityGate, Profile};
pub use error::DomainError;
pub use evidence::{EvidenceRef, EvidenceStatus};
pub use finding::{Finding, FindingId, RemediationEligibility, RuleId};
pub use location::SourceSpan;
pub use redaction::Redactor;
pub use secret_value::{FingerprintKey, SecretFingerprint, SecretValue};
pub use severity::Severity;
