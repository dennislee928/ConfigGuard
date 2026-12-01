//! ConfigGuard verification engine (CG-019). A running container is never
//! accepted as proof: runtime verification requires the new credential to be
//! accepted *and* missing/old/default credentials to be rejected.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod protocols;
pub mod report;
pub mod runtime;
pub mod static_checks;

pub use report::{Check, CheckStatus, Level, Verdict, VerificationReport};
