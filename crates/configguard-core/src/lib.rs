//! ConfigGuard core engine. All entry points (CLI, LSP, CI) go through this crate;
//! side-effecting operations pass through the [`capabilities::CapabilityGate`].

/// Capability model (defined in the domain crate so adapters can enforce it).
pub mod capabilities {
    pub use configguard_domain::capability::*;
}
pub mod logging;
pub mod run;

pub use capabilities::{Capability, CapabilityError, CapabilityGate, Profile};
pub use run::RunContext;
