//! ConfigGuard core engine. All entry points (CLI, LSP, CI) go through this crate;
//! side-effecting operations pass through the [`capabilities::CapabilityGate`].

pub mod capabilities;
pub mod logging;
pub mod run;

pub use capabilities::{Capability, CapabilityError, CapabilityGate, Profile};
pub use run::RunContext;
