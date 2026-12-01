//! ConfigGuard core engine. All entry points (CLI, LSP, CI) go through this crate;
//! side-effecting operations pass through the [`capabilities::CapabilityGate`].
#![cfg_attr(test, allow(clippy::unwrap_used))]

/// Capability model (defined in the domain crate so adapters can enforce it).
pub mod capabilities {
    pub use configguard_domain::capability::*;
}
pub mod apply;
pub mod intelligence;
pub mod logging;
pub mod remediate;
pub mod reporting;
pub mod run;
pub mod scan;
pub mod sync;
pub mod verify;
pub mod workspace;

/// Re-exports for front-ends (CLI/LSP must not depend on parser/analysis directly).
pub mod graph {
    pub use configguard_analysis::graph::{Node, Scope, SecretEdge, SecretGraph};
}

pub use capabilities::{Capability, CapabilityError, CapabilityGate, Profile};
pub use configguard_domain::{EvidenceStatus, Finding, RemediationEligibility, Severity};
pub use run::RunContext;
pub use scan::{ScanReport, Summary, scan};

/// Rule catalog re-export for front-ends.
pub mod rules {
    pub use configguard_analysis::rules::{ALL, RuleMeta, by_id};
}
pub use workspace::{LoadOptions, Workspace, WorkspaceError};
