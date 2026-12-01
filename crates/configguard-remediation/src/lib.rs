//! ConfigGuard remediation engine: lifecycle classification, CSPRNG
//! generation, planning and redacted previews. Pure — applying a plan
//! (file writes, journal) is done by `configguard-core` through gated adapters.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod generator;
pub mod lifecycle;
pub mod plan;
pub mod planner;
pub mod preview;

pub use plan::{Action, ActionKind, Plan, Provider, Target};
pub use planner::{PlanInput, build_plan};
