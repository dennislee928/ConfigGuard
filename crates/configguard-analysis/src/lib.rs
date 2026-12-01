//! ConfigGuard analysis. Pure: no filesystem, network or process access.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod classifier;
pub mod connection;
pub mod detectors;
pub mod graph;
pub mod rules;
pub mod strength;

pub use detectors::{AnalysisInput, ServiceContract, detect};
pub use graph::{Node, Scope, SecretEdge, SecretGraph};
