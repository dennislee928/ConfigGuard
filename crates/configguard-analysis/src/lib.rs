//! ConfigGuard analysis. Pure: no filesystem, network or process access.

pub mod connection;
pub mod graph;

pub use graph::{Node, Scope, SecretEdge, SecretGraph};
