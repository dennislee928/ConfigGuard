//! ConfigGuard parsers. This crate performs no I/O: it receives file text and
//! produces a configuration IR with exact source spans.

pub mod error;
pub mod limits;
pub mod template;
pub mod yaml;

pub use error::ParseError;
pub use template::{Resolution, Segment, Template, VarOp, VarRef};
