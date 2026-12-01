//! ConfigGuard dynamic image intelligence (pure analysis). Evidence is gathered
//! by collectors in `configguard-adapters`/`configguard-core` and handed to this crate.
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod evidence;
pub mod image_ref;
pub mod inference;
pub mod shell;

pub use evidence::{ContextReader, ImageEvidence, from_build_context};
pub use image_ref::ImageRef;
pub use inference::{ANALYSIS_VERSION, infer_contract};
