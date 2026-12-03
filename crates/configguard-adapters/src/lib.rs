//! ConfigGuard I/O adapters. Every adapter enforces the capability gate at the
//! I/O boundary (ADR-0002).
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod cache;
pub mod docker;
pub mod fs;
pub mod git_index;
pub mod image;
pub mod layers;
pub mod net;
pub mod process;
pub mod providers;
