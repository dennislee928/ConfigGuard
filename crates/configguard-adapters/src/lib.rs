//! ConfigGuard I/O adapters. Every adapter enforces the capability gate at the
//! I/O boundary (ADR-0002).

pub mod cache;
pub mod fs;
pub mod image;
pub mod layers;
pub mod net;
