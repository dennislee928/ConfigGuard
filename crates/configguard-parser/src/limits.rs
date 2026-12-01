//! Resource limits for parsing untrusted input (THREAT_MODEL: malicious config files).

/// Maximum size of a single configuration file accepted by any parser.
pub const MAX_FILE_BYTES: usize = 5 * 1024 * 1024;
/// Maximum nesting depth of YAML/JSON documents.
pub const MAX_DEPTH: usize = 64;
/// Maximum number of nodes in a YAML document *after* alias expansion
/// (protects against "billion laughs").
pub const MAX_NODES: usize = 200_000;
/// Maximum nesting of `${...}` interpolation defaults.
pub const MAX_TEMPLATE_DEPTH: usize = 16;
