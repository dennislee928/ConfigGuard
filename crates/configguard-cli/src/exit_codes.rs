//! Process exit codes. Stable contract for CI integrations and the GitHub Action.

use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// No findings at or above the `--fail-on` threshold.
    Clean = 0,
    /// Findings at or above the threshold (or verification failed).
    Findings = 1,
    /// Invalid usage / arguments / unsupported command.
    Usage = 2,
    /// Internal or I/O error.
    Internal = 3,
    /// Operation refused by a policy or capability gate.
    Denied = 4,
    /// Verification could not be decided (never treated as success).
    Inconclusive = 5,
}

impl From<Exit> for ExitCode {
    fn from(e: Exit) -> Self {
        ExitCode::from(e as u8)
    }
}
