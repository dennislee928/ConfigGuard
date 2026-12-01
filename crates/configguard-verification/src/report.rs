//! Verification results.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Static,
    Build,
    Runtime,
    Ci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    /// Could not be decided (missing tooling, unsupported protocol, ...). Never counts as a pass.
    Unknown,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub level: Level,
    pub title: String,
    pub status: CheckStatus,
    /// Redacted detail.
    pub detail: String,
}

impl Check {
    pub fn new(
        id: &str,
        level: Level,
        title: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
    ) -> Check {
        Check {
            id: id.into(),
            level,
            title: title.into(),
            status,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every check passed (and at least one ran).
    Verified,
    Failed,
    /// Nothing failed, but some checks could not be decided.
    Inconclusive,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerificationReport {
    pub checks: Vec<Check>,
}

impl VerificationReport {
    pub fn push(&mut self, c: Check) {
        self.checks.push(c);
    }

    pub fn verdict(&self) -> Verdict {
        let relevant: Vec<&Check> = self
            .checks
            .iter()
            .filter(|c| c.status != CheckStatus::Skipped)
            .collect();
        if relevant.iter().any(|c| c.status == CheckStatus::Fail) {
            Verdict::Failed
        } else if relevant.is_empty() || relevant.iter().any(|c| c.status == CheckStatus::Unknown) {
            Verdict::Inconclusive
        } else {
            Verdict::Verified
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let mut r = VerificationReport::default();
        assert_eq!(r.verdict(), Verdict::Inconclusive, "nothing ran");
        r.push(Check::new("a", Level::Static, "a", CheckStatus::Pass, ""));
        r.push(Check::new("s", Level::Build, "s", CheckStatus::Skipped, ""));
        assert_eq!(r.verdict(), Verdict::Verified);
        r.push(Check::new(
            "u",
            Level::Runtime,
            "u",
            CheckStatus::Unknown,
            "",
        ));
        assert_eq!(r.verdict(), Verdict::Inconclusive);
        r.push(Check::new("f", Level::Runtime, "f", CheckStatus::Fail, ""));
        assert_eq!(r.verdict(), Verdict::Failed);
    }
}
