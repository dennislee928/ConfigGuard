use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{DomainError, EvidenceRef, EvidenceStatus, Severity, SourceSpan};

/// Rule identifier, e.g. `CG-CRED-002`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuleId(String);

impl RuleId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RuleId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('-').collect();
        let ok = parts.len() == 3
            && parts[0] == "CG"
            && !parts[1].is_empty()
            && parts[1].chars().all(|c| c.is_ascii_uppercase())
            && parts[2].len() == 3
            && parts[2].chars().all(|c| c.is_ascii_digit());
        if ok {
            Ok(RuleId(s.to_string()))
        } else {
            Err(DomainError::InvalidRuleId(s.to_string()))
        }
    }
}

impl TryFrom<String> for RuleId {
    type Error = DomainError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<RuleId> for String {
    fn from(value: RuleId) -> Self {
        value.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable finding identifier derived from rule + location + subject, so the same
/// issue keeps the same id across runs (needed for `explain`, plans and SARIF).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FindingId(pub String);

impl FindingId {
    pub fn derive(rule: &RuleId, span: &SourceSpan, subject: &str) -> Self {
        let mut h = Sha256::new();
        h.update(rule.as_str());
        h.update([0]);
        h.update(&span.file);
        h.update([0]);
        h.update(span.line.to_le_bytes());
        h.update(span.column.to_le_bytes());
        h.update([0]);
        h.update(subject);
        let digest = h.finalize();
        FindingId(format!("{}-{}", rule.as_str(), &hex::encode(digest)[..8]))
    }
}

impl fmt::Display for FindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether, and how, a finding may be remediated automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationEligibility {
    /// Evidence is verified and the lifecycle is supported: may be auto-fixed after approval.
    AutoFix,
    /// A plan can be generated but needs explicit human review before apply.
    Assisted,
    /// No automatic remediation; human action required.
    ManualReview,
    /// Nothing to remediate (informational).
    NotApplicable,
}

/// A security finding. Contains no plaintext secrets: `subject` is the name of
/// the variable / key, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub rule_id: RuleId,
    pub title: String,
    /// Redacted, human-readable message.
    pub message: String,
    pub severity: Severity,
    /// Confidence that the finding is real.
    pub confidence: EvidenceStatus,
    pub span: SourceSpan,
    /// Name of the credential / key involved (e.g. `DB_PASSWORD`).
    pub subject: String,
    pub evidence: Vec<EvidenceRef>,
    pub affected_services: Vec<String>,
    pub remediation: RemediationEligibility,
    /// Short remediation guidance.
    pub recommendation: String,
}

impl Finding {
    /// Whether this finding is a confirmed problem (vs. uncertain).
    pub fn is_confirmed(&self) -> bool {
        self.confidence.is_confirmed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_id_validation() {
        assert!("CG-CRED-002".parse::<RuleId>().is_ok());
        assert!("CG-cred-002".parse::<RuleId>().is_err());
        assert!("XX-CRED-002".parse::<RuleId>().is_err());
        assert!("CG-CRED-02".parse::<RuleId>().is_err());
    }

    #[test]
    fn finding_id_is_stable() {
        let rule: RuleId = "CG-CRED-001".parse().unwrap();
        let span = SourceSpan::from_offsets("compose.yaml", "a\nb", 2..3);
        let a = FindingId::derive(&rule, &span, "DB_PASSWORD");
        let b = FindingId::derive(&rule, &span, "DB_PASSWORD");
        assert_eq!(a, b);
        assert!(a.0.starts_with("CG-CRED-001-"));
        assert_ne!(a, FindingId::derive(&rule, &span, "OTHER"));
    }
}
