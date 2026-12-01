use std::fmt;

use serde::{Deserialize, Serialize};

use crate::SourceSpan;

/// Confidence attached to each individual security claim (never to a whole image).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    RuntimeVerified,
    StaticVerified,
    Documented,
    Inferred,
    Conflicting,
    Unknown,
}

impl EvidenceStatus {
    /// Only verified evidence may drive destructive automatic remediation (DP-06).
    pub fn permits_auto_fix(self) -> bool {
        matches!(
            self,
            EvidenceStatus::RuntimeVerified | EvidenceStatus::StaticVerified
        )
    }

    /// Whether the claim is confirmed (as opposed to uncertain).
    pub fn is_confirmed(self) -> bool {
        self.permits_auto_fix() || self == EvidenceStatus::Documented
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EvidenceStatus::RuntimeVerified => "runtime_verified",
            EvidenceStatus::StaticVerified => "static_verified",
            EvidenceStatus::Documented => "documented",
            EvidenceStatus::Inferred => "inferred",
            EvidenceStatus::Conflicting => "conflicting",
            EvidenceStatus::Unknown => "unknown",
        }
    }
}

impl fmt::Display for EvidenceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a piece of evidence came from (L0–L6 in the design).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceSource {
    /// L0: a file in the workspace.
    Workspace { span: SourceSpan },
    /// L1: OCI image configuration (ENV, labels, entrypoint).
    ImageConfig {
        image: String,
        digest: Option<String>,
        field: String,
    },
    /// L2: provenance / attestation.
    Provenance {
        image: String,
        digest: Option<String>,
    },
    /// L3: external documentation or source (treated as untrusted data).
    Documentation { url: String },
    /// L4: file inside an image layer.
    ImageLayer {
        image: String,
        digest: Option<String>,
        path: String,
    },
    /// L6: runtime observation in a sandbox.
    Runtime { description: String },
    /// Built-in rule knowledge (e.g. a dictionary of weak passwords).
    Rule { rule: String },
}

/// A single, traceable piece of evidence. Must never contain plaintext secrets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub source: EvidenceSource,
    /// Human readable, redacted description.
    pub description: String,
}

impl EvidenceRef {
    pub fn workspace(span: SourceSpan, description: impl Into<String>) -> Self {
        EvidenceRef {
            source: EvidenceSource::Workspace { span },
            description: description.into(),
        }
    }

    pub fn rule(rule: impl Into<String>, description: impl Into<String>) -> Self {
        EvidenceRef {
            source: EvidenceSource::Rule { rule: rule.into() },
            description: description.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_verified_permits_auto_fix() {
        assert!(EvidenceStatus::StaticVerified.permits_auto_fix());
        for s in [
            EvidenceStatus::Documented,
            EvidenceStatus::Inferred,
            EvidenceStatus::Conflicting,
            EvidenceStatus::Unknown,
        ] {
            assert!(!s.permits_auto_fix(), "{s}");
        }
    }
}
