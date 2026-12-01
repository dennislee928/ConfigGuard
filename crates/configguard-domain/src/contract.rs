//! Dynamic Credential Contract IR: how an image (or build context) consumes
//! credentials, with evidence status attached to every claim.
//!
//! Contracts never contain plaintext secrets. Default values are described by
//! their strength class and a non-reversible fingerprint only.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{EvidenceRef, EvidenceStatus};

/// Identity of an analyzed subject.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageIdentity {
    /// Normalized reference (e.g. `docker.io/library/redis:7`) or `context:<path>` for build contexts.
    pub reference: String,
    /// Content digest when known (`sha256:...`).
    pub digest: Option<String>,
    pub platform: Option<String>,
}

impl fmt::Display for ImageIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.digest {
            Some(d) => write!(f, "{}@{}", self.reference, d),
            None => f.write_str(&self.reference),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRole {
    Password,
    Username,
    Token,
    Key,
    /// An on/off switch controlling whether authentication is enforced.
    AuthToggle,
    Unknown,
}

/// How a credential reaches the service.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialSource {
    EnvironmentVariable {
        name: String,
    },
    /// `NAME_FILE` style: path to a file containing the secret.
    FileVariable {
        name: String,
    },
    File {
        path: String,
    },
    ProcessArgument {
        flag: String,
    },
}

/// Strength class of a default value (the value itself is never stored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultStrength {
    Empty,
    /// Well-known default credential (e.g. `admin`, `changeme`).
    WellKnown,
    Weak,
    Strong,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DefaultCredentialState {
    /// No default: the service fails or stays locked without a value.
    None,
    /// A default exists (image ENV or script fallback).
    Present {
        strength: DefaultStrength,
        fingerprint: String,
        origin: String,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleStrategy {
    /// Only read at first initialization (e.g. a database bootstrap); changing it later has no effect.
    InitOnly,
    /// Read on every start.
    EveryStart,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialBinding {
    /// Primary variable name.
    pub id: String,
    pub role: CredentialRole,
    pub sources: Vec<CredentialSource>,
    pub default: DefaultCredentialState,
    pub lifecycle: LifecycleStrategy,
    pub evidence: Vec<EvidenceRef>,
}

/// Security predicates (guidance §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityPredicate {
    HasDefaultCredential,
    AllowsAnonymousAccess,
    ConsumesEnvironmentVariable,
    SupportsFileBasedSecret,
    HasUnsafeFallback,
    RequiresInitialization,
    SupportsCredentialRotation,
    LeaksCredentialToProcessArgs,
    RequiresClientReconfiguration,
    RequiresCredential,
}

impl SecurityPredicate {
    pub fn as_str(self) -> &'static str {
        match self {
            SecurityPredicate::HasDefaultCredential => "has_default_credential",
            SecurityPredicate::AllowsAnonymousAccess => "allows_anonymous_access",
            SecurityPredicate::ConsumesEnvironmentVariable => "consumes_environment_variable",
            SecurityPredicate::SupportsFileBasedSecret => "supports_file_based_secret",
            SecurityPredicate::HasUnsafeFallback => "has_unsafe_fallback",
            SecurityPredicate::RequiresInitialization => "requires_initialization",
            SecurityPredicate::SupportsCredentialRotation => "supports_credential_rotation",
            SecurityPredicate::LeaksCredentialToProcessArgs => "leaks_credential_to_process_args",
            SecurityPredicate::RequiresClientReconfiguration => "requires_client_reconfiguration",
            SecurityPredicate::RequiresCredential => "requires_credential",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityClaim {
    pub predicate: SecurityPredicate,
    /// Variable the claim is about (if any).
    pub variable: Option<String>,
    /// `true` asserts the predicate, `false` asserts its negation (e.g. "does NOT consume X").
    pub holds: bool,
    pub status: EvidenceStatus,
    pub evidence: Vec<EvidenceRef>,
}

/// L2 provenance: where the image was built from, and whether a build
/// attestation is published for it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageProvenance {
    pub source: Option<String>,
    pub revision: Option<String>,
    /// A provenance attestation manifest references this image digest.
    pub attested: bool,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialContract {
    pub subject: ImageIdentity,
    #[serde(default)]
    pub provenance: Option<ImageProvenance>,
    pub credentials: Vec<CredentialBinding>,
    pub claims: Vec<SecurityClaim>,
    /// Evidence levels consulted (L0..L6).
    pub evidence_levels: Vec<String>,
    pub analysis_version: String,
}

impl CredentialContract {
    pub fn binding(&self, var: &str) -> Option<&CredentialBinding> {
        self.credentials.iter().find(|b| {
            b.id == var
                || b.sources.iter().any(|s| matches!(s, CredentialSource::EnvironmentVariable { name } | CredentialSource::FileVariable { name } if name == var))
        })
    }

    /// The claim about `predicate` for `variable` (most confident first).
    pub fn claim(
        &self,
        predicate: SecurityPredicate,
        variable: Option<&str>,
    ) -> Option<&SecurityClaim> {
        let mut matching: Vec<&SecurityClaim> = self
            .claims
            .iter()
            .filter(|c| {
                c.predicate == predicate
                    && (variable.is_none() || c.variable.as_deref() == variable)
            })
            .collect();
        matching.sort_by_key(|c| c.status);
        matching.into_iter().next()
    }

    /// Whether the subject consumes `var`: `Some(true/false)` when known with
    /// verified evidence, `None` when unknown.
    pub fn consumes(&self, var: &str) -> Option<bool> {
        let c = self.claim(SecurityPredicate::ConsumesEnvironmentVariable, Some(var))?;
        c.status.is_confirmed().then_some(c.holds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_without_values() {
        let c = CredentialContract {
            subject: ImageIdentity {
                reference: "context:svc".into(),
                digest: None,
                platform: None,
            },
            provenance: None,
            credentials: vec![CredentialBinding {
                id: "APP_PASSWORD".into(),
                role: CredentialRole::Password,
                sources: vec![CredentialSource::EnvironmentVariable {
                    name: "APP_PASSWORD".into(),
                }],
                default: DefaultCredentialState::Present {
                    strength: DefaultStrength::WellKnown,
                    fingerprint: "fp:abc".into(),
                    origin: "entrypoint.sh:3".into(),
                },
                lifecycle: LifecycleStrategy::Unknown,
                evidence: vec![],
            }],
            claims: vec![SecurityClaim {
                predicate: SecurityPredicate::ConsumesEnvironmentVariable,
                variable: Some("APP_PASSWORD".into()),
                holds: true,
                status: EvidenceStatus::StaticVerified,
                evidence: vec![],
            }],
            evidence_levels: vec!["L0".into()],
            analysis_version: "1".into(),
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.contains("well_known"));
        assert_eq!(c.consumes("APP_PASSWORD"), Some(true));
        assert_eq!(c.consumes("OTHER"), None);
        assert!(c.binding("APP_PASSWORD").is_some());
    }
}
