//! Secret lifecycle classification (guidance §11.1): not every secret can be
//! fixed by generating a random string.

use configguard_domain::{Finding, RemediationEligibility};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// New random secret replaces a weak/default/missing one.
    Generate,
    /// Move an existing (strong) literal out of tracked config.
    Relocate,
    /// Third-party token: revoke at provider and reissue.
    Reissue,
    /// Encryption key: re-encrypt data with a new key.
    Rekey,
    /// Build-time secret: migrate to BuildKit secret mounts.
    BuildSecret,
    /// Store in the CI provider and reference it.
    CiSecret,
    /// Long-lived cloud credential in CI: replace with OIDC federation.
    MigrateToOidc,
    ManualReview,
}

/// Choose a strategy for a finding. Uncertain evidence never yields a
/// destructive automatic strategy (DP-06).
pub fn classify(f: &Finding) -> Strategy {
    if f.remediation == RemediationEligibility::NotApplicable {
        return Strategy::ManualReview;
    }
    use configguard_analysis::classifier::{CredentialKind, classify_key};
    let kind = classify_key(&f.subject);
    let key_like = matches!(kind, Some(CredentialKind::EncryptionKey));
    let token_like = matches!(
        kind,
        Some(
            CredentialKind::Token
                | CredentialKind::ApiKey
                | CredentialKind::ClientSecret
                | CredentialKind::PrivateKey
        )
    );
    match f.rule_id.as_str() {
        "CG-CRED-010" => Strategy::Reissue,
        "CG-CI-001" if is_cloud_credential(&f.subject) => Strategy::MigrateToOidc,
        "CG-CI-001" => Strategy::CiSecret,
        "CG-EXPO-001" => Strategy::BuildSecret,
        "CG-CRED-002" | "CG-CRED-003" | "CG-CRED-004" | "CG-AUTH-001" | "CG-CRED-006"
        | "CG-IMG-001" => {
            if !f.confidence.permits_auto_fix() {
                Strategy::ManualReview
            } else if key_like {
                Strategy::Rekey
            } else if token_like {
                Strategy::Reissue
            } else {
                Strategy::Generate
            }
        }
        "CG-CRED-001" => {
            if key_like {
                Strategy::Rekey
            } else if token_like {
                Strategy::Relocate
            } else if f.confidence.permits_auto_fix() {
                // Exposed in version control: rotate by generating a new value.
                Strategy::Generate
            } else {
                Strategy::ManualReview
            }
        }
        _ => Strategy::ManualReview,
    }
}

/// Cloud deployment credentials that CI providers can replace with OIDC.
pub fn is_cloud_credential(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    (n.starts_with("AWS_") && (n.contains("SECRET") || n.contains("ACCESS_KEY")))
        || n.starts_with("AZURE_CLIENT_SECRET")
        || n.contains("ARM_CLIENT_SECRET")
        || n.starts_with("GOOGLE_CREDENTIALS")
        || n.starts_with("GCP_SA_KEY")
        || n.contains("SERVICE_ACCOUNT_KEY")
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_domain::{EvidenceStatus, FindingId, RuleId, Severity, SourceSpan};

    fn f(rule: &str, conf: EvidenceStatus, subject: &str) -> Finding {
        let rule_id: RuleId = rule.parse().unwrap();
        let span = SourceSpan::from_offsets("x", "a", 0..1);
        Finding {
            id: FindingId::derive(&rule_id, &span, subject),
            rule_id,
            title: String::new(),
            message: String::new(),
            severity: Severity::High,
            confidence: conf,
            span,
            subject: subject.into(),
            evidence: vec![],
            affected_services: vec![],
            remediation: RemediationEligibility::AutoFix,
            recommendation: String::new(),
        }
    }

    #[test]
    fn strategies() {
        use EvidenceStatus::*;
        assert_eq!(
            classify(&f("CG-CRED-002", StaticVerified, "DB_PASSWORD")),
            Strategy::Generate
        );
        assert_eq!(
            classify(&f("CG-CRED-002", Inferred, "DB_PASSWORD")),
            Strategy::ManualReview
        );
        assert_eq!(
            classify(&f("CG-CRED-001", StaticVerified, "API_TOKEN")),
            Strategy::Relocate
        );
        assert_eq!(
            classify(&f("CG-CRED-001", StaticVerified, "APP_SECRET")),
            Strategy::Generate
        );
        assert_eq!(
            classify(&f("CG-CRED-003", StaticVerified, "ENCRYPTION_KEY")),
            Strategy::Rekey
        );
        assert_eq!(
            classify(&f("CG-CRED-010", StaticVerified, "X")),
            Strategy::Reissue
        );
        assert_eq!(
            classify(&f("CG-EXPO-001", StaticVerified, "NPM_TOKEN")),
            Strategy::BuildSecret
        );
        assert_eq!(
            classify(&f("CG-CRED-005", StaticVerified, "X")),
            Strategy::ManualReview
        );
        assert_eq!(
            classify(&f("CG-CI-001", StaticVerified, "AWS_SECRET_ACCESS_KEY")),
            Strategy::MigrateToOidc
        );
        assert_eq!(
            classify(&f("CG-CI-001", StaticVerified, "NPM_TOKEN")),
            Strategy::CiSecret
        );
    }
}
