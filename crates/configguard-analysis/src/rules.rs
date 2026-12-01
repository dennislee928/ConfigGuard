//! Rule catalog and embedded token-format rules.

use std::sync::OnceLock;

use configguard_domain::{RuleId, Severity};
use regex::Regex;
use serde::Deserialize;

/// Static metadata for a ConfigGuard rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    /// kebab-case name (SARIF `name`).
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub recommendation: &'static str,
    pub default_severity: Severity,
    pub tags: &'static [&'static str],
}

impl RuleMeta {
    pub fn rule_id(&self) -> RuleId {
        self.id.parse().expect("catalog rule ids are valid")
    }
}

pub const HARDCODED: RuleMeta = RuleMeta {
    id: "CG-CRED-001",
    name: "hardcoded-credential",
    title: "Hardcoded credential",
    description: "A credential is written as a literal value in a configuration file that is (or may be) committed to version control. Anyone with read access to the repository or its history can use it.",
    recommendation: "Move the value to a secret store (Compose secrets, an untracked .env, or the CI secret store), reference it by name, and rotate the exposed value.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-798"],
};

pub const WEAK: RuleMeta = RuleMeta {
    id: "CG-CRED-002",
    name: "weak-credential",
    title: "Weak credential",
    description: "The credential is short, low-entropy, predictable or a common password and can be guessed quickly.",
    recommendation: "Replace it with a randomly generated value of at least 24 characters (`configguard fix`), and rotate it wherever it is already deployed.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-521"],
};

pub const DEFAULT_CREDENTIAL: RuleMeta = RuleMeta {
    id: "CG-CRED-003",
    name: "default-credential",
    title: "Default credential",
    description: "The credential matches a well-known default value (e.g. `admin`, `changeme`, `postgres`). Default credentials are the first thing attackers try.",
    recommendation: "Generate a unique random credential per environment and rotate the deployed value.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-1392"],
};

pub const UNSAFE_FALLBACK: RuleMeta = RuleMeta {
    id: "CG-CRED-004",
    name: "unsafe-fallback",
    title: "Unsafe credential fallback",
    description: "A credential variable has a literal default (`${VAR:-value}`). When the variable is not set, the service silently starts with the fallback value instead of failing.",
    recommendation: "Use `${VAR:?VAR must be set}` so deployments fail fast when the secret is missing, and remove the literal default.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-1188"],
};

pub const REUSED: RuleMeta = RuleMeta {
    id: "CG-CRED-005",
    name: "reused-credential",
    title: "Credential reused across variables",
    description: "The same credential value is used for different purposes. Compromise of one consumer exposes the others, and rotation becomes coupled.",
    recommendation: "Use a distinct secret per purpose; keep a single source of truth and reference it where sharing is intended.",
    default_severity: Severity::Medium,
    tags: &["security", "secrets"],
};

pub const CONNECTION_STRING: RuleMeta = RuleMeta {
    id: "CG-CRED-006",
    name: "credential-in-connection-string",
    title: "Credential embedded in connection string",
    description: "A connection URL contains a literal password (`scheme://user:password@host`). URLs are frequently logged and displayed.",
    recommendation: "Build the URL from a secret reference (e.g. `postgres://app:${DB_PASSWORD}@db/app`) or pass the password separately.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-798"],
};

pub const INEFFECTIVE: RuleMeta = RuleMeta {
    id: "CG-CRED-007",
    name: "ineffective-secret",
    title: "Secret defined but not used",
    description: "A secret is defined but no analyzed consumer uses it. Either configuration is wrong (the service runs with another, possibly default, credential) or the secret is stale.",
    recommendation: "Verify the intended consumer reads this variable (see `configguard image analyze`); remove stale secrets.",
    default_severity: Severity::Low,
    tags: &["security", "secrets"],
};

pub const PROVIDER_TOKEN: RuleMeta = RuleMeta {
    id: "CG-CRED-010",
    name: "provider-token-exposed",
    title: "Provider token or private key exposed",
    description: "The value matches the format of a provider-issued credential (cloud key, API token, private key). Such credentials cannot be regenerated locally.",
    recommendation: "Revoke the credential at the provider, issue a new one, store it in a secret manager, and purge it from history.",
    default_severity: Severity::Critical,
    tags: &["security", "secrets", "CWE-798"],
};

pub const EMPTY_CREDENTIAL: RuleMeta = RuleMeta {
    id: "CG-AUTH-001",
    name: "empty-credential",
    title: "Empty credential",
    description: "A credential variable is set to an empty value. Depending on the service this disables authentication or falls back to a default.",
    recommendation: "Set a strong generated credential, or remove the variable if authentication is handled elsewhere.",
    default_severity: Severity::High,
    tags: &["security", "authentication", "CWE-306"],
};

pub const AUTH_DISABLED: RuleMeta = RuleMeta {
    id: "CG-AUTH-002",
    name: "authentication-disabled",
    title: "Authentication disabled or anonymous access allowed",
    description: "Configuration explicitly allows empty passwords, anonymous access, trust authentication or disables authentication.",
    recommendation: "Enable authentication with a generated credential. If unauthenticated access is intended, restrict network exposure to a private network.",
    default_severity: Severity::High,
    tags: &["security", "authentication", "CWE-306"],
};

pub const BUILD_EXPOSURE: RuleMeta = RuleMeta {
    id: "CG-EXPO-001",
    name: "secret-in-build-config",
    title: "Secret passed through build ARG/ENV",
    description: "A secret is passed via Dockerfile `ARG`/`ENV` or Compose `build.args`. `ENV` values persist in the image configuration; `ARG` values are recorded in the image history.",
    recommendation: "Use BuildKit secret mounts (`RUN --mount=type=secret,id=...`) for build-time secrets and inject runtime secrets at deploy time.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "containers", "CWE-538"],
};

pub const PROCESS_ARGS: RuleMeta = RuleMeta {
    id: "CG-EXPO-002",
    name: "secret-in-process-arguments",
    title: "Secret passed as a command-line argument",
    description: "A secret is passed on the command line (e.g. `--requirepass value`). Process arguments are visible to other processes and in `docker inspect`.",
    recommendation: "Pass the secret via a file (`*_FILE`), Compose secrets or an environment variable reference instead of an argument.",
    default_severity: Severity::High,
    tags: &["security", "secrets", "CWE-214"],
};

pub const CI_HARDCODED: RuleMeta = RuleMeta {
    id: "CG-CI-001",
    name: "hardcoded-ci-secret",
    title: "Hardcoded secret in CI configuration",
    description: "A CI workflow contains a literal credential instead of a reference to the CI secret store.",
    recommendation: "Store it as a repository/environment secret (`configguard secrets sync`) and reference it (`${{ secrets.NAME }}` / masked GitLab variable).",
    default_severity: Severity::High,
    tags: &["security", "secrets", "ci", "CWE-798"],
};

pub const IMAGE_DEFAULT: RuleMeta = RuleMeta {
    id: "CG-IMG-001",
    name: "image-default-credential-in-effect",
    title: "Image default credential in effect",
    description: "The service image ships a default value (image ENV or entrypoint fallback) for a credential the service does not override, so every deployment of this image shares the same credential.",
    recommendation: "Set the credential explicitly for this service from a secret (prefer the image's `*_FILE` variant with Compose secrets when supported).",
    default_severity: Severity::High,
    tags: &["security", "secrets", "containers", "CWE-1392"],
};

pub const INEFFECTIVE_FOR_IMAGE: RuleMeta = RuleMeta {
    id: "CG-IMG-002",
    name: "secret-not-consumed-by-image",
    title: "Secret not consumed by the service image",
    description: "The service sets a credential variable that the image's entrypoint never reads. The service may silently run with a different (possibly default) credential.",
    recommendation: "Use the variable names the image actually reads (see `configguard image contract`), or remove the unused secret.",
    default_severity: Severity::Medium,
    tags: &["security", "secrets", "containers"],
};

/// All rules, in catalog order.
pub const ALL: &[RuleMeta] = &[
    HARDCODED,
    WEAK,
    DEFAULT_CREDENTIAL,
    UNSAFE_FALLBACK,
    REUSED,
    CONNECTION_STRING,
    INEFFECTIVE,
    PROVIDER_TOKEN,
    EMPTY_CREDENTIAL,
    AUTH_DISABLED,
    BUILD_EXPOSURE,
    PROCESS_ARGS,
    CI_HARDCODED,
    IMAGE_DEFAULT,
    INEFFECTIVE_FOR_IMAGE,
];

pub fn by_id(id: &str) -> Option<&'static RuleMeta> {
    ALL.iter().find(|r| r.id == id)
}

#[derive(Debug, Deserialize)]
struct TokenFile {
    rules: Vec<TokenRuleDef>,
}

#[derive(Debug, Deserialize)]
struct TokenRuleDef {
    id: String,
    description: String,
    regex: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    entropy: Option<f64>,
}

#[derive(Debug)]
pub struct TokenRule {
    pub id: String,
    pub description: String,
    pub regex: Regex,
    pub keywords: Vec<String>,
    pub entropy: Option<f64>,
}

static TOKEN_RULES: OnceLock<Vec<TokenRule>> = OnceLock::new();

/// Embedded provider token rules.
pub fn token_rules() -> &'static [TokenRule] {
    TOKEN_RULES.get_or_init(|| {
        let file: TokenFile = toml::from_str(include_str!("../rules/credential/tokens.toml"))
            .expect("embedded tokens.toml is valid");
        file.rules
            .into_iter()
            .map(|r| TokenRule {
                regex: Regex::new(&r.regex).expect("embedded token regex is valid"),
                id: r.id,
                description: r.description,
                keywords: r
                    .keywords
                    .into_iter()
                    .map(|k| k.to_ascii_lowercase())
                    .collect(),
                entropy: r.entropy,
            })
            .collect()
    })
}

/// First provider token rule matching `value`.
pub fn match_token(value: &str) -> Option<&'static TokenRule> {
    let lower = value.to_ascii_lowercase();
    token_rules().iter().find(|r| {
        (r.keywords.is_empty() || r.keywords.iter().any(|k| lower.contains(k)))
            && r.regex.captures(value).is_some_and(|c| {
                let m = c
                    .get(1)
                    .or_else(|| c.get(0))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                r.entropy
                    .is_none_or(|min| crate::strength::shannon_entropy(m) >= min)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_valid_and_unique() {
        let mut ids: Vec<_> = ALL.iter().map(|r| r.rule_id()).collect();
        ids.dedup();
        assert_eq!(ids.len(), ALL.len());
    }

    #[test]
    fn token_rules_load_and_match() {
        assert!(token_rules().len() >= 10);
        // Built at runtime so no realistic-looking token is committed.
        let aws = format!("AKIA{}", "Q".repeat(16));
        assert_eq!(match_token(&aws).unwrap().id, "aws-access-key-id");
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        assert_eq!(match_token(&gh).unwrap().id, "github-token");
        let pk = format!("-----BEGIN {} KEY-----\nabc", "RSA PRIVATE");
        assert_eq!(match_token(&pk).unwrap().id, "private-key");
        assert!(match_token("admin123").is_none());
        assert!(
            match_token("sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none(),
            "low entropy rejected"
        );
    }
}
