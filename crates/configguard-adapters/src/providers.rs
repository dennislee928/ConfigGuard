//! Secret providers (CG-018): GitHub (`gh`), GitLab (`glab`), OS keychain and
//! a local owner-only file. Secret values are passed via stdin or native APIs,
//! never in process arguments, logs, receipts or plans.

use std::path::{Path, PathBuf};

use configguard_domain::{Capability, CapabilityError, CapabilityGate, SecretValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::{ProcessError, resolve_binary, run};

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    #[error(transparent)]
    Process(#[from] ProcessError),
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    #[error("keychain error: {0}")]
    Keychain(String),
    #[error("io error: {0}")]
    Io(String),
}

/// Where a secret goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretTarget {
    /// Secret name at the destination (e.g. `DB_PASSWORD`).
    pub name: String,
    /// `owner/repo` (GitHub) or `group/project` (GitLab); keychain: service scope.
    pub repository: Option<String>,
    /// CI environment (GitHub environment / GitLab environment scope).
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub remote: bool,
    /// Whether values can be read back (GitHub/GitLab: no — rollback is impossible).
    pub readable: bool,
    pub environments: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightResult {
    pub provider: String,
    /// Absolute path of the CLI that will be executed (shown to the user).
    pub binary: Option<PathBuf>,
    pub host: Option<String>,
    pub destination: String,
    /// The secret already exists at the destination.
    pub exists: bool,
}

/// Proof of provisioning. Contains no secret material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionReceipt {
    pub provider: String,
    pub destination: String,
    pub name: String,
    pub at: u64,
}

pub trait SecretProvider {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> ProviderCapabilities;
    fn preflight(&self, target: &SecretTarget) -> Result<PreflightResult, ProviderError>;
    fn provision(
        &self,
        target: &SecretTarget,
        secret: &SecretValue,
    ) -> Result<ProvisionReceipt, ProviderError>;
    /// Whether the secret exists at the destination (metadata only).
    fn verify_metadata(&self, target: &SecretTarget) -> Result<bool, ProviderError>;
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Secret names accepted by all providers.
pub fn valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.to_ascii_uppercase().starts_with("GITHUB_")
}

/// `owner/repo` or `group/subgroup/project` with conservative characters.
pub fn valid_repository(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && !p.starts_with('-')
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

fn check_target(t: &SecretTarget, needs_repo: bool) -> Result<String, ProviderError> {
    if !valid_secret_name(&t.name) {
        return Err(ProviderError::InvalidTarget(format!(
            "secret name `{}`",
            t.name
        )));
    }
    match &t.repository {
        Some(r) if valid_repository(r) => Ok(r.clone()),
        Some(r) => Err(ProviderError::InvalidTarget(format!("repository `{r}`"))),
        None if needs_repo => Err(ProviderError::InvalidTarget(
            "a repository is required (--repo owner/name)".into(),
        )),
        None => Ok(String::new()),
    }
    .and_then(|r| {
        if let Some(e) = &t.environment
            && (e.is_empty() || e.starts_with('-') || e.contains(char::is_whitespace))
        {
            return Err(ProviderError::InvalidTarget(format!("environment `{e}`")));
        }
        Ok(r)
    })
}

/// GitHub Actions secrets via `gh secret set` (value on stdin).
#[derive(Debug, Clone)]
pub struct GithubProvider {
    pub gate: CapabilityGate,
    pub binary: PathBuf,
}

impl GithubProvider {
    pub fn new(
        gate: CapabilityGate,
        path_var: &str,
        workspace: &Path,
    ) -> Result<Self, ProviderError> {
        Ok(GithubProvider {
            binary: resolve_binary("gh", path_var, Some(workspace))?,
            gate,
        })
    }

    fn scope_args<'a>(&self, repo: &'a str, t: &'a SecretTarget) -> Vec<&'a str> {
        let mut a = vec!["--repo", repo];
        if let Some(e) = &t.environment {
            a.extend(["--env", e.as_str()]);
        }
        a
    }

    fn host(&self) -> String {
        std::env::var("GH_HOST").unwrap_or_else(|_| "github.com".into())
    }
}

impl SecretProvider for GithubProvider {
    fn name(&self) -> &'static str {
        "github"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            remote: true,
            readable: false,
            environments: true,
        }
    }

    fn preflight(&self, t: &SecretTarget) -> Result<PreflightResult, ProviderError> {
        let repo = check_target(t, true)?;
        let mut args = vec!["secret", "list"];
        args.extend(self.scope_args(&repo, t));
        args.extend(["--json", "name"]);
        let out = run(&self.gate, &self.binary, &args, None)?;
        let names: Vec<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap_or_default();
        let exists = names
            .iter()
            .any(|n| n["name"].as_str() == Some(t.name.as_str()));
        Ok(PreflightResult {
            provider: self.name().into(),
            binary: Some(self.binary.clone()),
            host: Some(self.host()),
            destination: match &t.environment {
                Some(e) => format!("{repo} (environment {e})"),
                None => repo,
            },
            exists,
        })
    }

    fn provision(
        &self,
        t: &SecretTarget,
        secret: &SecretValue,
    ) -> Result<ProvisionReceipt, ProviderError> {
        self.gate.require(Capability::WriteRemoteSecrets)?;
        let repo = check_target(t, true)?;
        let mut args = vec!["secret", "set", t.name.as_str()];
        args.extend(self.scope_args(&repo, t));
        run(&self.gate, &self.binary, &args, Some(secret))?;
        Ok(ProvisionReceipt {
            provider: self.name().into(),
            destination: repo,
            name: t.name.clone(),
            at: now(),
        })
    }

    fn verify_metadata(&self, t: &SecretTarget) -> Result<bool, ProviderError> {
        Ok(self.preflight(t)?.exists)
    }
}

/// GitLab CI/CD variables via `glab variable set` (value on stdin, masked).
#[derive(Debug, Clone)]
pub struct GitlabProvider {
    pub gate: CapabilityGate,
    pub binary: PathBuf,
}

impl GitlabProvider {
    pub fn new(
        gate: CapabilityGate,
        path_var: &str,
        workspace: &Path,
    ) -> Result<Self, ProviderError> {
        Ok(GitlabProvider {
            binary: resolve_binary("glab", path_var, Some(workspace))?,
            gate,
        })
    }
}

impl SecretProvider for GitlabProvider {
    fn name(&self) -> &'static str {
        "gitlab"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            remote: true,
            readable: false,
            environments: true,
        }
    }

    fn preflight(&self, t: &SecretTarget) -> Result<PreflightResult, ProviderError> {
        let repo = check_target(t, true)?;
        let out = run(
            &self.gate,
            &self.binary,
            &["variable", "list", "--repo", &repo, "--output", "json"],
            None,
        )?;
        let vars: Vec<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap_or_default();
        let exists = vars.iter().any(|v| {
            v["key"].as_str() == Some(t.name.as_str())
                && t.environment
                    .as_deref()
                    .is_none_or(|e| v["environment_scope"].as_str() == Some(e))
        });
        Ok(PreflightResult {
            provider: self.name().into(),
            binary: Some(self.binary.clone()),
            host: Some(std::env::var("GITLAB_HOST").unwrap_or_else(|_| "gitlab.com".into())),
            destination: repo,
            exists,
        })
    }

    fn provision(
        &self,
        t: &SecretTarget,
        secret: &SecretValue,
    ) -> Result<ProvisionReceipt, ProviderError> {
        self.gate.require(Capability::WriteRemoteSecrets)?;
        let repo = check_target(t, true)?;
        let mut args = vec![
            "variable",
            "set",
            t.name.as_str(),
            "--repo",
            repo.as_str(),
            "--masked",
        ];
        if let Some(e) = &t.environment {
            args.extend(["--scope", e.as_str()]);
        }
        run(&self.gate, &self.binary, &args, Some(secret))?;
        Ok(ProvisionReceipt {
            provider: self.name().into(),
            destination: repo,
            name: t.name.clone(),
            at: now(),
        })
    }

    fn verify_metadata(&self, t: &SecretTarget) -> Result<bool, ProviderError> {
        Ok(self.preflight(t)?.exists)
    }
}

/// OS credential store (macOS Keychain, Windows Credential Manager, Secret Service).
#[derive(Debug, Clone)]
pub struct KeychainProvider {
    pub gate: CapabilityGate,
    /// Scope for entries (e.g. a workspace fingerprint).
    pub scope: String,
}

impl KeychainProvider {
    fn entry(&self, t: &SecretTarget) -> Result<keyring::Entry, ProviderError> {
        keyring::Entry::new("configguard", &format!("{}/{}", self.scope, t.name))
            .map_err(|e| ProviderError::Keychain(e.to_string()))
    }
}

impl SecretProvider for KeychainProvider {
    fn name(&self) -> &'static str {
        "keychain"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            remote: false,
            readable: true,
            environments: false,
        }
    }

    fn preflight(&self, t: &SecretTarget) -> Result<PreflightResult, ProviderError> {
        check_target(t, false)?;
        self.gate.require(Capability::ReadSecretStore)?;
        Ok(PreflightResult {
            provider: self.name().into(),
            binary: None,
            host: None,
            destination: format!("configguard/{}/{}", self.scope, t.name),
            exists: self.entry(t)?.get_password().is_ok(),
        })
    }

    fn provision(
        &self,
        t: &SecretTarget,
        secret: &SecretValue,
    ) -> Result<ProvisionReceipt, ProviderError> {
        self.gate.require(Capability::WriteSecretStore)?;
        check_target(t, false)?;
        self.entry(t)?
            .set_password(secret.expose())
            .map_err(|e| ProviderError::Keychain(e.to_string()))?;
        Ok(ProvisionReceipt {
            provider: self.name().into(),
            destination: self.scope.clone(),
            name: t.name.clone(),
            at: now(),
        })
    }

    fn verify_metadata(&self, t: &SecretTarget) -> Result<bool, ProviderError> {
        Ok(self.preflight(t)?.exists)
    }
}

/// Owner-only local secret file (`KEY=value` lines) inside the workspace.
#[derive(Debug, Clone)]
pub struct LocalFileProvider {
    pub gate: CapabilityGate,
    pub root: PathBuf,
    /// Workspace-relative file.
    pub file: String,
}

impl SecretProvider for LocalFileProvider {
    fn name(&self) -> &'static str {
        "local"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            remote: false,
            readable: true,
            environments: false,
        }
    }

    fn preflight(&self, t: &SecretTarget) -> Result<PreflightResult, ProviderError> {
        check_target(t, false)?;
        let text = crate::fs::read_text(&self.gate, &self.root, &self.file)
            .map_err(|e| ProviderError::Io(e.to_string()))?
            .unwrap_or_default();
        let exists = text
            .lines()
            .any(|l| l.split_once('=').is_some_and(|(k, _)| k.trim() == t.name));
        Ok(PreflightResult {
            provider: self.name().into(),
            binary: None,
            host: None,
            destination: self.file.clone(),
            exists,
        })
    }

    fn provision(
        &self,
        t: &SecretTarget,
        secret: &SecretValue,
    ) -> Result<ProvisionReceipt, ProviderError> {
        check_target(t, false)?;
        let text = crate::fs::read_text(&self.gate, &self.root, &self.file)
            .map_err(|e| ProviderError::Io(e.to_string()))?
            .unwrap_or_default();
        let mut lines: Vec<String> = text
            .lines()
            .filter(|l| l.split_once('=').is_none_or(|(k, _)| k.trim() != t.name))
            .map(str::to_string)
            .collect();
        lines.push(format!("{}={}", t.name, secret.expose()));
        crate::fs::write_atomic(
            &self.gate,
            &self.root,
            &self.file,
            &(lines.join("\n") + "\n"),
            true,
        )
        .map_err(|e| ProviderError::Io(e.to_string()))?;
        Ok(ProvisionReceipt {
            provider: self.name().into(),
            destination: self.file.clone(),
            name: t.name.clone(),
            at: now(),
        })
    }

    fn verify_metadata(&self, t: &SecretTarget) -> Result<bool, ProviderError> {
        Ok(self.preflight(t)?.exists)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use configguard_domain::Profile;
    use std::os::unix::fs::PermissionsExt;

    /// A fake `gh` that records argv and stdin to a log file.
    fn fake_gh(dir: &Path, log: &Path) {
        let p = dir.join("gh");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"ARGV $*\" >> {log}\nif [ \"$1 $2\" = \"secret list\" ]; then echo '[{{\"name\":\"EXISTING\"}}]'; exit 0; fi\nif [ \"$1 $2\" = \"secret set\" ]; then printf 'STDIN ' >> {log}; cat >> {log}; echo >> {log}; fi\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn github_provider_uses_stdin_and_detects_collisions() {
        let bin = tempfile::tempdir().unwrap();
        let ws = tempfile::tempdir().unwrap();
        let log = bin.path().join("log");
        fake_gh(bin.path(), &log);
        let mut gate = CapabilityGate::for_profile(Profile::ApprovedApply);
        gate.grant(Capability::ExecuteLocalProcess);
        let gh =
            GithubProvider::new(gate.clone(), &bin.path().to_string_lossy(), ws.path()).unwrap();
        let t = SecretTarget {
            name: "DB_PASSWORD".into(),
            repository: Some("acme/app".into()),
            environment: Some("staging".into()),
        };
        let pre = gh.preflight(&t).unwrap();
        assert!(!pre.exists);
        assert_eq!(pre.destination, "acme/app (environment staging)");
        let collide = SecretTarget {
            name: "EXISTING".into(),
            ..t.clone()
        };
        assert!(gh.preflight(&collide).unwrap().exists);

        let secret = SecretValue::new("Zq81vN2pLx0RtYc7WmK4sEa9Ud6Hf3Gb");
        assert!(
            gh.provision(&t, &secret).is_err(),
            "WriteRemoteSecrets not granted"
        );
        gate.grant(Capability::WriteRemoteSecrets);
        let gh = GithubProvider {
            gate,
            binary: gh.binary,
        };
        let receipt = gh.provision(&t, &secret).unwrap();
        assert_eq!(receipt.name, "DB_PASSWORD");
        assert!(
            !serde_json::to_string(&receipt)
                .unwrap()
                .contains(secret.expose())
        );

        let rec = std::fs::read_to_string(&log).unwrap();
        let argv: Vec<&str> = rec.lines().filter(|l| l.starts_with("ARGV")).collect();
        assert!(
            argv.iter().all(|l| !l.contains(secret.expose())),
            "secret leaked into argv"
        );
        assert!(argv.contains(&"ARGV secret set DB_PASSWORD --repo acme/app --env staging"));
        assert!(rec.contains(&format!("STDIN {}", secret.expose())));
    }

    #[test]
    fn rejects_bad_targets() {
        assert!(!valid_secret_name("GITHUB_TOKEN"));
        assert!(!valid_secret_name("1BAD"));
        assert!(!valid_secret_name("A-B"));
        assert!(valid_secret_name("DB_PASSWORD"));
        assert!(valid_repository("acme/app"));
        assert!(valid_repository("group/sub/project"));
        assert!(!valid_repository("acme"));
        assert!(!valid_repository("acme/--upload-pack=x"));
        assert!(!valid_repository("acme/app name"));
    }

    #[test]
    fn local_file_provider() {
        let ws = tempfile::tempdir().unwrap();
        let p = LocalFileProvider {
            gate: CapabilityGate::for_profile(Profile::ApprovedApply),
            root: ws.path().into(),
            file: "secrets.env".into(),
        };
        let t = SecretTarget {
            name: "TOKEN".into(),
            repository: None,
            environment: None,
        };
        assert!(!p.verify_metadata(&t).unwrap());
        p.provision(&t, &SecretValue::new("abc")).unwrap();
        p.provision(&t, &SecretValue::new("def")).unwrap();
        assert!(p.verify_metadata(&t).unwrap());
        assert_eq!(
            std::fs::read_to_string(ws.path().join("secrets.env")).unwrap(),
            "TOKEN=def\n"
        );
    }
}
