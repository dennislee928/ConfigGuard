//! Remediation plan model. A plan never contains plaintext secrets
//! (`contains_plaintext` is always false); generated values are produced at
//! apply time. Plans are integrity-protected and bound to file hashes.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PLAN_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Local,
    Github,
    Gitlab,
    Keychain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub provider: Provider,
    pub repository: Option<String>,
    pub environment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFingerprint {
    pub path: String,
    /// SHA-256 of the file when the plan was created; `None` if the file does not exist yet.
    pub sha256: Option<String>,
}

/// Text that may embed a generated secret. Secrets are referenced by name and
/// substituted only at apply time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fragment {
    Text { text: String },
    Secret { secret_ref: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEdit {
    pub start: usize,
    pub end: usize,
    /// SHA-256 of the original text in `start..end`.
    pub expected_sha256: String,
    pub replacement: Vec<Fragment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Charset {
    /// `[A-Za-z0-9]`: safe in YAML, dotenv, URLs and shells without quoting.
    Alphanumeric,
    /// Hex digits (keys).
    Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionKind {
    /// Generate a new random secret at apply time.
    GenerateSecret {
        secret_ref: String,
        length: usize,
        charset: Charset,
    },
    /// Capture an existing literal (to relocate it) at apply time from `file` at `start..end`.
    CaptureSecret {
        secret_ref: String,
        file: String,
        start: usize,
        end: usize,
        expected_sha256: String,
    },
    /// Edit an existing file (or create it when it does not exist and all edits are insertions at 0).
    PatchFile {
        file: String,
        edits: Vec<PlannedEdit>,
    },
    /// Make sure `entry` is ignored by git in `file`.
    EnsureGitignore { file: String, entry: String },
    /// Upload a secret to a CI/CD provider (executed by `secrets sync`).
    ProvisionSecret {
        secret_ref: String,
        provider: Provider,
        name: String,
    },
    /// A step a human must perform (rotation in a live system, token reissue, ...).
    ManualStep { description: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub id: String,
    pub kind: ActionKind,
    /// Action ids that must complete first.
    pub depends_on: Vec<String>,
    /// Findings this action remediates.
    pub findings: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub version: String,
    pub plan_id: String,
    /// SHA-256 over all fingerprints.
    pub workspace_fingerprint: String,
    pub files: Vec<FileFingerprint>,
    pub target: Target,
    pub actions: Vec<Action>,
    pub verification: Vec<String>,
    pub approval: Approval,
    pub contains_plaintext: bool,
    /// Findings that could not be remediated automatically (with reason).
    pub unsupported: Vec<(String, String)>,
    /// SHA-256 of the canonical plan without this field.
    pub integrity: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Plan {
    fn canonical(&self) -> String {
        let mut copy = self.clone();
        copy.integrity = String::new();
        serde_json::to_string(&copy).unwrap_or_default()
    }

    pub fn seal(&mut self) {
        self.integrity = sha256_hex(self.canonical().as_bytes());
    }

    pub fn verify_integrity(&self) -> bool {
        !self.integrity.is_empty()
            && self.integrity == sha256_hex(self.canonical().as_bytes())
            && !self.contains_plaintext
    }

    /// Topological order of actions; `None` if dependencies are cyclic or dangling.
    pub fn execution_order(&self) -> Option<Vec<&Action>> {
        let mut done: Vec<&str> = vec![];
        let mut order = vec![];
        let mut remaining: Vec<&Action> = self.actions.iter().collect();
        while !remaining.is_empty() {
            let before = remaining.len();
            remaining.retain(|a| {
                if a.depends_on.iter().all(|d| done.contains(&d.as_str())) {
                    order.push(*a);
                    done.push(a.id.as_str());
                    false
                } else {
                    true
                }
            });
            if remaining.len() == before {
                return None;
            }
        }
        Some(order)
    }

    pub fn secret_refs(&self) -> Vec<&str> {
        self.actions
            .iter()
            .filter_map(|a| match &a.kind {
                ActionKind::GenerateSecret { secret_ref, .. }
                | ActionKind::CaptureSecret { secret_ref, .. } => Some(secret_ref.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default() + "\n"
    }

    pub fn from_json(s: &str) -> Result<Plan, serde_json::Error> {
        serde_json::from_str(s)
    }
}
