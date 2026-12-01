//! Applying approved plans (CG-016, CG-017): integrity and approval checks,
//! apply-time revalidation, transactional writes with a journal, idempotent
//! re-runs, compensation on failure and rollback.

use std::collections::BTreeMap;
use std::path::Path;

use configguard_adapters::fs::{FsError, read_text, remove_file, write_atomic};
use configguard_domain::{Capability, CapabilityGate, SecretValue};
use configguard_remediation::generator::generate;
use configguard_remediation::plan::{ActionKind, Plan, sha256_hex};
use configguard_remediation::preview::{SecretBag, apply_edits};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::RunContext;

pub const STATE_DIR: &str = ".configguard";

#[derive(Debug, Error)]
pub enum ApplyError {
    #[error("plan integrity check failed (the plan file was modified or contains plaintext)")]
    Integrity,
    #[error("plan has not been approved")]
    NotApproved,
    #[error("`{0}` changed since the plan was created; re-run `configguard plan`")]
    Stale(String),
    #[error("plan actions have cyclic or missing dependencies")]
    Order,
    #[error(transparent)]
    Fs(#[from] FsError),
    #[error("{0}")]
    Edit(String),
    #[error("apply failed and was compensated: {0}")]
    Compensated(String),
    #[error("transaction `{0}` not found")]
    UnknownTransaction(String),
    #[error("cannot roll back `{file}`: it changed after the transaction")]
    RollbackConflict { file: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    InProgress,
    Completed,
    Compensated,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: String,
    /// Backup of the original content under `.configguard/backups/<tx>/`.
    pub backup: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub tx_id: String,
    pub plan_id: String,
    pub plan_integrity: String,
    pub status: TxStatus,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub changes: Vec<FileChange>,
    pub manual_steps: Vec<String>,
    /// Secrets awaiting `configguard secrets sync` (name → provider).
    pub pending_provisions: Vec<(String, String)>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ApplyOutcome {
    Applied(Journal),
    /// Same plan already applied and files unchanged since: nothing to do.
    AlreadyApplied(Journal),
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn journal_path(tx: &str) -> String {
    format!("{STATE_DIR}/journal/{tx}.json")
}

fn save_journal(gate: &CapabilityGate, root: &Path, j: &Journal) -> Result<(), ApplyError> {
    write_atomic(
        gate,
        root,
        &journal_path(&j.tx_id),
        &(serde_json::to_string_pretty(j).unwrap_or_default() + "\n"),
        true,
    )?;
    Ok(())
}

/// All transactions recorded in the workspace, newest first.
pub fn list_transactions(gate: &CapabilityGate, root: &Path) -> Vec<Journal> {
    if gate.require(Capability::ReadWorkspace).is_err() {
        return vec![];
    }
    let dir = root.join(STATE_DIR).join("journal");
    let mut out: Vec<Journal> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .filter_map(|t| serde_json::from_str(&t).ok())
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a: &Journal, b: &Journal| {
        b.started_at.cmp(&a.started_at).then(b.tx_id.cmp(&a.tx_id))
    });
    out
}

pub fn load_transaction(
    gate: &CapabilityGate,
    root: &Path,
    tx: &str,
) -> Result<Journal, ApplyError> {
    let text = read_text(gate, root, &journal_path(tx))?
        .ok_or_else(|| ApplyError::UnknownTransaction(tx.into()))?;
    serde_json::from_str(&text).map_err(|_| ApplyError::UnknownTransaction(tx.into()))
}

fn current_sha(
    gate: &CapabilityGate,
    root: &Path,
    rel: &str,
) -> Result<Option<String>, ApplyError> {
    Ok(read_text(gate, root, rel)?.map(|t| sha256_hex(t.as_bytes())))
}

/// Apply an approved plan. Requires a run context with `WriteWorkspace`.
pub fn apply(
    ctx: &RunContext,
    root: &Path,
    plan: &Plan,
    approved: bool,
) -> Result<ApplyOutcome, ApplyError> {
    let gate = &ctx.gate;
    if !plan.verify_integrity() {
        return Err(ApplyError::Integrity);
    }
    if plan.approval.required && !approved {
        return Err(ApplyError::NotApproved);
    }
    gate.require(Capability::WriteWorkspace)
        .map_err(|e| ApplyError::Fs(FsError::Capability(e)))?;

    // Idempotency: an identical completed transaction whose results are still in place.
    for j in list_transactions(gate, root) {
        if j.plan_id == plan.plan_id
            && j.plan_integrity == plan.integrity
            && j.status == TxStatus::Completed
        {
            let mut unchanged = true;
            for c in &j.changes {
                if current_sha(gate, root, &c.path)?.as_deref() != Some(c.after_sha256.as_str()) {
                    unchanged = false;
                }
            }
            if unchanged {
                return Ok(ApplyOutcome::AlreadyApplied(j));
            }
        }
    }

    // Apply-time revalidation (TOCTOU).
    let mut originals: BTreeMap<String, Option<String>> = BTreeMap::new();
    for fp in &plan.files {
        let text = read_text(gate, root, &fp.path)?;
        if text.as_ref().map(|t| sha256_hex(t.as_bytes())) != fp.sha256 {
            return Err(ApplyError::Stale(fp.path.clone()));
        }
        originals.insert(fp.path.clone(), text);
    }
    let order = plan.execution_order().ok_or(ApplyError::Order)?;

    let tx_id = format!(
        "tx-{}-{}",
        now(),
        &plan.plan_id.trim_start_matches("plan-")[..8.min(plan.plan_id.len().saturating_sub(5))]
    );
    let mut journal = Journal {
        tx_id: tx_id.clone(),
        plan_id: plan.plan_id.clone(),
        plan_integrity: plan.integrity.clone(),
        status: TxStatus::InProgress,
        started_at: now(),
        finished_at: None,
        changes: vec![],
        manual_steps: vec![],
        pending_provisions: vec![],
        error: None,
    };
    save_journal(gate, root, &journal)?;

    // Phase 1: compute everything in memory.
    let mut bag = SecretBag::default();
    let mut new_contents: BTreeMap<String, String> = BTreeMap::new();
    let mut pending: Vec<(String, String, SecretValue)> = vec![];
    for a in &order {
        match &a.kind {
            ActionKind::GenerateSecret {
                secret_ref,
                length,
                charset,
            } => {
                let v = generate(*length, *charset).map_err(|e| ApplyError::Edit(e.to_string()))?;
                ctx.redactor.register(&v);
                bag.0.insert(secret_ref.clone(), v);
            }
            ActionKind::CaptureSecret {
                secret_ref,
                file,
                start,
                end,
                expected_sha256,
            } => {
                let text = originals.get(file).cloned().flatten().unwrap_or_default();
                let Some(slice) = text.get(*start..*end) else {
                    return Err(ApplyError::Stale(file.clone()));
                };
                if sha256_hex(slice.as_bytes()) != *expected_sha256 {
                    return Err(ApplyError::Stale(file.clone()));
                }
                let v = SecretValue::new(slice);
                ctx.redactor.register(&v);
                bag.0.insert(secret_ref.clone(), v);
            }
            ActionKind::PatchFile { file, edits } => {
                let base = new_contents
                    .get(file)
                    .cloned()
                    .or_else(|| originals.get(file).cloned().flatten())
                    .unwrap_or_default();
                let out = apply_edits(file, &base, edits, &|r| bag.lookup(r))
                    .map_err(|e| ApplyError::Edit(e.to_string()))?;
                new_contents.insert(file.clone(), out);
            }
            ActionKind::EnsureGitignore { file, entry } => {
                let base = match new_contents.get(file) {
                    Some(t) => Some(t.clone()),
                    None => read_text(gate, root, file)?,
                };
                originals
                    .entry(file.clone())
                    .or_insert_with(|| base.clone());
                let base = base.unwrap_or_default();
                let bare = entry.trim_start_matches('/');
                let present = base.lines().map(str::trim).any(|l| {
                    l == entry
                        || l == bare
                        || (l == ".env" && bare.rsplit('/').next() == Some(".env"))
                });
                if !present {
                    let mut t = base.clone();
                    if !t.is_empty() && !t.ends_with('\n') {
                        t.push('\n');
                    }
                    t.push_str(entry);
                    t.push('\n');
                    new_contents.insert(file.clone(), t);
                }
            }
            ActionKind::ProvisionSecret {
                secret_ref,
                provider,
                name,
            } => {
                if let Some(v) = bag.0.get(secret_ref) {
                    pending.push((
                        name.clone(),
                        format!("{provider:?}").to_ascii_lowercase(),
                        v.clone(),
                    ));
                }
            }
            ActionKind::ManualStep { description } => {
                journal.manual_steps.push(description.clone())
            }
        }
    }
    // Pending provisions are kept in an owner-only file under .configguard/ until `secrets sync`.
    if !pending.is_empty() {
        let rel = format!("{STATE_DIR}/pending/{}.env", plan.plan_id);
        let mut text = String::from(
            "# Pending CI/CD secrets. Owner-only; removed by `configguard secrets sync`.\n",
        );
        for (name, provider, v) in &pending {
            text.push_str(&format!("{name}={}\n", v.expose()));
            journal
                .pending_provisions
                .push((name.clone(), provider.clone()));
        }
        new_contents.insert(rel.clone(), text);
        originals.entry(rel).or_insert(None);
    }
    // Keep tool state out of version control.
    let gi = new_contents
        .get(".gitignore")
        .cloned()
        .or_else(|| originals.get(".gitignore").cloned().flatten())
        .or(read_text(gate, root, ".gitignore")?);
    if !gi
        .as_deref()
        .unwrap_or("")
        .lines()
        .any(|l| l.trim().trim_matches('/') == STATE_DIR)
    {
        originals
            .entry(".gitignore".into())
            .or_insert_with(|| gi.clone());
        let mut t = gi.unwrap_or_default();
        if !t.is_empty() && !t.ends_with('\n') {
            t.push('\n');
        }
        t.push_str(&format!("/{STATE_DIR}/\n"));
        new_contents.insert(".gitignore".into(), t);
    }

    // Phase 2: back up and write, compensating on failure.
    let result = (|| -> Result<(), ApplyError> {
        for (path, content) in &new_contents {
            let before = originals.get(path).cloned().flatten();
            let backup = match &before {
                Some(text) => {
                    let b = format!("{STATE_DIR}/backups/{tx_id}/{path}");
                    write_atomic(gate, root, &b, text, true)?;
                    Some(b)
                }
                None => None,
            };
            let private = path.ends_with(".env")
                || path.contains("/.env")
                || path.starts_with(&format!("{STATE_DIR}/"));
            write_atomic(gate, root, path, content, private)?;
            journal.changes.push(FileChange {
                path: path.clone(),
                before_sha256: before.map(|b| sha256_hex(b.as_bytes())),
                after_sha256: sha256_hex(content.as_bytes()),
                backup,
            });
            save_journal(gate, root, &journal)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        for c in journal.changes.iter().rev() {
            let restored = match &c.backup {
                Some(b) => read_text(gate, root, b)
                    .ok()
                    .flatten()
                    .map(|t| write_atomic(gate, root, &c.path, &t, false)),
                None => Some(remove_file(gate, root, &c.path)),
            };
            if let Some(Err(err)) = restored {
                tracing::error!(file = %c.path, error = %err, "compensation failed");
            }
        }
        journal.status = TxStatus::Compensated;
        journal.error = Some(ctx.redactor.redact(&e.to_string()));
        journal.finished_at = Some(now());
        let _ = save_journal(gate, root, &journal);
        return Err(ApplyError::Compensated(e.to_string()));
    }
    journal.status = TxStatus::Completed;
    journal.finished_at = Some(now());
    save_journal(gate, root, &journal)?;
    Ok(ApplyOutcome::Applied(journal))
}

/// Roll back a completed transaction if every changed file is still as the transaction left it.
pub fn rollback(ctx: &RunContext, root: &Path, tx: &str) -> Result<Journal, ApplyError> {
    let gate = &ctx.gate;
    let mut j = load_transaction(gate, root, tx)?;
    for c in &j.changes {
        if current_sha(gate, root, &c.path)?.as_deref() != Some(c.after_sha256.as_str()) {
            return Err(ApplyError::RollbackConflict {
                file: c.path.clone(),
            });
        }
    }
    for c in j.changes.iter().rev() {
        match &c.backup {
            Some(b) => {
                let text =
                    read_text(gate, root, b)?.ok_or_else(|| ApplyError::RollbackConflict {
                        file: c.path.clone(),
                    })?;
                write_atomic(gate, root, &c.path, &text, false)?;
            }
            None => remove_file(gate, root, &c.path)?,
        }
    }
    j.status = TxStatus::RolledBack;
    j.finished_at = Some(now());
    save_journal(gate, root, &j)?;
    Ok(j)
}
