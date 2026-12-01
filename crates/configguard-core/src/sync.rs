//! `secrets sync`: provision plan secrets to a CI/CD provider or secret store.
//!
//! Sources: captured CI values waiting in `.configguard/pending/<plan>.env`
//! and, for non-local targets, values generated into the project `.env`.
//! Preflight checks every destination before anything is written; existing
//! remote secrets are only overwritten with explicit consent. Receipts (no
//! values) make partially failed syncs resumable.

use std::collections::BTreeMap;
use std::path::Path;

use configguard_adapters::fs::{read_text, remove_file, write_atomic};
use configguard_adapters::providers::{
    GithubProvider, GitlabProvider, KeychainProvider, LocalFileProvider, PreflightResult,
    ProviderError, ProvisionReceipt, SecretProvider, SecretTarget,
};
use configguard_domain::{Capability, SecretValue};
use configguard_parser::dotenv::parse_dotenv;
use configguard_remediation::plan::{ActionKind, Plan, Provider};
use thiserror::Error;

use crate::RunContext;
use crate::apply::STATE_DIR;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error(transparent)]
    Fs(#[from] configguard_adapters::fs::FsError),
    #[error("plan integrity check failed")]
    Integrity,
    #[error("nothing to sync: the plan has no provisionable secrets (was it applied?)")]
    Nothing,
    #[error("`{0}` already exists at the destination; pass --overwrite to replace it")]
    Collision(String),
    #[error("--offline forbids writing remote secrets")]
    Offline,
    #[error(
        "provisioning `{name}` failed after {done} secret(s) succeeded (re-run to resume): {source}"
    )]
    Partial {
        name: String,
        done: usize,
        source: ProviderError,
    },
}

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub provider: Provider,
    pub repository: Option<String>,
    pub environment: Option<String>,
    pub overwrite: bool,
    /// PATH used to resolve `gh` / `glab`.
    pub path_var: String,
}

pub struct PreparedSync {
    provider: Box<dyn SecretProvider>,
    values: BTreeMap<String, SecretValue>,
    pub items: Vec<(String, PreflightResult, bool)>,
    pub plan_id: String,
}

impl std::fmt::Debug for PreparedSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSync")
            .field("plan_id", &self.plan_id)
            .field("items", &self.items.len())
            .finish()
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct Receipts {
    pub receipts: Vec<ProvisionReceipt>,
}

fn receipts_path(plan_id: &str) -> String {
    format!("{STATE_DIR}/receipts/{plan_id}.json")
}

fn load_receipts(ctx: &RunContext, root: &Path, plan_id: &str) -> Receipts {
    read_text(&ctx.gate, root, &receipts_path(plan_id))
        .ok()
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn dotenv_values(ctx: &RunContext, root: &Path, file: &str) -> BTreeMap<String, SecretValue> {
    let Ok(Some(text)) = read_text(&ctx.gate, root, file) else {
        return BTreeMap::new();
    };
    parse_dotenv(file, &text)
        .0
        .vars
        .into_iter()
        .filter_map(|v| v.raw.map(|r| (v.name, r)))
        .collect()
}

/// Collect values and run preflight for every secret. Writes nothing.
pub fn prepare(
    ctx: &RunContext,
    root: &Path,
    plan: &Plan,
    opts: &SyncOptions,
) -> Result<PreparedSync, SyncError> {
    if !plan.verify_integrity() {
        return Err(SyncError::Integrity);
    }
    let remote = matches!(opts.provider, Provider::Github | Provider::Gitlab);
    if remote && ctx.gate.is_offline() {
        return Err(SyncError::Offline);
    }
    let mut values: BTreeMap<String, SecretValue> = BTreeMap::new();
    // Captured CI secrets.
    let pending = format!("{STATE_DIR}/pending/{}.env", plan.plan_id);
    let wanted: Vec<String> = plan
        .actions
        .iter()
        .filter_map(|a| match &a.kind {
            ActionKind::ProvisionSecret { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    for (k, v) in dotenv_values(ctx, root, &pending) {
        if wanted.contains(&k) {
            values.insert(k, v);
        }
    }
    // Generated secrets for non-local targets (CI needs the same values).
    if opts.provider != Provider::Local {
        for a in &plan.actions {
            if let ActionKind::GenerateSecret { secret_ref, .. } = &a.kind
                && let Some((file, name)) = secret_ref.rsplit_once('#')
                && let Some(v) = dotenv_values(ctx, root, file).remove(name)
                && !v.is_empty()
            {
                values.insert(name.to_string(), v);
            }
        }
    }
    if values.is_empty() {
        return Err(SyncError::Nothing);
    }
    for v in values.values() {
        ctx.redactor.register(v);
    }
    let provider: Box<dyn SecretProvider> = match opts.provider {
        Provider::Github => Box::new(GithubProvider::new(ctx.gate.clone(), &opts.path_var, root)?),
        Provider::Gitlab => Box::new(GitlabProvider::new(ctx.gate.clone(), &opts.path_var, root)?),
        Provider::Keychain => Box::new(KeychainProvider {
            gate: ctx.gate.clone(),
            scope: plan.workspace_fingerprint[..12].to_string(),
        }),
        Provider::Local => Box::new(LocalFileProvider {
            gate: ctx.gate.clone(),
            root: root.to_path_buf(),
            file: format!("{STATE_DIR}/secrets.env"),
        }),
    };
    let receipts = load_receipts(ctx, root, &plan.plan_id);
    let mut items = vec![];
    for name in values.keys() {
        let target = SecretTarget {
            name: name.clone(),
            repository: opts.repository.clone(),
            environment: opts.environment.clone(),
        };
        let pre = provider.preflight(&target)?;
        let ours = receipts.receipts.iter().any(|r| {
            r.name == *name
                && r.provider == pre.provider
                && r.destination == pre.destination.split(" (").next().unwrap_or_default()
        });
        if pre.exists && !ours && !opts.overwrite {
            return Err(SyncError::Collision(name.clone()));
        }
        items.push((name.clone(), pre, ours));
    }
    Ok(PreparedSync {
        provider,
        values,
        items,
        plan_id: plan.plan_id.clone(),
    })
}

/// Provision every prepared secret not already provisioned by this plan.
pub fn execute(
    ctx: &RunContext,
    root: &Path,
    prepared: PreparedSync,
    opts: &SyncOptions,
) -> Result<Vec<ProvisionReceipt>, SyncError> {
    ctx.gate
        .require(Capability::WriteWorkspace)
        .map_err(|e| SyncError::Fs(e.into()))?;
    let mut receipts = load_receipts(ctx, root, &prepared.plan_id);
    let mut done = vec![];
    for (name, _, already) in &prepared.items {
        if *already {
            continue;
        }
        let target = SecretTarget {
            name: name.clone(),
            repository: opts.repository.clone(),
            environment: opts.environment.clone(),
        };
        let Some(value) = prepared.values.get(name) else {
            continue;
        };
        match prepared.provider.provision(&target, value) {
            Ok(r) => {
                receipts.receipts.push(r.clone());
                write_atomic(
                    &ctx.gate,
                    root,
                    &receipts_path(&prepared.plan_id),
                    &serde_json::to_string_pretty(&receipts).unwrap_or_default(),
                    true,
                )?;
                done.push(r);
            }
            Err(e) => {
                return Err(SyncError::Partial {
                    name: name.clone(),
                    done: done.len(),
                    source: e,
                });
            }
        }
    }
    // Every pending value is provisioned: drop the local copy.
    remove_file(
        &ctx.gate,
        root,
        &format!("{STATE_DIR}/pending/{}.env", prepared.plan_id),
    )?;
    Ok(done)
}

/// Capabilities an explicit `secrets sync` invocation is authorized to use.
pub fn grant_sync_capabilities(ctx: &mut RunContext, provider: Provider) {
    ctx.gate.grant(Capability::ExecuteLocalProcess);
    match provider {
        Provider::Github | Provider::Gitlab => {
            ctx.gate.grant(Capability::WriteRemoteSecrets);
        }
        Provider::Keychain => {
            ctx.gate
                .grant(Capability::ReadSecretStore)
                .grant(Capability::WriteSecretStore);
        }
        Provider::Local => {}
    }
}
