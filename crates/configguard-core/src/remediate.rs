//! Planning and previews on a loaded workspace.

use std::collections::BTreeMap;

use configguard_domain::Finding;
pub use configguard_remediation::plan::{Action, ActionKind, Plan, Provider, Target};
use configguard_remediation::preview::{PreviewError, redacted_diff};
use configguard_remediation::{PlanInput, build_plan};

use crate::Workspace;
use crate::logging::SharedRedactor;

/// Build a plan for `findings` (normally a subset of a scan of `ws`).
pub fn plan(ws: &Workspace, findings: &[Finding], target: Target) -> Plan {
    build_plan(
        PlanInput {
            files: &ws.files,
            parsed: &ws.parsed,
            projects: &ws.projects,
            contracts: &ws.contracts,
            findings,
        },
        target,
    )
}

/// Redacted unified diff of a plan against the workspace (files read via the loaded workspace).
pub fn diff(
    ws: &Workspace,
    plan: &Plan,
    redactor: &SharedRedactor,
) -> Result<String, PreviewError> {
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for a in &plan.actions {
        if let ActionKind::PatchFile { file, .. } = &a.kind
            && let Some(f) = ws.file(file)
        {
            files.insert(file.clone(), f.text.clone());
        }
    }
    let d = redacted_diff(plan, &files, &|t| redactor.redact(t))?;
    Ok(redactor.redact(&d))
}
