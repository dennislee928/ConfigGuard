//! Verification orchestration (CG-019): static, build, runtime and CI levels.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use configguard_adapters::docker::{Docker, find_values_in_image};
use configguard_adapters::fs::{read_text, write_atomic};
use configguard_adapters::layers::LayerLimits;
use configguard_adapters::providers::{GithubProvider, SecretProvider, SecretTarget};
use configguard_domain::{Capability, SecretValue};
use configguard_parser::dotenv::parse_dotenv;
use configguard_parser::resolver::join_relative;
use configguard_remediation::plan::{ActionKind, Fragment, Plan};
use configguard_verification::protocols::{AuthOutcome, Protocol};
use configguard_verification::runtime::{Endpoint, Expected, NetProber, Prober, runtime_checks};
use configguard_verification::static_checks::{StaticInput, static_checks};
use configguard_verification::{Check, CheckStatus, Level};

use crate::apply::{STATE_DIR, list_transactions};
use crate::{LoadOptions, RunContext, Workspace, scan};

pub use configguard_verification::{
    CheckStatus as VerifyStatus, Level as VerifyLevel, Verdict, VerificationReport,
};

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub levels: Vec<Level>,
    pub plan: Option<Plan>,
    /// Repository for the CI level (`owner/name`).
    pub repository: Option<String>,
    pub path_var: String,
}

const DEFAULT_REJECTS: &[&str] = &[
    "", "password", "admin", "postgres", "root", "changeme", "secret", "default", "redis",
];

/// Secret values managed by the plan, read from the dotenv files they were written to.
fn managed_values(ctx: &RunContext, root: &Path, plan: &Plan) -> BTreeMap<String, SecretValue> {
    let mut out = BTreeMap::new();
    for a in &plan.actions {
        if let ActionKind::GenerateSecret { secret_ref, .. }
        | ActionKind::CaptureSecret { secret_ref, .. } = &a.kind
            && let Some((file, name)) = secret_ref.rsplit_once('#')
            && let Ok(Some(text)) = read_text(&ctx.gate, root, file)
            && let Some(v) = parse_dotenv(file, &text)
                .0
                .get(name)
                .and_then(|a| a.raw.clone())
            && !v.is_empty()
        {
            ctx.redactor.register(&v);
            out.insert(name.to_string(), v);
        }
    }
    out
}

/// Pre-remediation literals replaced by the plan, recovered from the transaction backup.
fn original_values(
    ctx: &RunContext,
    root: &Path,
    plan: &Plan,
) -> BTreeMap<String, Vec<SecretValue>> {
    let mut out: BTreeMap<String, Vec<SecretValue>> = BTreeMap::new();
    let Some(tx) = list_transactions(&ctx.gate, root)
        .into_iter()
        .find(|j| j.plan_id == plan.plan_id)
    else {
        return out;
    };
    for a in &plan.actions {
        let ActionKind::PatchFile { file, edits } = &a.kind else {
            continue;
        };
        let Some(backup) = tx
            .changes
            .iter()
            .find(|c| &c.path == file)
            .and_then(|c| c.backup.clone())
        else {
            continue;
        };
        let Ok(Some(original)) = read_text(&ctx.gate, root, &backup) else {
            continue;
        };
        for e in edits {
            let text: String = e
                .replacement
                .iter()
                .filter_map(|f| {
                    if let Fragment::Text { text } = f {
                        Some(text.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            if let Some(var) = text.strip_prefix("${").and_then(|t| t.split(":?").next())
                && let Some(old) = original.get(e.start..e.end)
                && !old.is_empty()
            {
                let v = SecretValue::new(old);
                ctx.redactor.register(&v);
                out.entry(var.to_string()).or_default().push(v);
            }
        }
    }
    out
}

fn remediated_ids(plan: &Plan) -> Vec<String> {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for a in &plan.actions {
        if matches!(a.kind, ActionKind::PatchFile { .. }) {
            ids.extend(a.findings.iter().cloned());
        }
    }
    ids.into_iter().collect()
}

fn static_level(
    ctx: &RunContext,
    root: &Path,
    plan: Option<&Plan>,
    report: &mut VerificationReport,
) -> Result<Workspace, crate::WorkspaceError> {
    let (ws, scan) = scan(ctx, root, &LoadOptions::default())?;
    let dotenvs: BTreeSet<String> = plan
        .map(|p| {
            p.secret_refs()
                .iter()
                .filter_map(|r| r.rsplit_once('#').map(|(f, _)| f.to_string()))
                .filter(|f| f != "ci")
                // Files the plan puts in .gitignore must be ignored afterwards too.
                .chain(p.actions.iter().filter_map(|a| match &a.kind {
                    ActionKind::EnsureGitignore { entry, .. } => {
                        Some(entry.trim_start_matches('/').to_string())
                    }
                    _ => None,
                }))
                .collect()
        })
        .unwrap_or_default();
    let input = StaticInput {
        remediated: plan.map(remediated_ids).unwrap_or_default(),
        current: scan.findings.iter().map(|f| f.id.0.clone()).collect(),
        resolution_warnings: ws
            .projects
            .iter()
            .flat_map(|p| p.effective.warnings.iter().cloned())
            .collect(),
        managed_vars: plan.map(|p| {
            p.secret_refs()
                .iter()
                .filter_map(|r| r.rsplit_once('#'))
                .filter(|(file, _)| *file != "ci")
                .map(|(file, name)| {
                    let dir = Path::new(file)
                        .parent()
                        .map(|d| d.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default();
                    (dir, name.to_string())
                })
                .collect()
        }),
        dotenv_files: dotenvs
            .into_iter()
            .map(|d| {
                let ignored = ws
                    .files
                    .iter()
                    .find(|f| f.path == d)
                    .is_none_or(|f| f.ignored_by_vcs);
                (d, ignored)
            })
            .collect(),
    };
    for c in static_checks(&input) {
        report.push(c);
    }
    Ok(ws)
}

fn build_level(
    ctx: &RunContext,
    root: &Path,
    ws: &Workspace,
    values: &[SecretValue],
    path_var: &str,
    report: &mut VerificationReport,
) {
    let docker = match Docker::new(ctx.gate.clone(), path_var, root) {
        Ok(d) => d,
        Err(e) => {
            report.push(Check::new(
                "build",
                Level::Build,
                "Images build without embedded secrets",
                CheckStatus::Unknown,
                format!("docker unavailable: {e}"),
            ));
            return;
        }
    };
    let mut any = false;
    for p in &ws.projects {
        for svc in p.effective.services.values().filter(|s| s.active) {
            let Some(build) = &svc.build else { continue };
            any = true;
            let ctx_dir = join_relative(&svc.base_file, build.context.as_deref().unwrap_or("."));
            let df = build
                .dockerfile
                .clone()
                .unwrap_or_else(|| "Dockerfile".into());
            let context = root.join(&ctx_dir);
            let dockerfile = context.join(&df);
            let tag = format!(
                "configguard-verify/{}:{}",
                svc.name.to_ascii_lowercase(),
                std::process::id()
            );
            let id = format!("build:{}", svc.name);
            let title = format!("Image of `{}` contains no managed secret", svc.name);
            match docker.build(&context, &dockerfile, &tag) {
                Err(e) => report.push(Check::new(
                    &id,
                    Level::Build,
                    title,
                    CheckStatus::Fail,
                    ctx.redactor.redact(&format!("build failed: {e}")),
                )),
                Ok(_) => {
                    match find_values_in_image(&ctx.gate, &tag, values, &LayerLimits::default()) {
                        Ok(hits) if hits.is_empty() => report.push(Check::new(
                            &id,
                            Level::Build,
                            title,
                            CheckStatus::Pass,
                            format!(
                                "scanned all layers and config for {} value(s)",
                                values.len()
                            ),
                        )),
                        Ok(hits) => report.push(Check::new(
                            &id,
                            Level::Build,
                            title,
                            CheckStatus::Fail,
                            format!("secret value found in {}", hits.join(", ")),
                        )),
                        Err(e) => report.push(Check::new(
                            &id,
                            Level::Build,
                            title,
                            CheckStatus::Unknown,
                            e.to_string(),
                        )),
                    }
                    docker.remove_image(&tag);
                }
            }
        }
    }
    if !any {
        report.push(Check::new(
            "build",
            Level::Build,
            "Images build without embedded secrets",
            CheckStatus::Skipped,
            "no services with a build context",
        ));
    }
}

/// Retries sniffing while a freshly started service comes up.
struct PatientProber {
    inner: NetProber,
    deadline: Duration,
}

impl Prober for PatientProber {
    fn sniff(&self, addr: SocketAddr) -> Option<Protocol> {
        let start = Instant::now();
        loop {
            if let Some(p) = self.inner.sniff(addr) {
                // Give the server a moment after it starts answering.
                std::thread::sleep(Duration::from_millis(500));
                return Some(p);
            }
            if start.elapsed() > self.deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(750));
        }
    }

    fn auth(
        &self,
        protocol: Protocol,
        addr: SocketAddr,
        user: &str,
        password: Option<&SecretValue>,
    ) -> AuthOutcome {
        let start = Instant::now();
        loop {
            let r = self.inner.auth(protocol, addr, user, password);
            // PostgreSQL restarts once after initialization; retry transient failures.
            if !matches!(r, AuthOutcome::Unknown(_)) || start.elapsed() > Duration::from_secs(20) {
                return r;
            }
            std::thread::sleep(Duration::from_millis(750));
        }
    }
}

fn container_port(spec: &str) -> Option<u16> {
    let s = spec.split('/').next()?;
    s.rsplit(':').next()?.split('-').next()?.parse().ok()
}

fn runtime_level(
    ctx: &RunContext,
    root: &Path,
    ws: &Workspace,
    plan: Option<&Plan>,
    path_var: &str,
    report: &mut VerificationReport,
) {
    if let Err(e) = ctx.gate.require(Capability::ExecuteSandbox) {
        report.push(Check::new(
            "runtime",
            Level::Runtime,
            "Runtime authentication",
            CheckStatus::Skipped,
            format!("{e} (pass --sandbox)"),
        ));
        return;
    }
    let Some(plan) = plan else {
        report.push(Check::new(
            "runtime",
            Level::Runtime,
            "Runtime authentication",
            CheckStatus::Skipped,
            "no remediation plan",
        ));
        return;
    };
    let docker = match Docker::new(ctx.gate.clone(), path_var, root) {
        Ok(d) => d,
        Err(e) => {
            report.push(Check::new(
                "runtime",
                Level::Runtime,
                "Runtime authentication",
                CheckStatus::Unknown,
                format!("docker unavailable: {e}"),
            ));
            return;
        }
    };
    let values = managed_values(ctx, root, plan);
    let originals = original_values(ctx, root, plan);
    for p in &ws.projects {
        let services: Vec<_> = p
            .effective
            .services
            .values()
            .filter(|s| s.active && !s.ports.is_empty())
            .collect();
        let mut expected = vec![];
        for svc in &services {
            // Managed secrets consumed via environment or interpolated into the command line.
            let cmdline = svc
                .command
                .iter()
                .chain(svc.entrypoint.iter())
                .flatten()
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            let consumed: Vec<&String> = values
                .keys()
                .filter(|var| {
                    svc.environment.contains_key(*var)
                        || cmdline.contains(&format!("${{{var}"))
                        || cmdline.contains(&format!("${var}"))
                })
                .collect();
            for var in consumed {
                let Some(v) = values.get(var) else { continue };
                let user = svc
                    .environment
                    .iter()
                    .find(|(k, _)| k.ends_with("_USER") || k.ends_with("_USERNAME"))
                    .and_then(|(_, u)| u.value.as_ref().map(|x| x.expose().to_string()))
                    .unwrap_or_else(|| "postgres".into());
                let mut must_reject: Vec<SecretValue> = DEFAULT_REJECTS
                    .iter()
                    .map(|d| SecretValue::new(*d))
                    .collect();
                must_reject.extend(originals.get(var).cloned().unwrap_or_default());
                expected.push(Expected {
                    service: svc.name.clone(),
                    variable: var.clone(),
                    user,
                    password: v.clone(),
                    must_reject,
                });
            }
        }
        if expected.is_empty() {
            continue;
        }
        // Sandbox: isolated project, published ports bound to loopback with random host ports.
        let project = format!(
            "cgverify{}",
            &plan.plan_id.trim_start_matches("plan-")
                [..8.min(plan.plan_id.len().saturating_sub(5))]
        );
        let mut override_yaml = String::from("services:\n");
        for svc in &services {
            let ports: Vec<String> = svc
                .ports
                .iter()
                .filter_map(|s| container_port(s))
                .map(|c| format!("\"127.0.0.1::{c}\""))
                .collect();
            override_yaml.push_str(&format!(
                "  {}:\n    ports: !override [{}]\n",
                svc.name,
                ports.join(", ")
            ));
        }
        let override_rel = format!("{STATE_DIR}/verify/{project}.override.yaml");
        let mut writer = ctx.clone();
        writer.gate.grant(Capability::WriteWorkspace);
        if write_atomic(&writer.gate, root, &override_rel, &override_yaml, true).is_err() {
            report.push(Check::new(
                "runtime",
                Level::Runtime,
                "Runtime authentication",
                CheckStatus::Unknown,
                "could not write sandbox override",
            ));
            continue;
        }
        let mut files: Vec<PathBuf> = p.spec.compose_files.iter().map(|f| root.join(f)).collect();
        files.push(root.join(&override_rel));
        let names: Vec<String> = services.iter().map(|s| s.name.clone()).collect();
        let result = docker.compose_up(&project, root, &files, &names);
        if let Err(e) = result {
            report.push(Check::new(
                "runtime",
                Level::Runtime,
                "Sandbox starts with the remediated configuration",
                CheckStatus::Fail,
                ctx.redactor.redact(&e.to_string()),
            ));
            docker.compose_down(&project, root, &files);
            continue;
        }
        let mut endpoints = vec![];
        for svc in &services {
            for spec in &svc.ports {
                if let Some(c) = container_port(spec)
                    && let Some(addr) = docker.compose_port(&project, root, &files, &svc.name, c)
                    && let Ok(a) = addr.replace("0.0.0.0", "127.0.0.1").parse::<SocketAddr>()
                {
                    endpoints.push(Endpoint {
                        service: svc.name.clone(),
                        addr: a,
                    });
                }
            }
        }
        let prober = PatientProber {
            inner: NetProber,
            deadline: Duration::from_secs(60),
        };
        for c in runtime_checks(&prober, &endpoints, &expected) {
            report.push(c);
        }
        docker.compose_down(&project, root, &files);
    }
    if !report.checks.iter().any(|c| c.level == Level::Runtime) {
        report.push(Check::new(
            "runtime",
            Level::Runtime,
            "Runtime authentication",
            CheckStatus::Skipped,
            "no published services consume a managed secret",
        ));
    }
}

fn ci_level(
    ctx: &RunContext,
    root: &Path,
    ws: &Workspace,
    repo: Option<&str>,
    path_var: &str,
    report: &mut VerificationReport,
) {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for f in ws
        .files
        .iter()
        .filter(|f| f.kind == configguard_parser::FileKind::GithubWorkflow)
    {
        let mut rest = f.text.as_str();
        while let Some(i) = rest.find("secrets.") {
            let name: String = rest[i + 8..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && name != "GITHUB_TOKEN" {
                names.insert(name);
            }
            rest = &rest[i + 8..];
        }
    }
    let Some(repo) = repo else {
        report.push(Check::new(
            "ci",
            Level::Ci,
            "Referenced CI secrets exist",
            CheckStatus::Skipped,
            "no repository given (--repo)",
        ));
        return;
    };
    if names.is_empty() {
        report.push(Check::new(
            "ci",
            Level::Ci,
            "Referenced CI secrets exist",
            CheckStatus::Skipped,
            "no workflow secret references",
        ));
        return;
    }
    let provider = match GithubProvider::new(ctx.gate.clone(), path_var, root) {
        Ok(p) => p,
        Err(e) => {
            report.push(Check::new(
                "ci",
                Level::Ci,
                "Referenced CI secrets exist",
                CheckStatus::Unknown,
                e.to_string(),
            ));
            return;
        }
    };
    for n in names {
        let t = SecretTarget {
            name: n.clone(),
            repository: Some(repo.to_string()),
            environment: None,
        };
        let (status, detail) = match provider.verify_metadata(&t) {
            Ok(true) => (CheckStatus::Pass, format!("`{n}` exists in {repo}")),
            Ok(false) => (
                CheckStatus::Fail,
                format!("`{n}` is referenced but missing in {repo}"),
            ),
            Err(e) => (CheckStatus::Unknown, e.to_string()),
        };
        report.push(Check::new(
            &format!("ci:{n}"),
            Level::Ci,
            format!("CI secret `{n}` exists"),
            status,
            detail,
        ));
    }
}

/// Run the requested verification levels.
pub fn verify(
    ctx: &RunContext,
    root: &Path,
    opts: &VerifyOptions,
) -> Result<VerificationReport, crate::WorkspaceError> {
    let mut report = VerificationReport::default();
    let ws = static_level(ctx, root, opts.plan.as_ref(), &mut report)?;
    if !opts.levels.contains(&Level::Static) {
        report.checks.clear();
    }
    if opts.levels.contains(&Level::Build) {
        let values: Vec<SecretValue> = opts
            .plan
            .as_ref()
            .map(|p| managed_values(ctx, root, p).into_values().collect())
            .unwrap_or_default();
        build_level(ctx, root, &ws, &values, &opts.path_var, &mut report);
    }
    if opts.levels.contains(&Level::Runtime) {
        runtime_level(
            ctx,
            root,
            &ws,
            opts.plan.as_ref(),
            &opts.path_var,
            &mut report,
        );
    }
    if opts.levels.contains(&Level::Ci) {
        let repo = opts
            .repository
            .clone()
            .or_else(|| opts.plan.as_ref().and_then(|p| p.target.repository.clone()));
        ci_level(ctx, root, &ws, repo.as_deref(), &opts.path_var, &mut report);
    }
    for c in &mut report.checks {
        c.detail = ctx.redactor.redact(&c.detail);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_ports() {
        assert_eq!(container_port("5432:5432"), Some(5432));
        assert_eq!(container_port("127.0.0.1:6379:6379"), Some(6379));
        assert_eq!(container_port("8080"), Some(8080));
        assert_eq!(container_port("8000-8001:80/tcp"), Some(80));
    }
}
