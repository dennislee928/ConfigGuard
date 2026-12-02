//! `plan`, `diff`, `apply`, `fix`, `rollback`, `transaction`, `secrets reveal`.

use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use configguard_core::apply::{
    ApplyOutcome, Journal, apply, list_transactions, load_transaction, rollback,
};
use configguard_core::remediate::{ActionKind, Plan, Provider, Target, diff, plan as build_plan};
use configguard_core::{
    Capability, Finding, LoadOptions, Profile, RemediationEligibility, RunContext, Severity,
    Workspace,
};

use super::scan::{palette, run_scan};
use super::{Ctx, write_output};
use crate::cli::{Cli, PlanArgs, PlanTarget, ScanArgs, TransactionCommand};
use crate::exit_codes::Exit;
use crate::terminal::style::Palette;

pub fn plan_path(root: &Path, plan: Option<&PathBuf>) -> PathBuf {
    match plan {
        Some(p) if p.is_absolute() => p.clone(),
        Some(p) => root.join(p),
        None => root.join(".configguard/plan.json"),
    }
}

fn target(t: PlanTarget, repo: Option<String>, env: Option<String>) -> Target {
    let provider = match t {
        PlanTarget::Local => Provider::Local,
        PlanTarget::Github => Provider::Github,
        PlanTarget::Gitlab => Provider::Gitlab,
        PlanTarget::Keychain => Provider::Keychain,
    };
    Target {
        provider,
        repository: repo,
        environment: env,
    }
}

/// Findings worth planning for by default.
pub fn eligible(f: &Finding) -> bool {
    f.severity >= Severity::Low && f.remediation != RemediationEligibility::NotApplicable
}

fn load_plan(path: &Path) -> Result<Plan> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading plan {}", path.display()))?;
    Plan::from_json(&text).with_context(|| format!("parsing plan {}", path.display()))
}

fn write_plan(cli: &Cli, root: &Path, out: &Path, p: &Plan) -> Result<PathBuf> {
    let path = if out.is_absolute() {
        out.to_path_buf()
    } else {
        root.join(out)
    };
    if cli.global.dry_run {
        return Ok(path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, p.to_json())?;
    Ok(path)
}

pub fn summarize(p: &Plan, pal: &Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} ({} actions, target: {:?})",
        pal.bold("Plan"),
        p.plan_id,
        p.actions.len(),
        p.target.provider
    );
    for a in p.execution_order().unwrap_or_default() {
        let tag = match &a.kind {
            ActionKind::GenerateSecret { .. } => "generate",
            ActionKind::CaptureSecret { .. } => "relocate",
            ActionKind::PatchFile { .. } => "patch",
            ActionKind::EnsureGitignore { .. } => "gitignore",
            ActionKind::ProvisionSecret { .. } => "provision",
            ActionKind::ManualStep { .. } => "manual",
        };
        let _ = writeln!(out, "  {} {}", pal.dim(&format!("[{tag:>9}]")), a.summary);
    }
    let manual = manual_step_count(p);
    let automated = automated_action_count(p);
    if manual > 0 {
        let _ = writeln!(
            out,
            "{}",
            pal.dim(&format!(
                "{automated} automatic action(s); {manual} manual step(s) that ConfigGuard will not change for you."
            ))
        );
    }
    out
}

fn manual_step_count(p: &Plan) -> usize {
    p.actions
        .iter()
        .filter(|a| matches!(a.kind, ActionKind::ManualStep { .. }))
        .count()
}

/// Actions that change something when applied (everything but manual steps).
fn automated_action_count(p: &Plan) -> usize {
    p.actions.len() - manual_step_count(p)
}

/// Render verification checks the same way for `fix` and `verify`.
fn render_checks(report: &configguard_core::verify::VerificationReport, pal: &Palette) -> String {
    use configguard_core::verify::VerifyStatus;
    let mut out = String::new();
    for c in &report.checks {
        let mark = match c.status {
            VerifyStatus::Pass => pal.ok("PASS"),
            VerifyStatus::Fail => pal.bold("FAIL"),
            VerifyStatus::Unknown => pal.dim("UNKNOWN"),
            VerifyStatus::Skipped => pal.dim("SKIP"),
        };
        let _ = writeln!(
            out,
            "{mark:<8} {:<8} {} — {}",
            format!("{:?}", c.level).to_lowercase(),
            c.title,
            c.detail
        );
    }
    out
}

fn select(report_findings: &[Finding], ids: &[String]) -> Vec<Finding> {
    report_findings
        .iter()
        .filter(|f| {
            if ids.is_empty() {
                eligible(f)
            } else {
                ids.iter().any(|i| f.id.0 == *i || f.rule_id.as_str() == i)
            }
        })
        .cloned()
        .collect()
}

pub fn run_plan(ctx: &Ctx, cli: &Cli, args: &PlanArgs) -> Result<Exit> {
    let scan_args = ScanArgs {
        path: args.path.clone(),
        exclude: vec![],
        no_ignore: false,
    };
    let (ws, report) = run_scan(ctx, cli, &scan_args)?;
    let findings = select(&report.findings, &args.findings);
    if findings.is_empty() {
        eprintln!("Nothing to plan: no eligible findings.");
        return Ok(Exit::Clean);
    }
    let p = build_plan(
        &ws,
        &findings,
        target(args.target, args.repo.clone(), args.environment.clone()),
    );
    let path = write_plan(cli, &ws.root, &args.out, &p)?;
    let pal = palette(ctx, cli);
    let mut text = summarize(&p, &pal);
    let _ = writeln!(
        text,
        "\nPlan written to {} (contains no secret values).",
        path.display()
    );
    let _ = writeln!(
        text,
        "Preview: configguard diff {}    Apply: configguard apply {}",
        args.path.display(),
        args.path.display()
    );
    write_output(cli, &ctx.redactor.redact_report(&text))?;
    Ok(Exit::Clean)
}

pub fn run_diff(ctx: &Ctx, cli: &Cli, path: &Path, plan: Option<&PathBuf>) -> Result<Exit> {
    let (ws, _) = run_scan(
        ctx,
        cli,
        &ScanArgs {
            path: path.to_path_buf(),
            exclude: vec![],
            no_ignore: false,
        },
    )?;
    let p = load_plan(&plan_path(&ws.root, plan))?;
    let d = diff(&ws, &p, &ctx.redactor).map_err(|e| anyhow::anyhow!("{e}"))?;
    write_output(cli, &d)?;
    Ok(Exit::Clean)
}

fn confirm(question: &str) -> Result<bool> {
    Ok(inquire::Confirm::new(question)
        .with_default(false)
        .prompt()?)
}

fn apply_context(ctx: &Ctx, cli: &Cli) -> RunContext {
    let mut run = RunContext::new(Profile::ApprovedApply, ctx.redactor.clone());
    run.gate.set_offline(cli.global.offline);
    run
}

fn report_journal(j: &Journal, already: bool, pal: &Palette) -> String {
    let mut out = String::new();
    if already {
        let _ = writeln!(
            out,
            "{} plan {} was already applied in {} — nothing to do.",
            pal.ok("✔"),
            j.plan_id,
            j.tx_id
        );
        return out;
    }
    let _ = writeln!(
        out,
        "{} applied {} in transaction {}",
        pal.ok("✔"),
        j.plan_id,
        j.tx_id
    );
    for c in &j.changes {
        let _ = writeln!(out, "  {} {}", pal.dim("changed"), c.path);
    }
    if !j.pending_provisions.is_empty() {
        let names: Vec<String> = j
            .pending_provisions
            .iter()
            .map(|(n, p)| format!("{n} → {p}"))
            .collect();
        let _ = writeln!(
            out,
            "  {} {} (run `configguard secrets sync`)",
            pal.dim("pending"),
            names.join(", ")
        );
    }
    for m in &j.manual_steps {
        let _ = writeln!(out, "  {} {m}", pal.bold("manual:"));
    }
    let _ = writeln!(out, "Roll back with: configguard rollback {}", j.tx_id);
    out
}

pub fn run_apply(
    ctx: &Ctx,
    cli: &Cli,
    path: &Path,
    plan: Option<&PathBuf>,
    yes: bool,
) -> Result<Exit> {
    let root = path
        .canonicalize()
        .with_context(|| format!("{} not found", path.display()))?;
    let p = load_plan(&plan_path(&root, plan))?;
    let pal = palette(ctx, cli);
    eprint!("{}", summarize(&p, &pal));
    if cli.global.dry_run {
        eprintln!("--dry-run: nothing applied.");
        return Ok(Exit::Clean);
    }
    let approved = if yes {
        true
    } else if ctx.interactive {
        confirm("Apply this plan to the workspace?")?
    } else {
        bail!("refusing to apply without approval: pass --yes (non-interactive mode)");
    };
    if !approved {
        eprintln!("Not applied.");
        return Ok(Exit::Clean);
    }
    let run = apply_context(ctx, cli);
    match apply(&run, &root, &p, approved) {
        Ok(ApplyOutcome::Applied(j)) => write_output(cli, &report_journal(&j, false, &pal))?,
        Ok(ApplyOutcome::AlreadyApplied(j)) => write_output(cli, &report_journal(&j, true, &pal))?,
        Err(e) => {
            eprintln!("error: {}", ctx.redactor.redact(&e.to_string()));
            return Ok(Exit::Denied);
        }
    }
    Ok(Exit::Clean)
}

pub fn run_fix(
    ctx: &Ctx,
    cli: &Cli,
    path: &Path,
    interactive: bool,
    yes: bool,
    only: Option<&str>,
) -> Result<Exit> {
    let (ws, report) = run_scan(
        ctx,
        cli,
        &ScanArgs {
            path: path.to_path_buf(),
            exclude: vec![],
            no_ignore: false,
        },
    )?;
    let pal = palette(ctx, cli);
    let mut candidates: Vec<Finding> = report
        .findings
        .iter()
        .filter(|f| eligible(f))
        .cloned()
        .collect();
    if let Some(id) = only {
        candidates.retain(|f| f.id.0 == id);
    }
    if candidates.is_empty() {
        println!("{}", pal.ok("✔ Nothing to fix."));
        return Ok(Exit::Clean);
    }
    let interactive = interactive && ctx.interactive;
    let selected: Vec<Finding> = if interactive && only.is_none() {
        let labels: Vec<String> = candidates
            .iter()
            .map(|f| {
                format!(
                    "{:<8} {} {}:{} {} — {}",
                    f.severity.as_str().to_uppercase(),
                    f.rule_id,
                    f.span.file,
                    f.span.line,
                    f.subject,
                    f.title
                )
            })
            .collect();
        let defaults: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(|(_, f)| f.remediation == RemediationEligibility::AutoFix)
            .map(|(i, _)| i)
            .collect();
        let picked = inquire::MultiSelect::new("Select findings to remediate:", labels.clone())
            .with_default(&defaults)
            .with_page_size(15)
            .prompt()?;
        candidates
            .into_iter()
            .zip(labels)
            .filter(|(_, l)| picked.contains(l))
            .map(|(f, _)| f)
            .collect()
    } else {
        candidates
    };
    if selected.is_empty() {
        println!("Nothing selected.");
        return Ok(Exit::Clean);
    }
    let p = build_plan(
        &ws,
        &selected,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );
    if automated_action_count(&p) == 0 {
        // Nothing to apply: do not open a transaction, do not claim a
        // verification, and do not overwrite the last real plan (which
        // `configguard verify` reads).
        println!("{}", summarize(&p, &pal));
        println!(
            "Nothing can be fixed automatically for the selected finding(s); no files were changed. \
             Work through the manual steps above, then run `configguard scan`."
        );
        return Ok(Exit::Clean);
    }
    let plan_file = write_plan(cli, &ws.root, Path::new(".configguard/plan.json"), &p)?;
    let d = diff(&ws, &p, &ctx.redactor).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("{}", summarize(&p, &pal));
    println!("{d}");
    if cli.global.dry_run {
        println!(
            "--dry-run: plan written to {}; nothing applied.",
            plan_file.display()
        );
        return Ok(Exit::Clean);
    }
    let approved = if yes {
        true
    } else if interactive || (only.is_some() && ctx.interactive) {
        confirm("Apply these changes?")?
    } else {
        println!(
            "Plan written to {}. Re-run with --yes or `configguard apply --yes` to apply.",
            plan_file.display()
        );
        return Ok(Exit::Clean);
    };
    if !approved {
        println!("Not applied. The plan is saved at {}.", plan_file.display());
        return Ok(Exit::Clean);
    }
    let run = apply_context(ctx, cli);
    let journal = match apply(&run, &ws.root, &p, true) {
        Ok(ApplyOutcome::Applied(j)) | Ok(ApplyOutcome::AlreadyApplied(j)) => j,
        Err(e) => {
            eprintln!("error: {}", ctx.redactor.redact(&e.to_string()));
            return Ok(Exit::Denied);
        }
    };
    print!("{}", report_journal(&journal, false, &pal));
    // Verify (static) with exactly the checks `configguard verify --level
    // static` runs, so the two commands can never disagree.
    use configguard_core::verify::{Verdict, VerifyLevel, VerifyOptions, verify};
    let verify_ctx = RunContext::new(Profile::CliScan, ctx.redactor.clone());
    let report = verify(
        &verify_ctx,
        &ws.root,
        &VerifyOptions {
            levels: vec![VerifyLevel::Static],
            plan: Some(p.clone()),
            repository: None,
            path_var: std::env::var("PATH").unwrap_or_default(),
        },
    )?;
    print!("{}", render_checks(&report, &pal));
    match report.verdict() {
        Verdict::Verified => {
            println!(
                "{} static verification passed: remediated findings no longer reported.",
                pal.ok("✔")
            );
            println!("{}", pal.dim("Reveal a generated value with `configguard secrets reveal <NAME>` (interactive terminal only)."));
            Ok(Exit::Clean)
        }
        Verdict::Failed => {
            println!(
                "{} static verification failed (see FAIL above). Undo with `configguard rollback {}`.",
                pal.bold("✘"),
                journal.tx_id
            );
            Ok(Exit::Findings)
        }
        Verdict::Inconclusive => Ok(Exit::Inconclusive),
    }
}

pub fn run_rollback(ctx: &Ctx, cli: &Cli, tx: &str, path: &Path) -> Result<Exit> {
    let root = path.canonicalize()?;
    let run = apply_context(ctx, cli);
    match rollback(&run, &root, tx) {
        Ok(j) => {
            println!(
                "Rolled back {} ({} file(s) restored).",
                j.tx_id,
                j.changes.len()
            );
            Ok(Exit::Clean)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Ok(Exit::Denied)
        }
    }
}

pub fn run_transaction(ctx: &Ctx, cli: &Cli, cmd: &TransactionCommand) -> Result<Exit> {
    let run = RunContext::new(Profile::CliScan, ctx.redactor.clone());
    match cmd {
        TransactionCommand::List { path } => {
            let root = path.canonicalize()?;
            let list = list_transactions(&run.gate, &root);
            if list.is_empty() {
                println!("No transactions.");
            }
            for j in list {
                println!(
                    "{}  {:?}  {}  {} file(s)",
                    j.tx_id,
                    j.status,
                    j.plan_id,
                    j.changes.len()
                );
            }
        }
        TransactionCommand::Status { id, path } => {
            let root = path.canonicalize()?;
            let j = load_transaction(&run.gate, &root, id)?;
            write_output(cli, &(serde_json::to_string_pretty(&j)? + "\n"))?;
        }
    }
    Ok(Exit::Clean)
}

/// Reveal a secret written by a plan: interactive terminal only, explicit
/// confirmation, printed once and cleared after `timeout` seconds.
pub fn run_reveal(
    ctx: &Ctx,
    cli: &Cli,
    name: &str,
    path: &Path,
    plan: Option<&PathBuf>,
    timeout: u64,
) -> Result<Exit> {
    if !ctx.interactive || cli.global.non_interactive || !std::io::stdout().is_terminal() {
        eprintln!(
            "secrets reveal requires an interactive terminal; it is disabled in CI/non-interactive mode."
        );
        return Ok(Exit::Denied);
    }
    let root = path.canonicalize()?;
    let mut run = RunContext::new(Profile::CliScan, ctx.redactor.clone());
    run.gate.grant(Capability::RevealSecret);
    let p = load_plan(&plan_path(&root, plan))?;
    let Some(secret_ref) = p
        .secret_refs()
        .into_iter()
        .find(|r| r.rsplit('#').next() == Some(name))
        .map(str::to_string)
    else {
        eprintln!("`{name}` is not managed by plan {}", p.plan_id);
        return Ok(Exit::Usage);
    };
    let ws = Workspace::load(&run, &root, &LoadOptions::default())?;
    let (file, var) = secret_ref.rsplit_once('#').unwrap_or(("", name));
    let value = ws
        .parsed
        .iter()
        .find(|pf| pf.file == file)
        .and_then(|pf| pf.dotenv.as_ref())
        .and_then(|d| d.get(var))
        .and_then(|a| a.raw.clone());
    let Some(value) = value else {
        eprintln!("`{name}` has no value in {file} (was the plan applied?)");
        return Ok(Exit::Usage);
    };
    run.gate.require(Capability::RevealSecret)?;
    if !confirm(&format!(
        "Show the plaintext value of `{name}` on screen for {timeout}s?"
    ))? {
        return Ok(Exit::Clean);
    }
    // Written directly to the terminal; never logged or redirected.
    let mut out = std::io::stdout();
    write!(
        out,
        "{name} = \x1b[7m{}\x1b[0m   (clears in {timeout}s; press Ctrl-C to clear now)",
        value.expose()
    )?;
    out.flush()?;
    std::thread::sleep(std::time::Duration::from_secs(timeout));
    write!(out, "\r\x1b[2K{name} = [cleared]\n")?;
    out.flush()?;
    Ok(Exit::Clean)
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync(
    ctx: &Ctx,
    cli: &Cli,
    path: &Path,
    plan: Option<&PathBuf>,
    provider: Option<PlanTarget>,
    repo: Option<String>,
    environment: Option<String>,
    overwrite: bool,
    yes: bool,
) -> Result<Exit> {
    use configguard_core::sync::{SyncOptions, execute, grant_sync_capabilities, prepare};
    let root = path.canonicalize()?;
    let p = load_plan(&plan_path(&root, plan))?;
    let provider = provider
        .map(|t| target(t, None, None).provider)
        .unwrap_or(p.target.provider);
    let opts = SyncOptions {
        provider,
        repository: repo.or_else(|| p.target.repository.clone()),
        environment: environment.or_else(|| p.target.environment.clone()),
        overwrite,
        path_var: std::env::var("PATH").unwrap_or_default(),
    };
    let mut run = apply_context(ctx, cli);
    grant_sync_capabilities(&mut run, provider);
    let prepared = match prepare(&run, &root, &p, &opts) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("error: {}", ctx.redactor.redact(&e.to_string()));
            return Ok(Exit::Denied);
        }
    };
    let pal = palette(ctx, cli);
    eprintln!("{}", pal.bold("Secrets to provision"));
    for (name, pre, already) in &prepared.items {
        let state = if *already {
            "already provisioned by this plan"
        } else if pre.exists {
            "EXISTS — will be overwritten"
        } else {
            "new"
        };
        eprintln!("  {name:<28} → {} [{}]", pre.destination, state);
    }
    if let Some((_, pre, _)) = prepared.items.first() {
        if let Some(b) = &pre.binary {
            eprintln!("  {} {}", pal.dim("using"), b.display());
        }
        if let Some(h) = &pre.host {
            eprintln!("  {} {h}", pal.dim("host"));
        }
    }
    if cli.global.dry_run {
        eprintln!("--dry-run: nothing provisioned.");
        return Ok(Exit::Clean);
    }
    let approved = if yes {
        true
    } else if ctx.interactive {
        confirm("Provision these secrets to the destination above?")?
    } else {
        bail!("refusing to write remote secrets without approval: pass --yes");
    };
    if !approved {
        return Ok(Exit::Clean);
    }
    match execute(&run, &root, prepared, &opts) {
        Ok(receipts) => {
            println!("{} provisioned {} secret(s).", pal.ok("✔"), receipts.len());
            Ok(Exit::Clean)
        }
        Err(e) => {
            eprintln!("error: {}", ctx.redactor.redact(&e.to_string()));
            Ok(Exit::Denied)
        }
    }
}

pub fn run_verify(
    ctx: &Ctx,
    cli: &Cli,
    path: &Path,
    level: crate::cli::VerifyLevel,
    plan: Option<&PathBuf>,
    repo: Option<String>,
) -> Result<Exit> {
    use configguard_core::verify::{Verdict, VerifyLevel, VerifyOptions, verify};
    let root = path.canonicalize()?;
    let plan_file = plan_path(&root, plan);
    let p = if plan_file.exists() {
        Some(load_plan(&plan_file)?)
    } else {
        None
    };
    let mut levels = vec![VerifyLevel::Static];
    match level {
        crate::cli::VerifyLevel::Static => {}
        crate::cli::VerifyLevel::Build => levels.push(VerifyLevel::Build),
        crate::cli::VerifyLevel::Runtime => levels.push(VerifyLevel::Runtime),
        crate::cli::VerifyLevel::Ci => levels.push(VerifyLevel::Ci),
    }
    let mut run = RunContext::new(Profile::CliScan, ctx.redactor.clone());
    run.gate.set_offline(cli.global.offline);
    if levels.iter().any(|l| {
        matches!(
            l,
            VerifyLevel::Build | VerifyLevel::Runtime | VerifyLevel::Ci
        )
    }) {
        run.gate.grant(Capability::ExecuteLocalProcess);
    }
    if levels.contains(&VerifyLevel::Build) {
        run.gate
            .grant(Capability::ReadImageMetadata)
            .grant(Capability::DownloadImageLayers);
    }
    if cli.global.sandbox {
        run.gate.grant(Capability::ExecuteSandbox);
    }
    let opts = VerifyOptions {
        levels,
        plan: p,
        repository: repo,
        path_var: std::env::var("PATH").unwrap_or_default(),
    };
    let report = verify(&run, &root, &opts)?;
    let pal = palette(ctx, cli);
    if cli.global.format == Some(crate::cli::OutputFormat::Json) {
        write_output(cli, &(serde_json::to_string_pretty(&report.checks)? + "\n"))?;
    } else {
        let mut out = render_checks(&report, &pal);
        let verdict = report.verdict();
        let _ = writeln!(out, "\nVerdict: {verdict:?}");
        write_output(cli, &out)?;
    }
    Ok(match report.verdict() {
        Verdict::Verified => Exit::Clean,
        Verdict::Failed => Exit::Findings,
        Verdict::Inconclusive => Exit::Inconclusive,
    })
}
