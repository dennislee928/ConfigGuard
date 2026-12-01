//! Command dispatch. Commands contain no detection logic; they call the core engine.

use anyhow::Result;
use configguard_core::logging::SharedRedactor;

use crate::cli::{Cli, Command};

mod explain;
pub mod fix;
mod graph;
mod image;
pub mod remediate;
pub mod scan;
mod ui;
use crate::exit_codes::Exit;

/// Shared command context.
#[derive(Debug)]
pub struct Ctx {
    pub redactor: SharedRedactor,
    pub interactive: bool,
}

/// Build a read-only run context for scanning commands.
pub fn scan_context(ctx: &Ctx, cli: &Cli) -> configguard_core::RunContext {
    let mut run =
        configguard_core::RunContext::new(configguard_core::Profile::CliScan, ctx.redactor.clone());
    run.gate.set_offline(cli.global.offline);
    // --intelligence auto / --deep are the explicit authorization for image access.
    if cli.global.intelligence == crate::cli::IntelligenceMode::Auto {
        run.gate
            .grant(configguard_core::Capability::ReadImageMetadata);
        if cli.global.deep {
            run.gate
                .grant(configguard_core::Capability::DownloadImageLayers);
        }
    }
    run
}

pub fn dispatch(cli: &Cli, ctx: &Ctx) -> Result<Exit> {
    let Some(command) = &cli.command else {
        if ctx.interactive {
            return ui::run(ctx, cli, std::path::Path::new("."));
        }
        use clap::CommandFactory;
        Cli::command().print_help()?;
        return Ok(Exit::Usage);
    };
    tracing::debug!(interactive = ctx.interactive, "dispatching command");
    match command {
        Command::Scan(args) => scan::run(ctx, cli, args, false),
        Command::Report(args) => scan::run(ctx, cli, args, true),
        Command::Explain { id, path } => explain::run(ctx, cli, id, path),
        Command::Graph { path, dot, impact } => graph::run(ctx, cli, path, *dot, impact.as_deref()),
        Command::Image(cmd) => image::run(ctx, cli, cmd),
        Command::Plan(args) => remediate::run_plan(ctx, cli, args),
        Command::Diff { path, plan } => remediate::run_diff(ctx, cli, path, plan.as_ref()),
        Command::Apply { path, plan, yes } => {
            remediate::run_apply(ctx, cli, path, plan.as_ref(), *yes)
        }
        Command::Verify { path, level, plan } => {
            remediate::run_verify(ctx, cli, path, *level, plan.as_ref(), None)
        }
        Command::Fix {
            path,
            interactive,
            yes,
        } => fix::run(ctx, cli, path, *interactive, *yes, None),
        Command::Secrets(crate::cli::SecretsCommand::Reveal {
            name,
            path,
            plan,
            timeout,
        }) => remediate::run_reveal(ctx, cli, name, path, plan.as_ref(), *timeout),
        Command::Secrets(crate::cli::SecretsCommand::Sync {
            path,
            plan,
            provider,
            repo,
            environment,
            overwrite,
            yes,
        }) => remediate::run_sync(
            ctx,
            cli,
            path,
            plan.as_ref(),
            *provider,
            repo.clone(),
            environment.clone(),
            *overwrite,
            *yes,
        ),
        Command::Rotate { .. } => not_yet("rotate"),
        Command::Rollback { transaction, path } => {
            remediate::run_rollback(ctx, cli, transaction, path)
        }
        Command::Transaction(cmd) => remediate::run_transaction(ctx, cli, cmd),
        Command::Doctor => not_yet("doctor"),
        Command::Ui { path } => ui::run(ctx, cli, path),
        Command::Lsp { .. } => {
            // stdout carries the protocol: logs must stay on stderr (they do).
            configguard_lsp::serve_stdio()?;
            Ok(Exit::Clean)
        }
    }
}

/// Write command output to `--output` or stdout.
pub fn write_output(cli: &Cli, text: &str) -> Result<()> {
    match &cli.global.output {
        Some(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, text)?;
            eprintln!("Report written to {}", path.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn not_yet(name: &str) -> Result<Exit> {
    eprintln!("configguard {name}: not implemented yet");
    Ok(Exit::Usage)
}
