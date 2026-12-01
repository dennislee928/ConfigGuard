//! Command dispatch. Commands contain no detection logic; they call the core engine.

use anyhow::Result;
use configguard_core::logging::SharedRedactor;

use crate::cli::{Cli, Command};
use crate::exit_codes::Exit;

/// Shared command context.
#[derive(Debug)]
pub struct Ctx {
    pub redactor: SharedRedactor,
    pub interactive: bool,
}

pub fn dispatch(cli: &Cli, ctx: &Ctx) -> Result<Exit> {
    let Some(command) = &cli.command else {
        return not_yet("ui (interactive findings browser)");
    };
    tracing::debug!(interactive = ctx.interactive, "dispatching command");
    match command {
        Command::Scan(_) => not_yet("scan"),
        Command::Report(_) => not_yet("report"),
        Command::Explain { .. } => not_yet("explain"),
        Command::Graph { .. } => not_yet("graph"),
        Command::Image(_) => not_yet("image"),
        Command::Plan(_) => not_yet("plan"),
        Command::Diff { .. } => not_yet("diff"),
        Command::Apply { .. } => not_yet("apply"),
        Command::Verify { .. } => not_yet("verify"),
        Command::Fix { .. } => not_yet("fix"),
        Command::Secrets(_) => not_yet("secrets"),
        Command::Rotate { .. } => not_yet("rotate"),
        Command::Rollback { .. } => not_yet("rollback"),
        Command::Transaction(_) => not_yet("transaction"),
        Command::Doctor => not_yet("doctor"),
        Command::Ui { .. } => not_yet("ui"),
        Command::Lsp => not_yet("lsp"),
    }
}

fn not_yet(name: &str) -> Result<Exit> {
    eprintln!("configguard {name}: not implemented yet");
    Ok(Exit::Usage)
}
