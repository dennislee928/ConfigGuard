//! `configguard fix`: guided remediation (scan → plan → diff → approve → apply → verify).

use std::path::Path;

use anyhow::Result;

use super::Ctx;
use crate::cli::Cli;
use crate::exit_codes::Exit;

pub fn run(
    ctx: &Ctx,
    cli: &Cli,
    path: &Path,
    interactive: bool,
    yes: bool,
    finding: Option<&str>,
) -> Result<Exit> {
    super::remediate::run_fix(ctx, cli, path, interactive, yes, finding)
}
