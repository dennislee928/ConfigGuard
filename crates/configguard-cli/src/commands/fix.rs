//! `configguard fix`: guided remediation (completed in the remediation phase).

use std::path::Path;

use anyhow::Result;

use super::Ctx;
use crate::cli::Cli;
use crate::exit_codes::Exit;

pub fn run(
    _ctx: &Ctx,
    _cli: &Cli,
    path: &Path,
    _interactive: bool,
    finding: Option<&str>,
) -> Result<Exit> {
    eprintln!(
        "configguard fix: remediation planning is not available yet (path: {}, finding: {}).",
        path.display(),
        finding.unwrap_or("all")
    );
    Ok(Exit::Usage)
}
