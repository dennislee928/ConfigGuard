//! `configguard ui` (and bare `configguard` on a TTY): interactive findings browser.

use std::path::Path;

use anyhow::Result;

use super::Ctx;
use super::scan::run_scan;
use crate::cli::{Cli, ScanArgs};
use crate::exit_codes::Exit;
use crate::terminal::ui::{Action, App, run as run_ui};

pub fn run(ctx: &Ctx, cli: &Cli, path: &Path) -> Result<Exit> {
    if !ctx.interactive {
        eprintln!("configguard ui needs an interactive terminal; use `configguard scan` in CI.");
        return Ok(Exit::Usage);
    }
    let args = ScanArgs {
        path: path.to_path_buf(),
        exclude: vec![],
        no_ignore: false,
    };
    let (ws, report) = run_scan(ctx, cli, &args)?;
    let sources = ws
        .files
        .iter()
        .map(|f| (f.path.clone(), f.text.clone()))
        .collect();
    let mut app = App::new(&report, sources, ctx.redactor.clone());
    let action = ratatui::run(|terminal| run_ui(terminal, &mut app))?;
    if let Action::Fix(id) = action {
        return super::fix::run(ctx, cli, path, true, false, Some(&id));
    }
    Ok(if report.findings.is_empty() {
        Exit::Clean
    } else {
        Exit::Findings
    })
}
