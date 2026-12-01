//! `configguard scan` / `configguard report`.

use std::io::IsTerminal;
use std::time::Duration;

use anyhow::{Context, Result};
use configguard_core::reporting::{json, sarif};
use configguard_core::{LoadOptions, ScanReport, Severity, scan};

use super::{Ctx, scan_context, write_output};
use crate::cli::{Cli, FailOn, OutputFormat, ScanArgs};
use crate::exit_codes::Exit;
use crate::terminal::report;
use crate::terminal::style::Palette;

pub fn threshold(f: FailOn) -> Option<Severity> {
    match f {
        FailOn::Info => Some(Severity::Info),
        FailOn::Low => Some(Severity::Low),
        FailOn::Medium => Some(Severity::Medium),
        FailOn::High => Some(Severity::High),
        FailOn::Critical => Some(Severity::Critical),
        FailOn::Never => None,
    }
}

pub fn palette(ctx: &Ctx, cli: &Cli) -> Palette {
    Palette {
        color: !cli.global.no_color
            && cli.global.output.is_none()
            && std::io::stdout().is_terminal()
            && ctx.interactive,
    }
}

pub fn load_options(cli: &Cli, args: &ScanArgs) -> LoadOptions {
    use configguard_core::intelligence::{IntelligenceMode, IntelligenceOptions};
    let auto = cli.global.intelligence == crate::cli::IntelligenceMode::Auto && !cli.global.offline;
    LoadOptions {
        exclude: args.exclude.clone(),
        no_ignore: args.no_ignore,
        intelligence: IntelligenceOptions {
            mode: if auto {
                IntelligenceMode::Auto
            } else {
                IntelligenceMode::Local
            },
            deep: cli.global.deep,
            allow_private_registry: false,
        },
        ..Default::default()
    }
}

pub fn run_scan(
    ctx: &Ctx,
    cli: &Cli,
    args: &ScanArgs,
) -> Result<(configguard_core::Workspace, ScanReport)> {
    let run = scan_context(ctx, cli);
    let spinner = (ctx.interactive && std::io::stderr().is_terminal()).then(|| {
        let pb = indicatif::ProgressBar::new_spinner();
        pb.set_message("Scanning configuration…");
        pb.enable_steady_tick(Duration::from_millis(80));
        pb
    });
    let result = scan(&run, &args.path, &load_options(cli, args))
        .with_context(|| format!("scanning {}", args.path.display()));
    if let Some(pb) = spinner {
        pb.finish_and_clear();
    }
    if let Ok((ws, _)) = &result {
        for w in &ws.warnings {
            eprintln!("warning: {}", ctx.redactor.redact(w));
        }
    }
    result
}

pub fn run(ctx: &Ctx, cli: &Cli, args: &ScanArgs, verbose_default: bool) -> Result<Exit> {
    let (_ws, report) = run_scan(ctx, cli, args)?;
    let text = match cli.global.format.unwrap_or(OutputFormat::Terminal) {
        OutputFormat::Json => json::render(&report, &ctx.redactor),
        OutputFormat::Sarif => sarif::render(&report, &ctx.redactor),
        OutputFormat::Terminal => {
            let p = palette(ctx, cli);
            ctx.redactor.redact_report(&report::render(
                &report,
                &p,
                verbose_default || cli.global.verbose > 0,
            ))
        }
    };
    write_output(cli, &text)?;
    Ok(match threshold(cli.global.fail_on) {
        Some(t) if report.exceeds(t) => Exit::Findings,
        _ => Exit::Clean,
    })
}
