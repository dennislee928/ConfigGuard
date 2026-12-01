//! `configguard` command line entry point.

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;
use configguard_core::logging::{self, SharedRedactor};

mod cli;
mod commands;
mod exit_codes;
mod terminal;

use cli::Cli;
use exit_codes::Exit;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let redactor = SharedRedactor::new();
    logging::init(redactor.clone(), cli.global.verbose, false);

    let interactive = is_interactive(cli.global.non_interactive);
    let ctx = commands::Ctx {
        redactor,
        interactive,
    };

    match commands::dispatch(&cli, &ctx) {
        Ok(exit) => exit.into(),
        Err(err) => {
            // Errors are passed through the redactor before display.
            eprintln!("error: {}", ctx.redactor.redact(&format!("{err:#}")));
            Exit::Internal.into()
        }
    }
}

/// Interactive only when explicitly allowed, stdin/stdout are terminals and not in CI.
fn is_interactive(non_interactive_flag: bool) -> bool {
    if non_interactive_flag {
        return false;
    }
    let ci = std::env::var("CI")
        .map(|v| !v.is_empty() && v != "false" && v != "0")
        .unwrap_or(false);
    !ci && std::io::stdout().is_terminal() && std::io::stdin().is_terminal()
}
