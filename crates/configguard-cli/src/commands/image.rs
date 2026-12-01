//! `configguard image analyze|contract`.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Result, bail};
use configguard_core::intelligence::{
    IntelligenceMode, IntelligenceOptions, contract_for_context, contract_for_image,
};
use configguard_core::{Capability, LoadOptions, Profile, RunContext, Workspace};
use configguard_domain::{CredentialContract, DefaultCredentialState, EvidenceStatus};

use super::scan::palette;
use super::{Ctx, write_output};
use crate::cli::{Cli, ImageCommand, OutputFormat};
use crate::exit_codes::Exit;
use crate::terminal::style::Palette;

pub fn run(ctx: &Ctx, cli: &Cli, cmd: &ImageCommand) -> Result<Exit> {
    let (target, allow_private, json_only) = match cmd {
        ImageCommand::Analyze {
            image,
            allow_private_registry,
        } => (image, *allow_private_registry, false),
        ImageCommand::Contract {
            image,
            allow_private_registry,
        } => (image, *allow_private_registry, true),
    };
    // Running `image analyze` is the explicit authorization to read image metadata.
    let mut run = RunContext::new(Profile::CliScan, ctx.redactor.clone());
    run.gate.set_offline(cli.global.offline);
    run.gate.grant(Capability::ReadImageMetadata);
    if cli.global.deep {
        run.gate.grant(Capability::DownloadImageLayers);
    }
    let path = Path::new(target);
    let (contract, source) = if path.is_dir() {
        let ws = Workspace::load(&run, path, &LoadOptions::default())?;
        let df = ["Dockerfile", "Containerfile"]
            .into_iter()
            .find(|f| ws.file(f).is_some());
        let Some(df) = df else {
            bail!("{} has no Dockerfile", path.display())
        };
        match contract_for_context(&run.gate, &ws.root, &ws.parsed, df, "") {
            Some(mut c) => {
                c.subject.reference = format!("context:{}", path.display());
                (c, format!("build context {}", path.display()))
            }
            None => bail!("could not analyze the build context (no final stage)"),
        }
    } else {
        if cli.global.offline {
            bail!("`{target}` is not a directory and --offline forbids registry access");
        }
        let opts = IntelligenceOptions {
            mode: IntelligenceMode::Auto,
            deep: cli.global.deep,
            allow_private_registry: allow_private,
        };
        contract_for_image(&run.gate, target, &opts)?
    };
    let as_json = json_only || cli.global.format == Some(OutputFormat::Json);
    let text = if as_json {
        serde_json::to_string_pretty(&contract)? + "\n"
    } else {
        render(&contract, &source, &palette(ctx, cli))
    };
    write_output(cli, &ctx.redactor.redact_report(&text))?;
    Ok(Exit::Clean)
}

fn status_label(s: EvidenceStatus) -> &'static str {
    match s {
        EvidenceStatus::RuntimeVerified | EvidenceStatus::StaticVerified => "verified",
        EvidenceStatus::Documented => "documented",
        EvidenceStatus::Inferred => "inferred",
        EvidenceStatus::Conflicting => "conflicting",
        EvidenceStatus::Unknown => "unknown",
    }
}

pub fn render(c: &CredentialContract, source: &str, p: &Palette) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}",
        p.bold("Credential contract for"),
        p.path(&c.subject.to_string())
    );
    let _ = writeln!(
        out,
        "{}",
        p.dim(&format!(
            "source: {source} · evidence levels: {} · analysis v{}",
            c.evidence_levels.join(", "),
            c.analysis_version
        ))
    );
    if let Some(pv) = &c.provenance {
        let _ = writeln!(
            out,
            "{}",
            p.dim(&format!(
                "provenance: source {} · revision {} · attestation {}",
                pv.source.as_deref().unwrap_or("?"),
                pv.revision.as_deref().unwrap_or("?"),
                if pv.attested {
                    "published"
                } else {
                    "not found"
                }
            ))
        );
    }
    let _ = writeln!(out, "\n{}", p.bold("Credentials"));
    if c.credentials.is_empty() {
        let _ = writeln!(out, "  (none found)");
    }
    for b in &c.credentials {
        let default = match &b.default {
            DefaultCredentialState::None => "no default".to_string(),
            DefaultCredentialState::Unknown => "default unknown".to_string(),
            DefaultCredentialState::Present {
                strength, origin, ..
            } => format!("default: {strength:?} ({origin})").to_lowercase(),
        };
        let sources: Vec<String> = b
            .sources
            .iter()
            .map(|s| match s {
                configguard_domain::CredentialSource::EnvironmentVariable { name } => {
                    format!("env {name}")
                }
                configguard_domain::CredentialSource::FileVariable { name } => {
                    format!("file via {name}")
                }
                configguard_domain::CredentialSource::File { path } => format!("file {path}"),
                configguard_domain::CredentialSource::ProcessArgument { flag } => {
                    format!("argv {flag}")
                }
            })
            .collect();
        let _ = writeln!(
            out,
            "  {} {:?} · {} · {}",
            p.bold(&b.id),
            b.role,
            sources.join(", "),
            default
        );
    }
    let _ = writeln!(out, "\n{}", p.bold("Claims"));
    for cl in &c.claims {
        let var = cl.variable.as_deref().unwrap_or("-");
        let verdict = if cl.holds { "yes" } else { "no" };
        let _ = writeln!(
            out,
            "  {:<36} {:<28} {:<4} {}",
            cl.predicate.as_str(),
            var,
            verdict,
            p.dim(status_label(cl.status))
        );
        for e in &cl.evidence {
            let _ = writeln!(out, "      {}", p.dim(&e.description));
        }
    }
    out
}
