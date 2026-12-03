//! Loading a workspace: discovery → parsing → Compose resolution → secret graph.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use configguard_adapters::fs::{FsError, ReadOptions, SkipReason, is_excluded, read_workspace};
use configguard_analysis::SecretGraph;
use configguard_parser::project::{ResolvedProject, resolve_projects};
use configguard_parser::{ParseError, ParsedFile, SourceFile, parse_file};
use thiserror::Error;

use crate::RunContext;

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error(transparent)]
    Fs(#[from] FsError),
}

#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    pub exclude: Vec<String>,
    pub no_ignore: bool,
    /// Compose profiles to treat as enabled.
    pub profiles: Vec<String>,
    /// Shell environment used for Compose interpolation. Empty by default so
    /// results are deterministic and real local secrets are not pulled in.
    pub shell_env: BTreeMap<String, String>,
    /// Image intelligence settings.
    pub intelligence: crate::intelligence::IntelligenceOptions,
    /// In-memory contents (e.g. unsaved editor buffers) that replace or add
    /// workspace-relative files during analysis.
    pub overlays: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct Workspace {
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
    pub parsed: Vec<ParsedFile>,
    pub projects: Vec<ResolvedProject>,
    pub graph: SecretGraph,
    pub skipped: Vec<(String, SkipReason)>,
    /// Credential contracts of service images.
    pub contracts: Vec<configguard_analysis::ServiceContract>,
    /// Non-fatal intelligence problems (unreachable registry, etc.).
    pub warnings: Vec<String>,
}

/// Values of an entry that must never appear in output: credential-keyed
/// literals, provider tokens, passwords inside URLs and literal fallbacks.
fn sensitive_values(e: &configguard_parser::ConfigEntry) -> Vec<configguard_domain::SecretValue> {
    use configguard_analysis::{
        classifier::classify_key, connection::embedded_credential, rules::match_token,
    };
    let mut out = vec![];
    let Some(raw) = &e.raw else { return out };
    if classify_key(&e.key).is_some() || match_token(raw.expose()).is_some() {
        out.push(raw.clone());
    }
    if let Some(c) = embedded_credential(raw.expose()) {
        out.push(configguard_domain::SecretValue::new(
            &raw.expose()[c.password],
        ));
    }
    if let Some(t) = &e.template {
        for v in t.variables() {
            if let Some(d) = v.arg.as_ref().and_then(|a| a.literal())
                && (classify_key(&v.name).is_some() || classify_key(&e.key).is_some())
            {
                out.push(d);
            }
        }
    }
    out
}

impl Workspace {
    pub fn load(
        ctx: &RunContext,
        path: &Path,
        opts: &LoadOptions,
    ) -> Result<Workspace, WorkspaceError> {
        let read = ReadOptions {
            respect_ignore_files: !opts.no_ignore,
            exclude: opts.exclude.clone(),
            ..Default::default()
        };
        let mut ws = read_workspace(&ctx.gate, path, &read)?;
        for (rel, text) in &opts.overlays {
            match ws.files.iter_mut().find(|f| &f.path == rel) {
                Some(f) => f.text = text.clone(),
                None => {
                    // An unsaved buffer must not bring back an excluded file.
                    if is_excluded(path, &opts.exclude, rel) {
                        continue;
                    }
                    if let Some(kind) = configguard_parser::classify(rel) {
                        ws.files
                            .push(SourceFile::new(rel.clone(), kind, text.clone()));
                    }
                }
            }
        }
        let parsed: Vec<ParsedFile> = ws.files.iter().map(parse_file).collect();
        // Register credential values with the redactor before any further processing.
        for p in &parsed {
            for e in &p.entries {
                for v in sensitive_values(e) {
                    ctx.redactor.register(&v);
                }
            }
        }
        let projects = resolve_projects(&parsed, &opts.shell_env, &opts.profiles);
        let graph = SecretGraph::build(&parsed, &projects, &ctx.fingerprint_key);
        tracing::info!(
            files = ws.files.len(),
            projects = projects.len(),
            nodes = graph.graph.node_count(),
            "workspace loaded"
        );
        let (contracts, warnings) = crate::intelligence::collect_contracts(
            &ctx.gate,
            &ws.root,
            &parsed,
            &projects,
            &opts.intelligence,
        );
        Ok(Workspace {
            root: ws.root,
            files: ws.files,
            parsed,
            projects,
            graph,
            skipped: ws.skipped,
            contracts,
            warnings,
        })
    }

    pub fn parse_errors(&self) -> impl Iterator<Item = &ParseError> {
        self.parsed.iter().flat_map(|p| p.errors.iter())
    }

    pub fn file(&self, path: &str) -> Option<&SourceFile> {
        self.files.iter().find(|f| f.path == path)
    }
}
