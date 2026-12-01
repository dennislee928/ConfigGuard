//! Loading a workspace: discovery → parsing → Compose resolution → secret graph.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use configguard_adapters::fs::{FsError, ReadOptions, SkipReason, read_workspace};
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
}

#[derive(Debug)]
pub struct Workspace {
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
    pub parsed: Vec<ParsedFile>,
    pub projects: Vec<ResolvedProject>,
    pub graph: SecretGraph,
    pub skipped: Vec<(String, SkipReason)>,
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
        let ws = read_workspace(&ctx.gate, path, &read)?;
        let parsed: Vec<ParsedFile> = ws.files.iter().map(parse_file).collect();
        // Register every literal value with the log redactor before any further processing.
        for p in &parsed {
            for e in &p.entries {
                if let Some(v) = &e.raw {
                    ctx.redactor.register(v);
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
        Ok(Workspace {
            root: ws.root,
            files: ws.files,
            parsed,
            projects,
            graph,
            skipped: ws.skipped,
        })
    }

    pub fn parse_errors(&self) -> impl Iterator<Item = &ParseError> {
        self.parsed.iter().flat_map(|p| p.errors.iter())
    }

    pub fn file(&self, path: &str) -> Option<&SourceFile> {
        self.files.iter().find(|f| f.path == path)
    }
}
