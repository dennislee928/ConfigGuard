//! Scan orchestration: load workspace → run detectors → report.

use std::path::Path;
use std::time::Instant;

use configguard_analysis::{AnalysisInput, detect};
use configguard_domain::{Finding, Severity};
use serde::Serialize;

use crate::RunContext;
use crate::workspace::{LoadOptions, Workspace, WorkspaceError};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// Findings backed by verified or documented evidence.
    pub confirmed: usize,
    /// Findings based on inference or unknown evidence.
    pub unverified: usize,
}

impl Summary {
    pub fn of(findings: &[Finding]) -> Summary {
        let mut s = Summary {
            total: findings.len(),
            ..Default::default()
        };
        for f in findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
            if f.is_confirmed() {
                s.confirmed += 1;
            } else {
                s.unverified += 1;
            }
        }
        s
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub files_scanned: usize,
    pub files_skipped: Vec<String>,
    pub parse_errors: Vec<String>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    #[serde(skip)]
    pub duration_ms: u128,
}

impl ScanReport {
    /// Whether any finding is at or above `threshold`.
    pub fn exceeds(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }
}

pub fn analyze(ctx: &RunContext, ws: &Workspace) -> Vec<Finding> {
    detect(AnalysisInput {
        files: &ws.files,
        parsed: &ws.parsed,
        projects: &ws.projects,
        graph: &ws.graph,
        key: &ctx.fingerprint_key,
        contracts: &ws.contracts,
    })
}

/// Scan a path. Returns the loaded workspace too (for explain / graph / plan).
pub fn scan(
    ctx: &RunContext,
    path: &Path,
    opts: &LoadOptions,
) -> Result<(Workspace, ScanReport), WorkspaceError> {
    let start = Instant::now();
    let ws = Workspace::load(ctx, path, opts)?;
    let findings = analyze(ctx, &ws);
    let report = ScanReport {
        tool: "configguard",
        version: env!("CARGO_PKG_VERSION"),
        files_scanned: ws.files.len(),
        files_skipped: ws
            .skipped
            .iter()
            .map(|(p, r)| format!("{p} ({r:?})"))
            .collect(),
        parse_errors: ws
            .parse_errors()
            .map(|e| ctx.redactor.redact(&e.to_string()))
            .collect(),
        summary: Summary::of(&findings),
        findings,
        duration_ms: start.elapsed().as_millis(),
    };
    Ok((ws, report))
}
