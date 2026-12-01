//! Human-readable scan report.

use std::fmt::Write as _;

use configguard_core::{Finding, ScanReport};

use super::style::{Palette, confidence_label, remediation_label};

pub fn render_finding(out: &mut String, f: &Finding, p: &Palette, verbose: bool) {
    let _ = writeln!(
        out,
        "{} {}  {}  {}",
        p.severity(f.severity),
        p.bold(f.rule_id.as_str()),
        p.path(&f.span.to_string()),
        p.bold(&f.subject)
    );
    let _ = writeln!(out, "    {} — {}", f.title, f.message);
    let mut meta = vec![
        format!("{} ({})", confidence_label(f.confidence), f.confidence),
        remediation_label(f.remediation).to_string(),
    ];
    if !f.affected_services.is_empty() {
        meta.insert(0, format!("services: {}", f.affected_services.join(", ")));
    }
    let _ = writeln!(out, "    {}", p.dim(&meta.join(" · ")));
    if verbose {
        for e in &f.evidence {
            let _ = writeln!(out, "    {} {}", p.dim("evidence:"), e.description);
        }
        let _ = writeln!(out, "    {} {}", p.dim("fix:"), f.recommendation);
    }
    let _ = writeln!(out, "    {}", p.dim(&format!("id: {}", f.id)));
}

pub fn render(report: &ScanReport, p: &Palette, verbose: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} · scanned {} file(s)\n",
        p.bold("ConfigGuard"),
        report.version,
        report.files_scanned
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "{}", p.ok("✔ No findings."));
    }
    let mut current_file = "";
    for f in &report.findings {
        if f.span.file != current_file {
            current_file = &f.span.file;
            let _ = writeln!(out, "{}", p.path(&format!("── {current_file}")));
        }
        render_finding(&mut out, f, p, verbose);
        out.push('\n');
    }
    for e in &report.parse_errors {
        let _ = writeln!(out, "{} {e}", p.dim("parse error:"));
    }
    let s = &report.summary;
    let _ = writeln!(
        out,
        "{} {} finding(s): {} critical, {} high, {} medium, {} low, {} info  ({} confirmed, {} unverified)",
        p.bold("Summary:"),
        s.total,
        s.critical,
        s.high,
        s.medium,
        s.low,
        s.info,
        s.confirmed,
        s.unverified
    );
    if s.total > 0 {
        let _ = writeln!(
            out,
            "{}",
            p.dim("Run `configguard explain <id>` for evidence, or `configguard fix --interactive` to remediate.")
        );
    }
    out
}
