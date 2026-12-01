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
    if !report.findings.is_empty() {
        let _ = writeln!(out, "{}", rule_table(report));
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

/// Per-rule counts by severity.
fn rule_table(report: &ScanReport) -> String {
    use comfy_table::presets::UTF8_BORDERS_ONLY;
    use comfy_table::{ContentArrangement, Table};
    use configguard_core::Severity;
    let mut rows: Vec<(String, String, [usize; 5])> = vec![];
    for f in &report.findings {
        let idx = match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        };
        match rows.iter_mut().find(|r| r.0 == f.rule_id.as_str()) {
            Some(r) => r.2[idx] += 1,
            None => {
                let mut c = [0; 5];
                c[idx] = 1;
                rows.push((f.rule_id.to_string(), f.title.clone(), c));
            }
        }
    }
    rows.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    let mut t = Table::new();
    t.load_style(UTF8_BORDERS_ONLY)
        .set_content_arrangement(ContentArrangement::Dynamic);
    t.set_header(vec!["Rule", "Title", "Crit", "High", "Med", "Low", "Info"]);
    for (id, title, c) in rows {
        let cell = |n: usize| {
            if n == 0 {
                "·".to_string()
            } else {
                n.to_string()
            }
        };
        t.add_row(vec![
            id,
            title,
            cell(c[0]),
            cell(c[1]),
            cell(c[2]),
            cell(c[3]),
            cell(c[4]),
        ]);
    }
    t.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_core::logging::SharedRedactor;
    use configguard_core::{LoadOptions, Profile, RunContext, scan};

    #[test]
    fn terminal_report_snapshot() {
        let ctx = RunContext::new(Profile::CliScan, SharedRedactor::new());
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/vulnerable/basic-compose");
        let opts = LoadOptions {
            exclude: vec!["expected.json".into()],
            ..Default::default()
        };
        let (_, mut r) = scan(&ctx, &dir, &opts).unwrap();
        r.version = "<version>";
        let text = render(&r, &Palette { color: false }, true);
        insta::assert_snapshot!("terminal_basic_compose", text);
    }
}
