//! `configguard explain <id>`: evidence chain, masked source excerpt, impact and remediation.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::Result;
use configguard_core::rules;
use configguard_core::{Finding, Workspace};

use super::scan::{palette, run_scan};
use super::{Ctx, write_output};
use crate::cli::{Cli, OutputFormat, ScanArgs};
use crate::exit_codes::Exit;
use crate::terminal::style::{Palette, confidence_label, remediation_label};

pub fn run(ctx: &Ctx, cli: &Cli, id: &str, path: &Path) -> Result<Exit> {
    let args = ScanArgs {
        path: path.to_path_buf(),
        exclude: vec![],
        no_ignore: false,
    };
    let (ws, report) = run_scan(ctx, cli, &args)?;
    let matches: Vec<&Finding> = report.findings.iter().filter(|f| f.id.0 == id).collect();
    let matches = if matches.is_empty() {
        report
            .findings
            .iter()
            .filter(|f| f.rule_id.as_str() == id || f.id.0.starts_with(id))
            .collect()
    } else {
        matches
    };
    if matches.is_empty() {
        if let Some(rule) = rules::by_id(id) {
            let text = format!(
                "{} — {}\n\n{}\n\nRemediation: {}\n\nNo findings for this rule in {}.\n",
                rule.id,
                rule.title,
                rule.description,
                rule.recommendation,
                path.display()
            );
            write_output(cli, &text)?;
            return Ok(Exit::Clean);
        }
        eprintln!(
            "error: no finding or rule matches `{id}` (run `configguard scan` to list finding ids)"
        );
        return Ok(Exit::Usage);
    }
    if cli.global.format == Some(OutputFormat::Json) {
        let json = serde_json::to_string_pretty(&matches)?;
        write_output(cli, &(ctx.redactor.redact_report(&json) + "\n"))?;
        return Ok(Exit::Clean);
    }
    let p = palette(ctx, cli);
    let mut out = String::new();
    for f in matches {
        explain_one(&mut out, f, &ws, &p);
    }
    write_output(cli, &ctx.redactor.redact_report(&out))?;
    Ok(Exit::Clean)
}

fn explain_one(out: &mut String, f: &Finding, ws: &Workspace, p: &Palette) {
    let rule = rules::by_id(f.rule_id.as_str());
    let _ = writeln!(
        out,
        "{} {} {}",
        p.severity(f.severity),
        p.bold(f.rule_id.as_str()),
        p.bold(&f.title)
    );
    let _ = writeln!(out, "{}  {}", p.dim("finding:"), f.id);
    let _ = writeln!(
        out,
        "{} {}  ({})",
        p.dim("location:"),
        p.path(&f.span.to_string()),
        f.subject
    );
    if let Some(src) = ws.file(&f.span.file) {
        excerpt(out, &src.text, f, p);
    }
    let _ = writeln!(out, "\n{}\n  {}", p.bold("What"), f.message);
    if let Some(r) = rule {
        let _ = writeln!(out, "\n{}\n  {}", p.bold("Why it matters"), r.description);
    }
    let _ = writeln!(out, "\n{}", p.bold("Evidence"));
    for e in &f.evidence {
        let _ = writeln!(out, "  • {}", e.description);
    }
    let _ = writeln!(
        out,
        "  • confidence: {} ({}){}",
        f.confidence,
        confidence_label(f.confidence),
        if f.is_confirmed() {
            ""
        } else {
            " — not verified; never auto-fixed destructively"
        }
    );
    if !f.affected_services.is_empty() {
        let _ = writeln!(
            out,
            "\n{}\n  {}",
            p.bold("Affected services"),
            f.affected_services.join(", ")
        );
    }
    let impact = ws.graph.impact_of_variable(&f.subject);
    if !impact.is_empty() {
        let labels: Vec<String> = impact.iter().map(|n| n.label()).collect();
        let _ = writeln!(
            out,
            "\n{}\n  changing `{}` affects: {}",
            p.bold("Dependency impact"),
            f.subject,
            labels.join(", ")
        );
    }
    let _ = writeln!(
        out,
        "\n{}\n  {}\n  {}",
        p.bold("Remediation"),
        f.recommendation,
        p.dim(remediation_label(f.remediation))
    );
    out.push('\n');
}

/// Print the source line(s) around the finding with the value span masked.
fn excerpt(out: &mut String, text: &str, f: &Finding, p: &Palette) {
    let r = &f.span.byte_range;
    if r.end > text.len() || !text.is_char_boundary(r.start) || !text.is_char_boundary(r.end) {
        return;
    }
    let line_start = text[..r.start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = text[r.end..]
        .find('\n')
        .map(|i| r.end + i)
        .unwrap_or(text.len());
    let masked_value = if f.span.byte_range.is_empty() {
        String::new()
    } else {
        "•".repeat((r.end - r.start).clamp(3, 12))
    };
    // Only mask value spans (not key spans): if the span text equals the subject it's a key.
    let span_text = &text[r.clone()];
    let shown = if span_text == f.subject {
        text[line_start..line_end].to_string()
    } else {
        format!(
            "{}{}{}",
            &text[line_start..r.start],
            masked_value,
            &text[r.end..line_end]
        )
    };
    for (i, line) in shown.lines().enumerate() {
        let _ = writeln!(
            out,
            "  {} {}",
            p.dim(&format!("{:>4} │", f.span.line as usize + i)),
            line
        );
    }
}
