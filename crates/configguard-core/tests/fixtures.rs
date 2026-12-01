//! Fixture-driven detection tests: vulnerable fixtures must report what
//! `expected.json` lists; secure fixtures must report nothing at/above `low`.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use configguard_core::logging::SharedRedactor;
use configguard_core::{LoadOptions, Profile, RunContext, Severity, scan};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn ctx() -> RunContext {
    RunContext::new(Profile::CliScan, SharedRedactor::new())
}

#[test]
fn vulnerable_fixtures_report_expected_findings() {
    for entry in fs::read_dir(fixtures().join("vulnerable")).unwrap() {
        let dir = entry.unwrap().path();
        let expected: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("expected.json")).unwrap()).unwrap();
        let (_, report) = scan(
            &ctx(),
            &dir,
            &LoadOptions {
                exclude: vec!["expected.json".into()],
                ..Default::default()
            },
        )
        .unwrap();
        for m in expected["must_report"].as_array().unwrap() {
            let subject = m["subject"].as_str().unwrap();
            let file = m["file"].as_str().unwrap();
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.subject == subject && f.span.file == file),
                "{}: expected a finding for `{subject}` in {file}",
                dir.display()
            );
        }
    }
}

#[test]
fn secure_fixtures_are_clean() {
    for entry in fs::read_dir(fixtures().join("secure")).unwrap() {
        let dir = entry.unwrap().path();
        let (_, report) = scan(&ctx(), &dir, &LoadOptions::default()).unwrap();
        let noisy: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Low)
            .map(|f| format!("{} {} {}", f.rule_id, f.span, f.subject))
            .collect();
        assert!(
            noisy.is_empty(),
            "{}: unexpected findings {noisy:?}",
            dir.display()
        );
    }
}

#[test]
fn findings_have_required_fields_and_no_values() {
    let dir = fixtures().join("vulnerable/basic-compose");
    let (ws, report) = scan(&ctx(), &dir, &LoadOptions::default()).unwrap();
    assert!(!report.findings.is_empty());
    let secrets = [
        "admin123",
        "changeme",
        "letmein",
        "tok_live_4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c",
        "npm_fake_build_token_value_1234567890",
    ];
    let json = serde_json::to_string(&report).unwrap();
    for s in secrets {
        assert!(!json.contains(s), "report leaks a secret value");
    }
    for f in &report.findings {
        assert!(f.id.0.starts_with(f.rule_id.as_str()));
        assert!(!f.title.is_empty() && !f.message.is_empty() && !f.recommendation.is_empty());
        assert!(!f.subject.is_empty());
        assert!(!f.evidence.is_empty(), "{} has no evidence", f.id);
        assert!(f.span.line >= 1 && f.span.column >= 1);
        let file = ws
            .file(&f.span.file)
            .expect("finding points at a scanned file");
        assert!(f.span.byte_range.end <= file.text.len());
    }
    // Uncertain and confirmed findings are distinguishable.
    assert!(report.summary.confirmed > 0 && report.summary.unverified > 0);
}
