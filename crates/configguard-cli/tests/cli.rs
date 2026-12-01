//! End-to-end tests of the `configguard` binary.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_configguard"));
    c.env_remove("CI").env("NO_COLOR", "1");
    c
}

fn fixture(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(p)
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

#[test]
fn scan_exit_codes_follow_fail_on() {
    let vuln = fixture("vulnerable/basic-compose");
    let secure = fixture("secure/basic-compose");
    assert_eq!(
        run(&["scan", vuln.to_str().unwrap()]).status.code(),
        Some(1)
    );
    assert_eq!(
        run(&["scan", vuln.to_str().unwrap(), "--fail-on", "never"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run(&["scan", secure.to_str().unwrap()]).status.code(),
        Some(0)
    );
    assert_eq!(
        run(&["scan", "/definitely/not/here"]).status.code(),
        Some(3)
    );
}

#[test]
fn terminal_output_is_plain_when_not_a_tty() {
    let out = run(&[
        "scan",
        fixture("vulnerable/basic-compose").to_str().unwrap(),
    ]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("CG-CRED-003"));
    assert!(!text.contains('\u{1b}'), "no ANSI escapes when piped");
    assert!(!text.contains("admin123"));
}

#[test]
fn sarif_and_json_formats() {
    let vuln = fixture("vulnerable/basic-compose");
    let sarif = run(&[
        "scan",
        vuln.to_str().unwrap(),
        "-f",
        "sarif",
        "--fail-on",
        "never",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(!v["runs"][0]["results"].as_array().unwrap().is_empty());
    let json = run(&[
        "scan",
        vuln.to_str().unwrap(),
        "-f",
        "json",
        "--fail-on",
        "never",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["schema_version"], "1.0");
    assert!(v["summary"]["total"].as_u64().unwrap() > 0);
}

#[test]
fn output_file_and_explain() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("r.sarif");
    let vuln = fixture("vulnerable/basic-compose");
    let s = run(&[
        "scan",
        vuln.to_str().unwrap(),
        "-f",
        "sarif",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(s.status.code(), Some(1));
    assert!(std::fs::read_to_string(&out).unwrap().contains("\"2.1.0\""));

    let e = run(&["explain", "CG-CRED-006", vuln.to_str().unwrap()]);
    assert_eq!(e.status.code(), Some(0));
    let text = String::from_utf8(e.stdout).unwrap();
    assert!(text.contains("DATABASE_URL"));
    assert!(!text.contains("admin123"), "excerpt must mask the value");
    assert_eq!(
        run(&["explain", "CG-NOPE-999", vuln.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn image_analyze_build_context_offline() {
    let ctx = fixture("synthetic-images/holdout/holdout-004");
    let out = run(&["image", "contract", ctx.to_str().unwrap(), "--offline"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["evidence_levels"][0], "L0");
    assert!(
        v["claims"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["predicate"] == "allows_anonymous_access")
    );
    // A registry reference must be refused offline.
    assert_eq!(
        run(&["image", "analyze", "redis:7", "--offline"])
            .status
            .code(),
        Some(3)
    );
}

#[test]
fn scan_uses_build_context_contracts() {
    let out = run(&[
        "scan",
        fixture("vulnerable/image-context").to_str().unwrap(),
        "--fail-on",
        "never",
    ]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("CG-IMG-001") && text.contains("CG-IMG-002"));
    assert!(!text.contains("defaultsecret"));
}
