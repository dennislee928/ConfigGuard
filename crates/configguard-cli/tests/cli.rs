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

fn temp_copy(name: &str) -> (tempfile::TempDir, PathBuf) {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let d = to.join(e.file_name());
            if e.path().is_dir() {
                copy(&e.path(), &d)
            } else {
                std::fs::copy(e.path(), d).unwrap();
            }
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    copy(&fixture(name), &dir);
    (tmp, dir)
}

#[test]
fn apply_requires_approval_and_fix_yes_remediates() {
    let (_t, dir) = temp_copy("vulnerable/basic-compose");
    let d = dir.to_str().unwrap();
    assert_eq!(run(&["plan", d]).status.code(), Some(0));
    assert!(dir.join(".configguard/plan.json").exists());
    // Non-interactive apply without --yes is refused (exit 3 = error).
    assert_ne!(run(&["apply", d]).status.code(), Some(0));
    assert!(
        std::fs::read_to_string(dir.join("compose.yaml"))
            .unwrap()
            .contains("admin123")
    );
    // --dry-run never writes.
    assert_eq!(
        run(&["fix", d, "--yes", "--dry-run"]).status.code(),
        Some(0)
    );
    assert!(
        std::fs::read_to_string(dir.join("compose.yaml"))
            .unwrap()
            .contains("admin123")
    );
    let out = run(&["fix", d, "--yes"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("static verification passed"), "{stdout}");
    assert!(
        !std::fs::read_to_string(dir.join("compose.yaml"))
            .unwrap()
            .contains("admin123")
    );
    assert!(!stdout.contains("admin123"));
    // Reveal is refused outside an interactive terminal.
    assert_eq!(
        run(&["secrets", "reveal", "DB_PASSWORD", "--path", d])
            .status
            .code(),
        Some(4)
    );
    let list = run(&["transaction", "list", d]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("Completed"));
}

/// Regression: `fix` then `verify` on a project with a pre-existing unset
/// `${VAR:?}` reference, then `fix` again when only manual steps remain.
#[test]
fn fix_and_verify_agree_and_manual_only_plans_change_nothing() {
    let (_t, dir) = temp_copy("vulnerable/image-context");
    let d = dir.to_str().unwrap();

    let out = run(&["fix", d, "--yes"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("static verification passed"), "{stdout}");
    assert!(stdout.contains("(pre-existing)"), "{stdout}");
    assert!(stdout.contains("ORBIT_ADMIN_TOKEN"), "{stdout}");

    // `verify` reaches the same verdict as `fix` did.
    let v = run(&["verify", d, "--level", "static"]);
    assert_eq!(
        v.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&v.stdout)
    );

    // Only manual steps left: nothing is applied and the plan is kept.
    let plan_before = std::fs::read_to_string(dir.join(".configguard/plan.json")).unwrap();
    let again = run(&["fix", d, "--yes"]);
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert_eq!(again.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("Nothing can be fixed automatically"),
        "{stdout}"
    );
    assert!(!stdout.contains("static verification passed"), "{stdout}");
    assert!(!stdout.contains("applied plan"), "{stdout}");
    assert!(
        stdout.contains("svc/Dockerfile:"),
        "manual steps carry a location: {stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".configguard/plan.json")).unwrap(),
        plan_before
    );
    let v = run(&["verify", d, "--level", "static"]);
    let vout = String::from_utf8_lossy(&v.stdout);
    assert!(!vout.contains("no remediation plan"), "{vout}");
    assert_eq!(v.status.code(), Some(0), "{vout}");
}
