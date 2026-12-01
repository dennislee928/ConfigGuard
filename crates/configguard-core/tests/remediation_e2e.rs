//! Scan → plan → apply → rescan on a copy of the vulnerable fixture, plus
//! idempotency, tamper detection and rollback (Phase 4 DoD).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use configguard_core::apply::{ApplyError, ApplyOutcome, apply, rollback};
use configguard_core::logging::SharedRedactor;
use configguard_core::remediate::{diff, plan};
use configguard_core::{LoadOptions, Profile, RunContext, scan};
use configguard_remediation::plan::{ActionKind, Provider, Target};

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let dest = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &dest);
        } else {
            fs::copy(&p, &dest).unwrap();
        }
    }
}

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/basic-compose");
    let dir = tmp.path().join("proj");
    copy_dir(&src, &dir);
    fs::remove_file(dir.join("expected.json")).unwrap();
    (tmp, dir)
}

const FIXED_RULES: &[&str] = &["CG-CRED-002", "CG-CRED-003", "CG-CRED-004", "CG-CRED-006"];

#[test]
fn plan_apply_rescan_idempotent_tamper_rollback() {
    let (_tmp, dir) = workspace();
    let original_compose = fs::read_to_string(dir.join("compose.yaml")).unwrap();
    let red = SharedRedactor::new();
    let scan_ctx = RunContext::new(Profile::CliScan, red.clone());
    let (ws, report) = scan(&scan_ctx, &dir, &LoadOptions::default()).unwrap();
    let selected: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.span.file == "compose.yaml" || f.span.file == ".env")
        .cloned()
        .collect();
    let p = plan(
        &ws,
        &selected,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );

    // The plan never contains plaintext.
    let json = p.to_json();
    for s in ["admin123", "changeme", "password\"", "tok_live"] {
        assert!(!json.contains(s), "plan leaks `{s}`");
    }
    assert!(p.verify_integrity());
    let d = diff(&ws, &p, &red).unwrap();
    assert!(d.contains("<generated:DB_PASSWORD>"), "{d}");
    assert!(!d.contains("admin123"));

    // Approval is required.
    let apply_ctx = RunContext::new(Profile::ApprovedApply, red.clone());
    assert!(matches!(
        apply(&apply_ctx, &dir, &p, false),
        Err(ApplyError::NotApproved)
    ));
    let tx = match apply(&apply_ctx, &dir, &p, true).unwrap() {
        ApplyOutcome::Applied(j) => j,
        other => panic!("{other:?}"),
    };

    let compose = fs::read_to_string(dir.join("compose.yaml")).unwrap();
    assert!(
        compose.contains("DB_PASSWORD: ${DB_PASSWORD:?DB_PASSWORD must be set}"),
        "{compose}"
    );
    assert!(
        compose.contains("postgres://admin:${DB_PASSWORD:?DB_PASSWORD must be set}@database"),
        "{compose}"
    );
    assert!(compose.contains("JWT_SECRET: ${JWT_SECRET:?JWT_SECRET must be set}"));
    let env = fs::read_to_string(dir.join(".env")).unwrap();
    let db = env
        .lines()
        .find_map(|l| l.strip_prefix("DB_PASSWORD="))
        .unwrap();
    assert_eq!(db.len(), 32);
    assert!(db.chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(
        fs::read_to_string(dir.join(".gitignore"))
            .unwrap()
            .contains("/.env")
    );

    // The patched project still resolves with real Docker Compose (secrets come from .env).
    if !cfg!(windows)
        && std::process::Command::new("docker")
            .args(["compose", "version"])
            .output()
            .is_ok_and(|o| o.status.success())
    {
        let out = std::process::Command::new("docker")
            .args(["compose", "config", "--quiet"])
            .current_dir(&dir)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", std::env::var("HOME").unwrap_or_default())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "docker compose rejected the patched project: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Rescan: the remediated findings are gone.
    let (_, after) = scan(&scan_ctx, &dir, &LoadOptions::default()).unwrap();
    for f in &after.findings {
        assert!(
            !(FIXED_RULES.contains(&f.rule_id.as_str())
                && (f.span.file == "compose.yaml" || f.span.file == ".env")),
            "still reported after fix: {} {} {}",
            f.rule_id,
            f.span,
            f.subject
        );
    }

    // Idempotent: applying the same plan again is a no-op.
    assert!(matches!(
        apply(&apply_ctx, &dir, &p, true).unwrap(),
        ApplyOutcome::AlreadyApplied(_)
    ));

    // Rollback restores the original files.
    rollback(&apply_ctx, &dir, &tx.tx_id).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("compose.yaml")).unwrap(),
        original_compose
    );
}

#[test]
fn tampered_file_or_plan_is_refused() {
    let (_tmp, dir) = workspace();
    let red = SharedRedactor::new();
    let (ws, report) = scan(
        &RunContext::new(Profile::CliScan, red.clone()),
        &dir,
        &LoadOptions::default(),
    )
    .unwrap();
    let mut p = plan(
        &ws,
        &report.findings,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );
    let apply_ctx = RunContext::new(Profile::ApprovedApply, red);

    // File changed after planning.
    let c = dir.join("compose.yaml");
    fs::write(&c, fs::read_to_string(&c).unwrap() + "\n# edited\n").unwrap();
    assert!(matches!(
        apply(&apply_ctx, &dir, &p, true),
        Err(ApplyError::Stale(_))
    ));

    // Plan edited after sealing.
    p.actions
        .retain(|a| !matches!(a.kind, ActionKind::ManualStep { .. }));
    assert!(matches!(
        apply(&apply_ctx, &dir, &p, true),
        Err(ApplyError::Integrity)
    ));
}

#[test]
fn scan_profile_cannot_write() {
    let (_tmp, dir) = workspace();
    let red = SharedRedactor::new();
    let ctx = RunContext::new(Profile::CliScan, red);
    let (ws, report) = scan(&ctx, &dir, &LoadOptions::default()).unwrap();
    let p = plan(
        &ws,
        &report.findings,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );
    assert!(apply(&ctx, &dir, &p, true).is_err());
}

#[test]
fn image_defaults_get_inserted_for_every_variable() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/image-context"),
        &dir,
    );
    let red = SharedRedactor::new();
    let ctx = RunContext::new(Profile::CliScan, red.clone());
    let (ws, report) = scan(&ctx, &dir, &LoadOptions::default()).unwrap();
    let img: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "CG-IMG-001")
        .cloned()
        .collect();
    assert_eq!(img.len(), 2);
    let p = plan(
        &ws,
        &img,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );
    apply(
        &RunContext::new(Profile::ApprovedApply, red),
        &dir,
        &p,
        true,
    )
    .unwrap();
    let (_, after) = scan(&ctx, &dir, &LoadOptions::default()).unwrap();
    assert!(
        !after
            .findings
            .iter()
            .any(|f| f.rule_id.as_str() == "CG-IMG-001"),
        "image defaults still in effect"
    );
}
