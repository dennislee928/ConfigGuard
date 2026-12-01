//! scan → plan (GitHub target) → apply → secrets sync with a fake `gh`.
//! Asserts secrets travel via stdin only and never land in argv, plan,
//! journal or receipts (Phase 5 DoD).
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use configguard_core::apply::{ApplyOutcome, apply};
use configguard_core::logging::SharedRedactor;
use configguard_core::remediate::{Provider, Target, plan};
use configguard_core::sync::{SyncError, SyncOptions, execute, grant_sync_capabilities, prepare};
use configguard_core::{LoadOptions, Profile, RunContext, scan};

const SECRETS: &[&str] = &["tok_ci_8fK2mQ9xLp4Rz7Wv1Ys3", "Kx9mPq2vL8zR4wTy6Bn1"];

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().flatten() {
        let d = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &d)
        } else {
            fs::copy(e.path(), d).unwrap();
        }
    }
}

fn fake_gh(dir: &Path, log: &Path) {
    let p = dir.join("gh");
    fs::write(
        &p,
        format!(
            "#!/bin/sh\necho \"ARGV $*\" >> {log}\nif [ \"$1 $2\" = \"secret list\" ]; then echo '[]'; exit 0; fi\nif [ \"$1 $2\" = \"secret set\" ]; then printf 'STDIN ' >> {log}; cat >> {log}; echo >> {log}; fi\n",
            log = log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            all_files(&e.path(), out)
        } else {
            out.push(e.path())
        }
    }
}

#[test]
fn github_sync_via_stdin_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/ci-workflow"),
        &dir,
    );
    let bin = tempfile::tempdir().unwrap();
    let log = bin.path().join("gh.log");
    fake_gh(bin.path(), &log);

    let red = SharedRedactor::new();
    let (ws, report) = scan(
        &RunContext::new(Profile::CliScan, red.clone()),
        &dir,
        &LoadOptions::default(),
    )
    .unwrap();
    let ci: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id.as_str() == "CG-CI-001")
        .cloned()
        .collect();
    assert_eq!(ci.len(), 2);
    let target = Target {
        provider: Provider::Github,
        repository: Some("acme/app".into()),
        environment: Some("staging".into()),
    };
    let p = plan(&ws, &ci, target);
    let mut apply_ctx = RunContext::new(Profile::ApprovedApply, red.clone());
    assert!(matches!(
        apply(&apply_ctx, &dir, &p, true).unwrap(),
        ApplyOutcome::Applied(_)
    ));
    let wf = fs::read_to_string(dir.join(".github/workflows/deploy.yml")).unwrap();
    assert!(wf.contains("api_token: ${{ secrets.API_TOKEN }}"), "{wf}");
    assert!(wf.contains("DEPLOY_PASSWORD: ${{ secrets.DEPLOY_PASSWORD }}"));
    let pending = dir.join(format!(".configguard/pending/{}.env", p.plan_id));
    assert_eq!(
        fs::metadata(&pending).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let opts = SyncOptions {
        provider: Provider::Github,
        repository: Some("acme/app".into()),
        environment: Some("staging".into()),
        overwrite: false,
        path_var: bin.path().to_string_lossy().to_string(),
    };
    // Without the explicit sync grants, provisioning is refused.
    let prepared = prepare(&apply_ctx, &dir, &p, &opts).unwrap_err();
    assert!(matches!(prepared, SyncError::Provider(_)), "{prepared:?}");
    grant_sync_capabilities(&mut apply_ctx, Provider::Github);
    let prepared = prepare(&apply_ctx, &dir, &p, &opts).unwrap();
    assert_eq!(prepared.items.len(), 2);
    let receipts = execute(&apply_ctx, &dir, prepared, &opts).unwrap();
    assert_eq!(receipts.len(), 2);
    assert!(
        !pending.exists(),
        "pending store is removed after a complete sync"
    );

    let rec = fs::read_to_string(&log).unwrap();
    for line in rec.lines().filter(|l| l.starts_with("ARGV")) {
        for s in SECRETS {
            assert!(!line.contains(s), "secret leaked into argv: {line}");
        }
    }
    assert!(rec.contains("ARGV secret set API_TOKEN --repo acme/app --env staging"));
    assert!(rec.contains(&format!("STDIN {}", SECRETS[0])));

    // No secret anywhere in the workspace any more (plan, journal, receipts, files).
    let mut files = vec![];
    all_files(&dir, &mut files);
    for f in files
        .iter()
        .filter(|f| !f.to_string_lossy().contains("/backups/"))
    {
        let t = fs::read_to_string(f).unwrap_or_default();
        for s in SECRETS {
            assert!(!t.contains(s), "{} contains a secret", f.display());
        }
    }

    // Offline forbids remote writes.
    let mut offline = RunContext::new(Profile::ApprovedApply, red);
    offline.gate.set_offline(true);
    assert!(matches!(
        prepare(&offline, &dir, &p, &opts),
        Err(SyncError::Offline)
    ));
}
