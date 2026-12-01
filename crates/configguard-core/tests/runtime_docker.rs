//! Runtime verification against real containers. Opt-in: set
//! CONFIGGUARD_DOCKER_TESTS=1 (needs Docker and network to pull images).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use configguard_core::apply::apply;
use configguard_core::logging::SharedRedactor;
use configguard_core::remediate::{Provider, Target, plan};
use configguard_core::verify::{Verdict, VerifyLevel, VerifyOptions, verify};
use configguard_core::{Capability, LoadOptions, Profile, RunContext, scan};

#[test]
fn postgres_and_redis_verify_after_fix() {
    if std::env::var("CONFIGGUARD_DOCKER_TESTS").is_err() {
        eprintln!("skipping: set CONFIGGUARD_DOCKER_TESTS=1 to run");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    fs::create_dir_all(&dir).unwrap();
    let src =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/runtime/db-cache/compose.yaml");
    fs::copy(src, dir.join("compose.yaml")).unwrap();
    let red = SharedRedactor::new();
    let (ws, report) = scan(
        &RunContext::new(Profile::CliScan, red.clone()),
        &dir,
        &LoadOptions::default(),
    )
    .unwrap();
    let p = plan(
        &ws,
        &report.findings,
        Target {
            provider: Provider::Local,
            repository: None,
            environment: None,
        },
    );
    apply(
        &RunContext::new(Profile::ApprovedApply, red.clone()),
        &dir,
        &p,
        true,
    )
    .unwrap();

    let mut ctx = RunContext::new(Profile::CliScan, red);
    ctx.gate
        .grant(Capability::ExecuteLocalProcess)
        .grant(Capability::ExecuteSandbox);
    let opts = VerifyOptions {
        levels: vec![VerifyLevel::Static, VerifyLevel::Runtime],
        plan: Some(p),
        repository: None,
        path_var: std::env::var("PATH").unwrap_or_default(),
    };
    let r = verify(&ctx, &dir, &opts).unwrap();
    for c in &r.checks {
        eprintln!("{:?} {:?} {} — {}", c.status, c.level, c.title, c.detail);
    }
    assert_eq!(r.verdict(), Verdict::Verified);
    let runtime = r
        .checks
        .iter()
        .filter(|c| c.level == VerifyLevel::Runtime)
        .count();
    assert_eq!(runtime, 4, "positive + negative for db and cache");
}
