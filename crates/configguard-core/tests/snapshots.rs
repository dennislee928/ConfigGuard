//! Snapshot tests for machine-readable reports (insta).
#![allow(clippy::unwrap_used)]

use std::path::Path;

use configguard_core::logging::SharedRedactor;
use configguard_core::reporting::{json, sarif};
use configguard_core::{LoadOptions, Profile, RunContext, scan};

fn report() -> (configguard_core::ScanReport, SharedRedactor) {
    let redactor = SharedRedactor::new();
    let ctx = RunContext::new(Profile::CliScan, redactor.clone());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/basic-compose");
    let opts = LoadOptions {
        exclude: vec!["expected.json".into()],
        ..Default::default()
    };
    let (_, report) = scan(&ctx, &dir, &opts).unwrap();
    (report, redactor)
}

#[test]
fn json_report_snapshot() {
    let (r, red) = report();
    let mut v: serde_json::Value = serde_json::from_str(&json::render(&r, &red)).unwrap();
    v["version"] = "<version>".into();
    insta::assert_json_snapshot!("basic_compose_json", v);
}

#[test]
fn sarif_report_snapshot() {
    let (r, red) = report();
    let mut v: serde_json::Value = serde_json::from_str(&sarif::render(&r, &red)).unwrap();
    v["runs"][0]["tool"]["driver"]["semanticVersion"] = "<version>".into();
    assert_eq!(v["version"], "2.1.0");
    insta::assert_json_snapshot!("basic_compose_sarif_results", v["runs"][0]["results"]);
    let rules = v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap();
    for res in v["runs"][0]["results"].as_array().unwrap() {
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], res["ruleId"]);
    }
}
