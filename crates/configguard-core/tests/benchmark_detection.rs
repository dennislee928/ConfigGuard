//! Detection benchmark (release gate): precision >= 0.95, recall >= 0.90 on
//! the labeled corpus in benchmarks/detection/cases.json.
#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use configguard_core::logging::SharedRedactor;
use configguard_core::{LoadOptions, Profile, RunContext, Severity, scan};

#[test]
fn detection_precision_and_recall() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/detection/cases.json");
    let corpus: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let (mut tp, mut fp, mut fneg) = (0usize, 0usize, 0usize);
    let mut notes = vec![];
    for case in corpus["cases"].as_array().unwrap() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(case["file"].as_str().unwrap());
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, case["content"].as_str().unwrap()).unwrap();
        if let Some(gi) = case["gitignore"].as_str() {
            fs::write(tmp.path().join(".gitignore"), gi).unwrap();
        }
        let ctx = RunContext::new(Profile::CliScan, SharedRedactor::new());
        let (_, report) = scan(&ctx, tmp.path(), &LoadOptions::default()).unwrap();
        let found: BTreeSet<String> = report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Low)
            .map(|f| f.rule_id.to_string())
            .collect();
        let expected: BTreeSet<String> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let id = case["id"].as_str().unwrap();
        for r in found.intersection(&expected) {
            let _ = r;
            tp += 1;
        }
        for r in found.difference(&expected) {
            fp += 1;
            notes.push(format!("{id}: unexpected {r}"));
        }
        for r in expected.difference(&found) {
            fneg += 1;
            notes.push(format!("{id}: missed {r}"));
        }
    }
    let precision = tp as f64 / (tp + fp).max(1) as f64;
    let recall = tp as f64 / (tp + fneg).max(1) as f64;
    eprintln!("detection: precision {precision:.3} recall {recall:.3} (tp={tp} fp={fp} fn={fneg})");
    for n in &notes {
        eprintln!("  {n}");
    }
    assert!(
        precision >= 0.95,
        "precision {precision:.3} below release gate"
    );
    assert!(recall >= 0.90, "recall {recall:.3} below release gate");
}
