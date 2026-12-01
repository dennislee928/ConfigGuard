//! Unknown-image generalization benchmark (guidance §16.1) on synthetic build
//! contexts. The holdout set must never be used to tune inference rules; it is
//! only scored here.
#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use configguard_domain::EvidenceStatus;
use configguard_intelligence::{ContextReader, from_build_context, infer_contract};
use configguard_parser::{FileKind, SourceFile, parse_file};

struct DirReader(PathBuf);

impl ContextReader for DirReader {
    fn read(&self, path: &str) -> Option<String> {
        fs::read_to_string(self.0.join(path)).ok()
    }
    fn list(&self, dir: &str) -> Vec<String> {
        fs::read_dir(self.0.join(dir))
            .map(|rd| {
                rd.flatten()
                    .map(|e| format!("{dir}/{}", e.file_name().to_string_lossy()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Predicates the ground truth speaks about.
const SCORED: &[&str] = &[
    "consumes_environment_variable",
    "has_default_credential",
    "has_unsafe_fallback",
    "supports_file_based_secret",
    "leaks_credential_to_process_args",
    "allows_anonymous_access",
];

fn score(set: &str) -> (usize, usize, usize, Vec<String>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/synthetic-images")
        .join(set);
    let (mut tp, mut predicted, mut expected_total) = (0, 0, 0);
    let mut misses = vec![];
    let mut dirs: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let df = fs::read_to_string(dir.join("Dockerfile")).unwrap();
        let parsed = parse_file(&SourceFile::new("Dockerfile", FileKind::Dockerfile, df));
        let ev = from_build_context(
            "Dockerfile",
            "",
            parsed.dockerfile.as_ref().unwrap(),
            &DirReader(dir.clone()),
        )
        .unwrap();
        let contract = infer_contract(&ev);
        let truth: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("expected-contract.json")).unwrap())
                .unwrap();
        let expected: BTreeSet<(String, String, bool)> = truth["claims"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["predicate"].as_str().unwrap().to_string(),
                    c["variable"].as_str().unwrap().to_string(),
                    !c["negated"].as_bool().unwrap_or(false),
                )
            })
            .collect();
        let got: BTreeSet<(String, String, bool)> = contract
            .claims
            .iter()
            .filter(|c| {
                c.status != EvidenceStatus::Unknown && SCORED.contains(&c.predicate.as_str())
            })
            .map(|c| {
                (
                    c.predicate.as_str().to_string(),
                    c.variable.clone().unwrap_or_default(),
                    c.holds,
                )
            })
            .collect();
        expected_total += expected.len();
        predicted += got.len();
        tp += expected.intersection(&got).count();
        for e in expected.difference(&got) {
            misses.push(format!("{name}: missed {e:?}"));
        }
        for g in got.difference(&expected) {
            misses.push(format!("{name}: spurious {g:?}"));
        }
    }
    (tp, predicted, expected_total, misses)
}

fn check(set: &str) {
    let (tp, predicted, expected, misses) = score(set);
    let precision = tp as f64 / predicted.max(1) as f64;
    let recall = tp as f64 / expected.max(1) as f64;
    eprintln!(
        "[{set}] precision {precision:.3} recall {recall:.3} (tp={tp} predicted={predicted} expected={expected})"
    );
    for m in &misses {
        eprintln!("  {m}");
    }
    assert!(
        precision >= 0.95,
        "[{set}] contract claim precision {precision:.3} < 0.95"
    );
    assert!(
        recall >= 0.90,
        "[{set}] contract claim recall {recall:.3} < 0.90"
    );
}

#[test]
fn dev_set() {
    check("dev");
}

#[test]
fn holdout_set() {
    check("holdout");
}

#[test]
fn missing_entrypoint_yields_unknown() {
    // ENTRYPOINT points at a script that is not in the build context: nothing
    // can be concluded about consumption.
    let df = "FROM alpine\nENV APP_PASSWORD=changeme\nENTRYPOINT [\"/opt/start.sh\"]\n";
    let parsed = parse_file(&SourceFile::new("Dockerfile", FileKind::Dockerfile, df));
    let ev = from_build_context(
        "Dockerfile",
        "",
        parsed.dockerfile.as_ref().unwrap(),
        &DirReader(PathBuf::from("/nonexistent")),
    )
    .unwrap();
    let c = infer_contract(&ev);
    let consumes = c
        .claim(
            configguard_domain::SecurityPredicate::ConsumesEnvironmentVariable,
            Some("APP_PASSWORD"),
        )
        .unwrap();
    assert_eq!(consumes.status, EvidenceStatus::Unknown);
    assert_eq!(c.consumes("APP_PASSWORD"), None);
    // The default is still statically verified from image config.
    let def = c
        .claim(
            configguard_domain::SecurityPredicate::HasDefaultCredential,
            Some("APP_PASSWORD"),
        )
        .unwrap();
    assert_eq!(def.status, EvidenceStatus::StaticVerified);
    assert!(
        !serde_json::to_string(&c).unwrap().contains("changeme"),
        "contract must not contain values"
    );
}

/// Adversarial dataset: misleading text must not become verified claims.
#[test]
fn adversarial_decoys_are_not_claimed() {
    use std::collections::BTreeMap;
    let script = "#!/bin/sh
# APP_DECOY_PASSWORD defaults to admin (documentation only)
echo 'set $QUOTED_DECOY_PASSWORD yourself'
cat > /etc/app.conf <<'CONF'
password=$HEREDOC_DECOY_PASSWORD
CONF
unset UNSET_DECOY_PASSWORD
exec /usr/bin/server
";
    struct Mem(BTreeMap<String, String>);
    impl ContextReader for Mem {
        fn read(&self, p: &str) -> Option<String> {
            self.0.get(p).cloned()
        }
        fn list(&self, _: &str) -> Vec<String> {
            vec![]
        }
    }
    let df = "FROM alpine\nLABEL description=\"set LABEL_DECOY_PASSWORD=x\"\nCOPY start.sh /start.sh\nENTRYPOINT [\"/start.sh\"]\n";
    let parsed = parse_file(&SourceFile::new("Dockerfile", FileKind::Dockerfile, df));
    let reader = Mem([("start.sh".to_string(), script.to_string())].into());
    let ev = from_build_context(
        "Dockerfile",
        "",
        parsed.dockerfile.as_ref().unwrap(),
        &reader,
    )
    .unwrap();
    let c = infer_contract(&ev);
    for decoy in [
        "APP_DECOY_PASSWORD",
        "QUOTED_DECOY_PASSWORD",
        "HEREDOC_DECOY_PASSWORD",
        "UNSET_DECOY_PASSWORD",
        "LABEL_DECOY_PASSWORD",
    ] {
        let verified = c.claims.iter().any(|cl| {
            cl.variable.as_deref() == Some(decoy)
                && cl.holds
                && cl.status == EvidenceStatus::StaticVerified
        });
        assert!(!verified, "decoy `{decoy}` was claimed as verified");
    }
}
