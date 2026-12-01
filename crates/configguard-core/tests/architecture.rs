//! Architecture rules from ADR-0001, checked against the actual manifests and sources.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Names listed under `[dependencies]` (not dev/build deps).
fn normal_deps(krate: &str) -> Vec<String> {
    let manifest = crates_dir().join(krate).join("Cargo.toml");
    let Ok(text) = fs::read_to_string(&manifest) else {
        return vec![];
    };
    let mut in_deps = false;
    let mut deps = vec![];
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_deps = t == "[dependencies]";
            continue;
        }
        if in_deps
            && !t.starts_with('#')
            && let Some((name, _)) = t.split_once('=')
        {
            deps.push(name.trim().trim_end_matches(".workspace").to_string());
        }
    }
    deps
}

fn rust_sources(krate: &str) -> Vec<(PathBuf, String)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push((p.clone(), fs::read_to_string(&p).unwrap_or_default()));
            }
        }
    }
    let mut out = vec![];
    walk(&crates_dir().join(krate).join("src"), &mut out);
    out
}

#[test]
fn domain_has_no_io_dependencies() {
    const ALLOWED: &[&str] = &[
        "serde",
        "thiserror",
        "secrecy",
        "zeroize",
        "sha2",
        "hmac",
        "hex",
    ];
    for dep in normal_deps("configguard-domain") {
        assert!(
            ALLOWED.contains(&dep.as_str()),
            "configguard-domain must stay pure; found dependency `{dep}`"
        );
    }
}

#[test]
fn pure_crates_do_not_spawn_processes_or_touch_network() {
    const FORBIDDEN_DEPS: &[&str] = &[
        "tokio",
        "reqwest",
        "bollard",
        "oci-client",
        "configguard-adapters",
    ];
    const FORBIDDEN_SRC: &[&str] = &["std::process", "process::Command", "std::net", "TcpStream"];
    for krate in [
        "configguard-domain",
        "configguard-parser",
        "configguard-analysis",
    ] {
        for dep in normal_deps(krate) {
            assert!(
                !FORBIDDEN_DEPS.contains(&dep.as_str()),
                "{krate} must not depend on `{dep}`"
            );
        }
        for (path, src) in rust_sources(krate) {
            for needle in FORBIDDEN_SRC {
                assert!(
                    !src.contains(needle),
                    "{} uses forbidden `{needle}`",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn frontends_contain_no_detection_logic() {
    // CLI and LSP must call core, not analysis detectors directly.
    for krate in ["configguard-cli", "configguard-lsp"] {
        for dep in normal_deps(krate) {
            assert!(
                dep != "configguard-analysis" && dep != "configguard-parser",
                "{krate} must go through configguard-core, not depend on `{dep}`"
            );
        }
    }
}
