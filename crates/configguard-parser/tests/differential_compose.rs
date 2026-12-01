//! Differential test: our Compose resolver vs. `docker compose config`.
//! Skipped (with a notice) when `docker compose` is unavailable.
//! Values are never printed on mismatch, only variable names.
#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use configguard_parser::compose::ComposeModel;
use configguard_parser::dotenv::{DotEnvModel, parse_dotenv};
use configguard_parser::resolver::ComposeProject;
use configguard_parser::{FileKind, SourceFile, parse_file};

fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/compose-conformance")
}

fn docker_available() -> bool {
    // Windows CI runners run Docker in Windows-container mode; the oracle is
    // only meaningful against Linux Compose semantics.
    if cfg!(windows) {
        return false;
    }
    Command::new("docker")
        .args(["compose", "version"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn read_kv(path: &Path) -> BTreeMap<String, String> {
    let Ok(text) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

fn oracle(
    dir: &Path,
    files: &[&str],
    shell: &BTreeMap<String, String>,
    profiles: &[String],
) -> serde_json::Value {
    let mut cmd = Command::new("docker");
    cmd.arg("compose").arg("--project-directory").arg(dir);
    for f in files {
        cmd.arg("-f").arg(dir.join(f));
    }
    for p in profiles {
        cmd.arg("--profile").arg(p);
    }
    cmd.args(["config", "--format", "json"]);
    cmd.env_clear();
    for k in ["PATH", "HOME", "DOCKER_CONFIG", "DOCKER_HOST"] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    cmd.envs(shell);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "docker compose config failed for {}",
        dir.display()
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn resolver_matches_docker_compose() {
    if !docker_available() {
        eprintln!("skipping differential test: docker compose not available");
        return;
    }
    let mut checked = 0;
    for entry in fs::read_dir(cases_dir()).unwrap() {
        let dir = entry.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        let case = dir.file_name().unwrap().to_string_lossy().to_string();
        let mut files = vec!["compose.yaml"];
        if dir.join("compose.override.yaml").exists() {
            files.push("compose.override.yaml");
        }
        let shell = read_kv(&dir.join("shell.env"));
        let profiles: Vec<String> = fs::read_to_string(dir.join("profiles"))
            .map(|t| t.lines().map(str::to_string).collect())
            .unwrap_or_default();

        // Parse with our parsers.
        let models: Vec<ComposeModel> = files
            .iter()
            .map(|f| {
                let text = fs::read_to_string(dir.join(f)).unwrap();
                parse_file(&SourceFile::new(*f, FileKind::Compose, text))
                    .compose
                    .unwrap()
            })
            .collect();
        let mut env_models: HashMap<String, DotEnvModel> = HashMap::new();
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if name.ends_with(".env") && name != "shell.env" {
                let text = fs::read_to_string(&p).unwrap();
                env_models.insert(name.clone(), parse_dotenv(&name, &text).0);
            }
        }
        let project = ComposeProject {
            files: models.iter().collect(),
            dotenv: env_models.get(".env"),
            env_files: env_models.iter().map(|(k, v)| (k.clone(), v)).collect(),
            shell_env: shell.clone(),
            profiles: profiles.clone(),
        };
        let ours = project.resolve();
        let theirs = oracle(&dir, &files, &shell, &profiles);

        let their_services = theirs["services"].as_object().unwrap();
        let our_active: Vec<_> = ours
            .services
            .values()
            .filter(|s| s.active)
            .map(|s| s.name.clone())
            .collect();
        let mut their_names: Vec<_> = their_services.keys().cloned().collect();
        their_names.sort();
        let mut ours_sorted = our_active.clone();
        ours_sorted.sort();
        assert_eq!(ours_sorted, their_names, "[{case}] active services differ");

        for (name, svc) in their_services {
            let our = &ours.services[name];
            assert_eq!(
                our.image.as_deref(),
                svc["image"].as_str(),
                "[{case}] image of `{name}` differs"
            );
            let their_env: BTreeMap<String, String> = svc["environment"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.replace("$$", "$"))))
                        .collect()
                })
                .unwrap_or_default();
            let our_env: BTreeMap<String, String> = our
                .environment
                .iter()
                .map(|(k, v)| (k.clone(), v.value.as_ref().unwrap().expose().to_string()))
                .collect();
            let their_keys: Vec<_> = their_env.keys().collect();
            let our_keys: Vec<_> = our_env.keys().collect();
            assert_eq!(our_keys, their_keys, "[{case}] env keys of `{name}` differ");
            for (k, v) in &their_env {
                assert!(
                    our_env[k] == *v,
                    "[{case}] value of `{name}.{k}` differs (values withheld)"
                );
            }
        }
        checked += 1;
    }
    assert!(checked >= 4, "expected conformance cases, found {checked}");
}
