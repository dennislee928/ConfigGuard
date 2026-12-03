//! Drives `configguard lsp` over stdio like an editor would.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use serde_json::{Value, json};

struct Lsp {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Value>,
    next_id: i64,
    log: Vec<Value>,
}

impl Lsp {
    fn start() -> Lsp {
        let mut child = Command::new(env!("CARGO_BIN_EXE_configguard"))
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            loop {
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let l = line.trim();
                    if l.is_empty() {
                        break;
                    }
                    if let Some(v) = l.strip_prefix("Content-Length: ") {
                        len = v.parse().unwrap();
                    }
                }
                let mut buf = vec![0; len];
                r.read_exact(&mut buf).unwrap();
                if tx.send(serde_json::from_slice(&buf).unwrap()).is_err() {
                    return;
                }
            }
        });
        Lsp {
            child,
            stdin,
            rx,
            next_id: 1,
            log: vec![],
        }
    }

    fn send(&mut self, v: Value) {
        let body = serde_json::to_vec(&v).unwrap();
        write!(self.stdin, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        self.stdin.write_all(&body).unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let m = self
                .rx
                .recv_timeout(Duration::from_secs(60))
                .expect("response");
            self.log.push(m.clone());
            if m["id"] == json!(id) && m.get("method").is_none() {
                return m;
            }
        }
    }

    fn wait_notification(&mut self, method: &str, pred: impl Fn(&Value) -> bool) -> Value {
        loop {
            let m = self
                .rx
                .recv_timeout(Duration::from_secs(60))
                .expect("notification");
            self.log.push(m.clone());
            if m["method"] == method && pred(&m["params"]) {
                return m;
            }
        }
    }
}

impl Drop for Lsp {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let d = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &d)
        } else {
            std::fs::copy(e.path(), d).unwrap();
        }
    }
}

/// Canonical on unix (macOS temp dirs are symlinked); verbatim `\\?\` paths are avoided on Windows.
fn workdir(base: &Path) -> PathBuf {
    let d = base.join("ws");
    std::fs::create_dir_all(&d).unwrap();
    if cfg!(windows) {
        d
    } else {
        d.canonicalize().unwrap()
    }
}

fn uri(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

const SECRETS: &[&str] = &[
    "admin123",
    "changeme",
    "letmein",
    "tok_live_4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c",
];

#[test]
fn diagnostics_hover_actions_and_fix_over_lsp() {
    let tmp = tempfile::tempdir().unwrap();
    let dir: PathBuf = workdir(tmp.path());
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/basic-compose"),
        &dir,
    );
    let mut lsp = Lsp::start();
    let folder = uri(&dir);
    let init = lsp.request(
        "initialize",
        json!({"processId": null, "rootUri": folder, "capabilities": {}, "workspaceFolders": [{"uri": folder, "name": "ws"}],
               "initializationOptions": {"trusted": true}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "configguard");
    lsp.send(json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));

    // Match by file name and reuse the server's own URI (encoding differs per platform).
    let diag = lsp.wait_notification("textDocument/publishDiagnostics", |p| {
        p["uri"]
            .as_str()
            .is_some_and(|u| u.ends_with("/compose.yaml"))
    });
    let compose_uri = diag["params"]["uri"].as_str().unwrap().to_string();
    let diags = diag["params"]["diagnostics"].as_array().unwrap().clone();
    assert!(
        diags.iter().any(|d| d["code"] == "CG-CRED-003"),
        "{diags:?}"
    );
    let target = diags
        .iter()
        .find(|d| d["code"] == "CG-CRED-003")
        .unwrap()
        .clone();

    // Hover on the weak value.
    let hover = lsp.request(
        "textDocument/hover",
        json!({"textDocument": {"uri": compose_uri}, "position": target["range"]["start"]}),
    );
    assert!(
        hover["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("Default credential")
    );

    // Code actions: preview fix + explain.
    let actions = lsp.request(
        "textDocument/codeAction",
        json!({"textDocument": {"uri": compose_uri}, "range": target["range"], "context": {"diagnostics": [target]}}),
    );
    let titles: Vec<String> = actions["result"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["title"].as_str().unwrap().to_string())
        .collect();
    assert!(
        titles.iter().any(|t| t.contains("fix")) && titles.iter().any(|t| t.contains("explain")),
        "{titles:?}"
    );

    // Preview (redacted) and apply the fix.
    let folder_path = dir.to_string_lossy().to_string();
    let preview = lsp.request(
        "workspace/executeCommand",
        json!({"command": "configguard.lsp.previewFix", "arguments": [folder_path, null]}),
    );
    let diff = preview["result"]["diff"].as_str().unwrap();
    assert!(diff.contains("<generated:DB_PASSWORD>"));
    let plan_id = preview["result"]["planId"].as_str().unwrap().to_string();
    let applied = lsp.request(
        "workspace/executeCommand",
        json!({"command": "configguard.lsp.applyFix", "arguments": [folder_path, plan_id]}),
    );
    assert!(
        applied["result"]["changed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "compose.yaml")
    );
    assert!(
        !std::fs::read_to_string(dir.join("compose.yaml"))
            .unwrap()
            .contains("admin123")
    );

    // Findings request.
    let findings = lsp.request("configguard/findings", json!(null));
    assert!(findings["result"].is_array());

    // Nothing the server sent may contain a secret value.
    let all = serde_json::to_string(&lsp.log).unwrap();
    for s in SECRETS {
        assert!(!all.contains(s), "LSP traffic leaked `{s}`");
    }
}

#[test]
fn untrusted_workspace_is_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = workdir(tmp.path());
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/basic-compose"),
        &dir,
    );
    let mut lsp = Lsp::start();
    let folder = uri(&dir);
    lsp.request("initialize", json!({"processId": null, "capabilities": {}, "workspaceFolders": [{"uri": folder, "name": "ws"}], "initializationOptions": {"trusted": false}}));
    lsp.send(json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));
    lsp.wait_notification("textDocument/publishDiagnostics", |p| {
        !p["diagnostics"].as_array().unwrap().is_empty()
    });
    let r = lsp.request(
        "workspace/executeCommand",
        json!({"command": "configguard.lsp.previewFix", "arguments": [dir.to_string_lossy(), null]}),
    );
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("untrusted")
    );
}

#[test]
fn exclude_setting_leaves_folders_out_of_analysis() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = workdir(tmp.path());
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/vulnerable/basic-compose");
    copy_dir(&src, &dir.join("app"));
    copy_dir(&src, &dir.join("test-data"));
    let mut lsp = Lsp::start();
    let folder = uri(&dir);
    lsp.request("initialize", json!({"processId": null, "capabilities": {}, "workspaceFolders": [{"uri": folder, "name": "ws"}], "initializationOptions": {"trusted": true, "exclude": ["test-data/**"]}}));
    lsp.send(json!({"jsonrpc": "2.0", "method": "initialized", "params": {}}));
    lsp.wait_notification("textDocument/publishDiagnostics", |p| {
        !p["diagnostics"].as_array().unwrap().is_empty()
    });
    let findings = lsp.request("configguard/findings", json!(null));
    let files: Vec<String> = findings["result"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["findings"].as_array().cloned().unwrap_or_default())
        .map(|f| f["span"]["file"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(files.iter().any(|f| f.starts_with("app/")), "{files:?}");
    assert!(
        !files.iter().any(|f| f.starts_with("test-data/")),
        "{files:?}"
    );
    // No diagnostics were published for the excluded folder either.
    let published = serde_json::to_string(&lsp.log).unwrap();
    assert!(
        !published.contains("test-data/compose.yaml"),
        "excluded file got diagnostics"
    );
}
