//! Process execution adapter (THREAT_MODEL: command injection, malicious
//! binaries on PATH). Programs are resolved to absolute paths from trusted
//! PATH entries only, run with argv arrays (never `sh -c`), and secrets are
//! passed exclusively through stdin.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use configguard_domain::{Capability, CapabilityError, CapabilityGate, SecretValue};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    #[error("`{0}` was not found in a trusted PATH directory")]
    NotFound(String),
    #[error("refusing to run `{program}` from `{dir}`: {reason}")]
    Untrusted {
        program: String,
        dir: String,
        reason: &'static str,
    },
    #[error("argument rejected: {0}")]
    BadArgument(String),
    #[error("failed to run `{program}`: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
    #[error("`{program}` exited with status {code}: {stderr}")]
    Failed {
        program: String,
        code: i32,
        stderr: String,
    },
}

/// Resolve `program` against `path_var` (the PATH value), skipping relative
/// entries, directories inside `workspace`, and (on unix) world-writable directories.
pub fn resolve_binary(
    program: &str,
    path_var: &str,
    workspace: Option<&Path>,
) -> Result<PathBuf, ProcessError> {
    if program.contains('/') || program.contains('\\') {
        return Err(ProcessError::BadArgument(format!(
            "program must be a bare name, got `{program}`"
        )));
    }
    let ws = workspace.and_then(|w| w.canonicalize().ok());
    let mut first_untrusted: Option<ProcessError> = None;
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(if cfg!(windows) {
            format!("{program}.exe")
        } else {
            program.to_string()
        });
        if !candidate.is_file() {
            continue;
        }
        let reason = if !dir.is_absolute() {
            Some("relative PATH entry")
        } else if ws
            .as_ref()
            .is_some_and(|w| dir.canonicalize().is_ok_and(|d| d.starts_with(w)))
        {
            Some("directory is inside the workspace being remediated")
        } else if world_writable(&dir) {
            Some("directory is world-writable")
        } else {
            None
        };
        match reason {
            None => return Ok(candidate.canonicalize().unwrap_or(candidate)),
            Some(r) if first_untrusted.is_none() => {
                first_untrusted = Some(ProcessError::Untrusted {
                    program: program.into(),
                    dir: dir.display().to_string(),
                    reason: r,
                })
            }
            Some(_) => {}
        }
    }
    Err(first_untrusted.unwrap_or_else(|| ProcessError::NotFound(program.into())))
}

#[cfg(unix)]
fn world_writable(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir)
        .is_ok_and(|m| m.permissions().mode() & 0o002 != 0 && m.permissions().mode() & 0o1000 == 0)
}

#[cfg(not(unix))]
fn world_writable(_dir: &Path) -> bool {
    false
}

#[derive(Debug, Clone)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
}

/// Run `binary` with `args`, optionally writing `stdin_secret` to stdin.
/// Arguments must not contain NUL or newline characters.
pub fn run(
    gate: &CapabilityGate,
    binary: &Path,
    args: &[&str],
    stdin_secret: Option<&SecretValue>,
) -> Result<Output, ProcessError> {
    gate.require(Capability::ExecuteLocalProcess)?;
    for a in args {
        if a.contains('\0') || a.contains('\n') {
            return Err(ProcessError::BadArgument(
                "control characters in argument".into(),
            ));
        }
    }
    let program = binary.display().to_string();
    let mut child = Command::new(binary)
        .args(args)
        .stdin(if stdin_secret.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ProcessError::Spawn {
            program: program.clone(),
            source: e,
        })?;
    if let (Some(secret), Some(mut stdin)) = (stdin_secret, child.stdin.take()) {
        stdin
            .write_all(secret.expose().as_bytes())
            .map_err(|e| ProcessError::Spawn {
                program: program.clone(),
                source: e,
            })?;
        // Dropping closes stdin so the child sees EOF.
    }
    let out = child.wait_with_output().map_err(|e| ProcessError::Spawn {
        program: program.clone(),
        source: e,
    })?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        let stderr = match stdin_secret {
            Some(s) if !s.is_empty() => stderr.replace(s.expose(), "[REDACTED]"),
            _ => stderr,
        };
        return Err(ProcessError::Failed {
            program,
            code: out.status.code().unwrap_or(-1),
            stderr: stderr.trim().to_string(),
        });
    }
    Ok(Output { stdout, stderr })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use configguard_domain::Profile;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn resolution_rules() {
        let bin = tempfile::tempdir().unwrap();
        script(bin.path(), "fakegh", "exit 0");
        let ws = tempfile::tempdir().unwrap();
        script(ws.path(), "fakegh", "exit 0");
        let path = std::env::join_paths([ws.path(), bin.path()]).unwrap();
        let path = path.to_string_lossy();
        // The workspace copy is skipped; the trusted one is used.
        let r = resolve_binary("fakegh", &path, Some(ws.path())).unwrap();
        assert!(r.starts_with(bin.path().canonicalize().unwrap()));
        // Only an untrusted copy available → refused with reason.
        let only_ws = ws.path().to_string_lossy();
        assert!(matches!(
            resolve_binary("fakegh", &only_ws, Some(ws.path())),
            Err(ProcessError::Untrusted { .. })
        ));
        assert!(matches!(
            resolve_binary("fakegh", "relative/dir", None),
            Err(ProcessError::NotFound(_))
        ));
        assert!(resolve_binary("../evil", &path, None).is_err());
    }

    #[test]
    fn secret_goes_through_stdin_only() {
        let bin = tempfile::tempdir().unwrap();
        let log = bin.path().join("log");
        script(
            bin.path(),
            "rec",
            &format!("echo \"ARGS:$*\" > {0}; cat >> {0}", log.display()),
        );
        let mut gate = CapabilityGate::for_profile(Profile::ApprovedApply);
        assert!(
            run(&gate, &bin.path().join("rec"), &["a"], None).is_err(),
            "needs ExecuteLocalProcess"
        );
        gate.grant(Capability::ExecuteLocalProcess);
        let secret = SecretValue::new("s3cr3t-value-xyz");
        run(
            &gate,
            &bin.path().join("rec"),
            &["secret", "set", "NAME"],
            Some(&secret),
        )
        .unwrap();
        let rec = std::fs::read_to_string(&log).unwrap();
        let mut lines = rec.lines();
        assert_eq!(lines.next(), Some("ARGS:secret set NAME"));
        assert_eq!(lines.next(), Some("s3cr3t-value-xyz"));
        assert!(run(&gate, &bin.path().join("rec"), &["bad\narg"], None).is_err());
    }
}
