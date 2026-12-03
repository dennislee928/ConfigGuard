//! Workspace filesystem access: discovery, safe reads, size limits, symlink
//! boundary checks and ignore rules.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use configguard_domain::{Capability, CapabilityError, CapabilityGate};
use configguard_parser::limits::MAX_FILE_BYTES;
use configguard_parser::{FileKind, SourceFile, classify};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FsError {
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    #[error("path `{0}` does not exist")]
    NotFound(String),
    #[error("path `{path}`: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid exclude pattern `{0}`")]
    BadPattern(String),
    #[error("path `{0}` escapes the workspace root")]
    OutsideWorkspace(String),
}

/// Why a candidate file was not loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    TooLarge(u64),
    Binary,
    NotUtf8,
    SymlinkOutsideWorkspace,
    Unreadable,
}

#[derive(Debug, Clone)]
pub struct ReadOptions {
    /// Respect .gitignore / .ignore / .configguardignore.
    pub respect_ignore_files: bool,
    /// Additional glob patterns to exclude.
    pub exclude: Vec<String>,
    pub max_file_bytes: usize,
}

impl Default for ReadOptions {
    fn default() -> Self {
        ReadOptions {
            respect_ignore_files: true,
            exclude: vec![],
            max_file_bytes: MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug, Default)]
pub struct WorkspaceFiles {
    /// Canonical workspace root.
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
    pub skipped: Vec<(String, SkipReason)>,
}

const ALWAYS_EXCLUDE: &[&str] = &[
    "!.git/",
    "!node_modules/",
    "!.configguard/",
    "!target/",
    "!.venv/",
    "!vendor/",
];

/// Discover and read configuration files under `root` (a directory or a single file).
pub fn read_workspace(
    gate: &CapabilityGate,
    root: &Path,
    opts: &ReadOptions,
) -> Result<WorkspaceFiles, FsError> {
    gate.require(Capability::ReadWorkspace)?;
    if !root.exists() {
        return Err(FsError::NotFound(root.display().to_string()));
    }
    let canonical = root.canonicalize().map_err(|e| FsError::Io {
        path: root.display().to_string(),
        source: e,
    })?;

    // Single file: classify by name relative to its parent.
    if canonical.is_file() {
        let base = canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| canonical.clone());
        let mut out = WorkspaceFiles {
            root: base.clone(),
            ..Default::default()
        };
        let rel = rel_path(&base, &canonical);
        let kind = classify(&rel).unwrap_or(FileKind::Yaml);
        load_one(&base, &canonical, &rel, kind, false, opts, &mut out);
        mark_tracked(&base, &mut out);
        return Ok(out);
    }

    let mut out = WorkspaceFiles {
        root: canonical.clone(),
        ..Default::default()
    };
    let overrides = build_overrides(&canonical, &opts.exclude)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();

    let walk = |git_ignore: bool| {
        let mut b = WalkBuilder::new(&canonical);
        b.hidden(false)
            .follow_links(false)
            .git_ignore(git_ignore && opts.respect_ignore_files)
            .git_global(false)
            .git_exclude(git_ignore && opts.respect_ignore_files)
            .ignore(opts.respect_ignore_files)
            .require_git(false)
            .add_custom_ignore_filename(".configguardignore")
            .overrides(overrides.clone());
        b.build()
    };

    // Pass 1: normal walk honoring ignore files.
    for entry in walk(true).flatten() {
        let path = entry.path();
        if !entry
            .file_type()
            .is_some_and(|t| t.is_file() || t.is_symlink())
        {
            continue;
        }
        let rel = rel_path(&canonical, path);
        let Some(kind) = classify(&rel) else { continue };
        seen.insert(rel.clone());
        load_one(&canonical, path, &rel, kind, false, opts, &mut out);
    }
    // Pass 2: dotenv files excluded only by VCS ignore rules are still loaded
    // (Compose reads them), but marked as not version-controlled.
    if opts.respect_ignore_files {
        for entry in walk(false).flatten() {
            let path = entry.path();
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let rel = rel_path(&canonical, path);
            if seen.contains(&rel) || classify(&rel) != Some(FileKind::DotEnv) {
                continue;
            }
            load_one(
                &canonical,
                path,
                &rel,
                FileKind::DotEnv,
                true,
                opts,
                &mut out,
            );
        }
    }
    mark_tracked(&canonical, &mut out);
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Record whether git tracks each loaded file (read from `.git/index`, no
/// `git` process). Left as `None` outside a git work tree.
fn mark_tracked(root: &Path, out: &mut WorkspaceFiles) {
    let Some(tracked) = crate::git_index::tracked_files(root) else {
        return;
    };
    for f in &mut out.files {
        f.tracked_by_vcs = Some(tracked.contains(&f.path));
    }
}

/// Whether a workspace-relative path is excluded by `exclude` globs (or by
/// the built-in exclusions), using the same rules as the walker.
pub fn is_excluded(root: &Path, exclude: &[String], rel: &str) -> bool {
    match build_overrides(root, exclude) {
        Ok(o) => o.matched(root.join(rel), false).is_ignore(),
        Err(_) => false,
    }
}

fn build_overrides(
    root: &Path,
    exclude: &[String],
) -> Result<ignore::overrides::Override, FsError> {
    let mut ob = OverrideBuilder::new(root);
    for p in ALWAYS_EXCLUDE {
        ob.add(p)
            .map_err(|_| FsError::BadPattern((*p).to_string()))?;
    }
    for p in exclude {
        let pat = if p.starts_with('!') {
            p.trim_start_matches('!').to_string()
        } else {
            format!("!{p}")
        };
        ob.add(&pat).map_err(|_| FsError::BadPattern(p.clone()))?;
    }
    ob.build().map_err(|e| FsError::BadPattern(e.to_string()))
}

fn rel_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let s: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    if s.is_empty() {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    } else {
        s.join("/")
    }
}

fn load_one(
    root: &Path,
    path: &Path,
    rel: &str,
    kind: FileKind,
    ignored_by_vcs: bool,
    opts: &ReadOptions,
    out: &mut WorkspaceFiles,
) {
    match read_bounded(root, path, opts.max_file_bytes) {
        Ok(text) => out.files.push(SourceFile {
            path: rel.to_string(),
            kind,
            text,
            ignored_by_vcs,
            tracked_by_vcs: None,
        }),
        Err(reason) => {
            tracing::debug!(file = rel, ?reason, "skipping file");
            out.skipped.push((rel.to_string(), reason));
        }
    }
}

/// Read a file as UTF-8, refusing symlinks that resolve outside `root`, oversized and binary files.
pub fn read_bounded(root: &Path, path: &Path, max: usize) -> Result<String, SkipReason> {
    let meta = fs::symlink_metadata(path).map_err(|_| SkipReason::Unreadable)?;
    let real = if meta.file_type().is_symlink() {
        let target = path.canonicalize().map_err(|_| SkipReason::Unreadable)?;
        if !target.starts_with(root) {
            return Err(SkipReason::SymlinkOutsideWorkspace);
        }
        target
    } else {
        path.to_path_buf()
    };
    let len = fs::metadata(&real)
        .map_err(|_| SkipReason::Unreadable)?
        .len();
    if len > max as u64 {
        return Err(SkipReason::TooLarge(len));
    }
    let mut buf = Vec::with_capacity(len as usize);
    fs::File::open(&real)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut buf))
        .map_err(|_| SkipReason::Unreadable)?;
    if buf.len() > max {
        return Err(SkipReason::TooLarge(buf.len() as u64));
    }
    if buf.iter().take(8192).any(|b| *b == 0) {
        return Err(SkipReason::Binary);
    }
    String::from_utf8(buf).map_err(|_| SkipReason::NotUtf8)
}

/// Resolve a workspace-relative path, refusing anything that escapes `root`.
pub fn resolve_in_workspace(root: &Path, rel: &str) -> Result<PathBuf, FsError> {
    let candidate = root.join(rel);
    let parent = candidate.parent().unwrap_or(root);
    let canon_parent = parent.canonicalize().map_err(|e| FsError::Io {
        path: rel.into(),
        source: e,
    })?;
    let canon_root = root.canonicalize().map_err(|e| FsError::Io {
        path: root.display().to_string(),
        source: e,
    })?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(FsError::OutsideWorkspace(rel.into()));
    }
    let file = candidate
        .file_name()
        .ok_or_else(|| FsError::OutsideWorkspace(rel.into()))?;
    let full = canon_parent.join(file);
    if full.exists()
        && full
            .canonicalize()
            .map(|c| !c.starts_with(&canon_root))
            .unwrap_or(true)
    {
        return Err(FsError::OutsideWorkspace(rel.into()));
    }
    Ok(full)
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_domain::Profile;

    fn write(dir: &Path, rel: &str, content: &[u8]) {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    #[test]
    fn exclusion_check_matches_globs() {
        let root = Path::new("/ws");
        let ex = vec!["fixtures/**".to_string()];
        assert!(is_excluded(root, &ex, "fixtures/a/compose.yaml"));
        assert!(!is_excluded(root, &ex, "app/compose.yaml"));
        assert!(!is_excluded(root, &[], "fixtures/a/compose.yaml"));
    }

    #[test]
    fn discovers_and_respects_ignores() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        write(d, "compose.yaml", b"services: {}\n");
        write(d, ".env", b"A=1\n");
        write(d, ".gitignore", b".env\nbuild/\n");
        write(d, "build/app.yaml", b"a: 1\n");
        write(d, "node_modules/x/config.json", b"{}");
        write(d, "bin.json", b"{\0}");
        write(d, "src/main.rs", b"fn main(){}");
        let gate = CapabilityGate::for_profile(Profile::CliScan);
        let ws = read_workspace(&gate, d, &ReadOptions::default()).unwrap();
        let paths: Vec<_> = ws.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec![".env", "compose.yaml"]);
        assert!(ws.files[0].ignored_by_vcs);
        assert!(
            ws.skipped
                .iter()
                .any(|(p, r)| p == "bin.json" && *r == SkipReason::Binary)
        );
    }

    #[test]
    fn size_limit() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "big.yaml", &[b'a'; 100]);
        let gate = CapabilityGate::for_profile(Profile::CliScan);
        let opts = ReadOptions {
            max_file_bytes: 10,
            ..Default::default()
        };
        let ws = read_workspace(&gate, tmp.path(), &opts).unwrap();
        assert!(matches!(ws.skipped[0].1, SkipReason::TooLarge(_)));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_outside_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret.env", b"X=1\n");
        let tmp = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.env"),
            tmp.path().join("linked.env"),
        )
        .unwrap();
        let gate = CapabilityGate::for_profile(Profile::CliScan);
        let ws = read_workspace(&gate, tmp.path(), &ReadOptions::default()).unwrap();
        assert!(ws.files.is_empty());
        assert_eq!(ws.skipped[0].1, SkipReason::SymlinkOutsideWorkspace);
        assert!(resolve_in_workspace(tmp.path(), "../escape.txt").is_err());
    }

    #[test]
    fn gate_is_enforced() {
        let mut gate = CapabilityGate::for_profile(Profile::CliScan);
        gate.revoke(Capability::ReadWorkspace);
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            read_workspace(&gate, tmp.path(), &ReadOptions::default()),
            Err(FsError::Capability(_))
        ));
    }
}

/// Read a workspace-relative text file (gated). `Ok(None)` if it does not exist.
pub fn read_text(gate: &CapabilityGate, root: &Path, rel: &str) -> Result<Option<String>, FsError> {
    gate.require(Capability::ReadWorkspace)?;
    let p = resolve_in_workspace(root, rel)?;
    if !p.exists() {
        return Ok(None);
    }
    fs::read_to_string(&p).map(Some).map_err(|e| FsError::Io {
        path: rel.into(),
        source: e,
    })
}

/// Atomically write a workspace-relative file (gated by `WriteWorkspace`).
/// `private` restricts permissions to the owner (files holding secrets).
pub fn write_atomic(
    gate: &CapabilityGate,
    root: &Path,
    rel: &str,
    content: &str,
    private: bool,
) -> Result<(), FsError> {
    use std::io::Write;
    gate.require(Capability::WriteWorkspace)?;
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path.components().any(|c| {
            !matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )
        })
    {
        return Err(FsError::OutsideWorkspace(rel.into()));
    }
    let target = root.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| FsError::Io {
            path: rel.into(),
            source: e,
        })?;
    }
    let p = resolve_in_workspace(root, rel)?;
    let tmp = p.with_extension(format!("cg-tmp-{}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mode = if private {
            0o600
        } else {
            fs::metadata(&p)
                .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777)
                .unwrap_or(0o644)
        };
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = private;
    let io = |e| FsError::Io {
        path: rel.into(),
        source: e,
    };
    let mut f = opts.open(&tmp).map_err(io)?;
    f.write_all(content.as_bytes()).map_err(io)?;
    f.sync_all().map_err(io)?;
    drop(f);
    fs::rename(&tmp, &p).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        FsError::Io {
            path: rel.into(),
            source: e,
        }
    })
}

/// Remove a workspace-relative file (gated by `WriteWorkspace`).
pub fn remove_file(gate: &CapabilityGate, root: &Path, rel: &str) -> Result<(), FsError> {
    gate.require(Capability::WriteWorkspace)?;
    let p = resolve_in_workspace(root, rel)?;
    if p.exists() {
        fs::remove_file(&p).map_err(|e| FsError::Io {
            path: rel.into(),
            source: e,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use configguard_domain::Profile;

    #[test]
    fn write_requires_capability_and_is_atomic() {
        let tmp = tempfile::tempdir().unwrap();
        let scan = CapabilityGate::for_profile(Profile::CliScan);
        assert!(matches!(
            write_atomic(&scan, tmp.path(), "a.env", "x", true),
            Err(FsError::Capability(_))
        ));
        let apply = CapabilityGate::for_profile(Profile::ApprovedApply);
        write_atomic(&apply, tmp.path(), "dir/a.env", "SECRET=1\n", true).unwrap();
        assert_eq!(
            read_text(&apply, tmp.path(), "dir/a.env")
                .unwrap()
                .as_deref(),
            Some("SECRET=1\n")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(tmp.path().join("dir/a.env"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(write_atomic(&apply, tmp.path(), "../escape", "x", false).is_err());
        assert!(write_atomic(&apply, tmp.path(), "../../outside/dir/x", "x", false).is_err());
        assert!(!tmp.path().join("../../outside").exists());
        remove_file(&apply, tmp.path(), "dir/a.env").unwrap();
        assert!(
            read_text(&apply, tmp.path(), "dir/a.env")
                .unwrap()
                .is_none()
        );
    }
}
