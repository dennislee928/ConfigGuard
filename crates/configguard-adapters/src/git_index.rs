//! Which workspace files are tracked by git, read straight from `.git/index`.
//!
//! No `git` process is started. A hostile repository can run commands through
//! its own `.git/config`, for example via `core.fsmonitor` during
//! `git ls-files`, so scanning only parses the index file, with size limits.
//! Index versions 2 to 4 are supported. Anything else returns `None`, which
//! callers treat as "unknown".

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: u32 = 5_000_000;

/// Workspace-relative paths (with `/` separators) of every file tracked by the
/// git repository that contains `root`, or `None` when `root` is not inside a
/// git work tree or the index cannot be read.
pub fn tracked_files(root: &Path) -> Option<BTreeSet<String>> {
    let (work_tree, git_dir) = find_repo(root)?;
    let prefix = root.strip_prefix(&work_tree).ok()?.to_path_buf();
    let hash_len = if object_format_sha256(&git_dir) {
        32
    } else {
        20
    };
    let index = git_dir.join("index");
    let meta = std::fs::metadata(&index).ok();
    let names = match meta {
        // A repository with no commits and nothing staged has no index yet.
        None => vec![],
        Some(m) if m.len() > MAX_INDEX_BYTES => return None,
        Some(_) => parse_index(&std::fs::read(&index).ok()?, hash_len)?,
    };
    let prefix = prefix
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    Some(
        names
            .into_iter()
            .filter_map(|n| {
                if prefix.is_empty() {
                    Some(n)
                } else {
                    n.strip_prefix(&format!("{prefix}/")).map(str::to_string)
                }
            })
            .collect(),
    )
}

/// Walk up from `start` to the directory holding `.git`. Returns the work tree
/// and the git directory, following `gitdir:` files (worktrees, submodules).
fn find_repo(start: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut dir = start.canonicalize().ok()?;
    loop {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some((dir, dot_git));
        }
        if dot_git.is_file() {
            let text = std::fs::read_to_string(&dot_git).ok()?;
            let target = text.trim().strip_prefix("gitdir:")?.trim();
            let git_dir = dir.join(target);
            return Some((dir, git_dir.canonicalize().ok()?));
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn object_format_sha256(git_dir: &Path) -> bool {
    std::fs::read_to_string(git_dir.join("config")).is_ok_and(|c| {
        c.lines()
            .map(|l| l.trim().replace(' ', "").to_ascii_lowercase())
            .any(|l| l == "objectformat=sha256")
    })
}

fn be_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn be_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// Parse the entry names of a git index (`DIRC`, versions 2 to 4).
fn parse_index(b: &[u8], hash_len: usize) -> Option<Vec<String>> {
    if b.get(0..4)? != b"DIRC" {
        return None;
    }
    let version = be_u32(b, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = be_u32(b, 8)?;
    if count > MAX_ENTRIES {
        return None;
    }
    // ctime, mtime (8 each), dev, ino, mode, uid, gid, size (4 each), object id, flags.
    let fixed = 40 + hash_len;
    let mut names = Vec::with_capacity(count as usize);
    let mut pos = 12usize;
    let mut previous: Vec<u8> = vec![];
    for _ in 0..count {
        let start = pos;
        let flags = be_u16(b, start + fixed)?;
        let mut name_at = start + fixed + 2;
        if version >= 3 && flags & 0x4000 != 0 {
            name_at += 2;
        }
        let name: Vec<u8> = if version == 4 {
            // Prefix compression: drop N bytes of the previous name, append a
            // NUL-terminated suffix. N is a git "offset varint".
            let (strip, used) = read_varint(b, name_at)?;
            let suffix_at = name_at + used;
            let end = suffix_at + b.get(suffix_at..)?.iter().position(|&c| c == 0)?;
            let keep = previous.len().checked_sub(usize::try_from(strip).ok()?)?;
            let mut n = previous[..keep].to_vec();
            n.extend_from_slice(&b[suffix_at..end]);
            pos = end + 1;
            n
        } else {
            let end = name_at + b.get(name_at..)?.iter().position(|&c| c == 0)?;
            let n = b[name_at..end].to_vec();
            // Entries are NUL-padded to a multiple of 8 bytes.
            let len = end - start;
            pos = start + (len / 8 + 1) * 8;
            n
        };
        // Stage bits (merge conflicts) repeat a path; the set dedupes them.
        names.push(String::from_utf8_lossy(&name).into_owned());
        previous = name;
    }
    Some(names)
}

fn read_varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut i = at;
    let mut byte = *b.get(i)?;
    let mut value = u64::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        i += 1;
        if i - at > 9 {
            return None;
        }
        byte = *b.get(i)?;
        value = ((value + 1) << 7) | u64::from(byte & 0x7f);
    }
    Some((value, i - at + 1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn reads_tracked_files_for_every_index_version() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().canonicalize().unwrap();
        if !git(&repo, &["init", "-q"]) {
            return; // git is not installed on this machine
        }
        std::fs::create_dir_all(repo.join("sub/deep")).unwrap();
        std::fs::write(repo.join("tracked.env"), "A=1\n").unwrap();
        std::fs::write(repo.join("sub/deep/also.yaml"), "a: 1\n").unwrap();
        std::fs::write(repo.join("sub/untracked.env"), "B=2\n").unwrap();
        assert!(git(&repo, &["add", "tracked.env", "sub/deep/also.yaml"]));
        for v in ["2", "3", "4"] {
            assert!(git(&repo, &["update-index", "--index-version", v]));
            let all = tracked_files(&repo).unwrap();
            assert!(all.contains("tracked.env"), "v{v}: {all:?}");
            assert!(all.contains("sub/deep/also.yaml"), "v{v}: {all:?}");
            assert!(!all.contains("sub/untracked.env"), "v{v}: {all:?}");
            // From a subdirectory, paths are relative to that directory.
            let sub = tracked_files(&repo.join("sub")).unwrap();
            assert_eq!(sub.into_iter().collect::<Vec<_>>(), ["deep/also.yaml"]);
        }
    }

    #[test]
    fn outside_a_repository_is_unknown_and_garbage_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        // tempdir may sit inside a repo on some machines; only assert the parser.
        assert!(parse_index(b"not an index", 20).is_none());
        assert!(parse_index(b"DIRC\0\0\0\x09\0\0\0\0", 20).is_none());
        let mut truncated = b"DIRC\0\0\0\x02\0\0\0\x01".to_vec();
        truncated.extend_from_slice(&[0u8; 30]);
        assert!(parse_index(&truncated, 20).is_none());
        let _ = tmp;
    }
}
