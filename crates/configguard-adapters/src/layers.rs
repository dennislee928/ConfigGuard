//! Hardened image layer reading (THREAT_MODEL: path traversal, decompression
//! bombs, symlinks). Layers are read in memory only — nothing is written to
//! disk — and only small text files of interest are kept.

use std::collections::BTreeMap;
use std::io::{Read, Take};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct LayerLimits {
    /// Max decompressed bytes read across all layers.
    pub max_total_bytes: u64,
    /// Max number of tar entries across all layers.
    pub max_entries: usize,
    /// Max size of a single kept file.
    pub max_file_bytes: u64,
    /// Max number of kept files.
    pub max_kept_files: usize,
    pub timeout: Duration,
}

impl Default for LayerLimits {
    fn default() -> Self {
        LayerLimits {
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_entries: 300_000,
            max_file_bytes: 256 * 1024,
            max_kept_files: 2_000,
            timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LayerError {
    #[error("layer data exceeds the {0} byte decompression limit")]
    TooLarge(u64),
    #[error("layer exceeds the {0} entry limit")]
    TooManyEntries(usize),
    #[error("layer extraction timed out")]
    Timeout,
    #[error("malformed layer archive: {0}")]
    Malformed(String),
}

/// Files collected from an image filesystem.
#[derive(Debug, Default)]
pub struct LayerFiles {
    pub files: BTreeMap<String, String>,
    pub symlinks: BTreeMap<String, String>,
    pub entries_seen: usize,
    pub bytes_seen: u64,
}

impl LayerFiles {
    /// Resolve symlinks for `path` (bounded) to a kept file path.
    pub fn resolve(&self, path: &str) -> Option<String> {
        let mut p = normalize(path)?;
        for _ in 0..8 {
            if self.files.contains_key(&p) {
                return Some(p);
            }
            let target = self.symlinks.get(&p)?;
            let joined = if target.starts_with('/') {
                target.clone()
            } else {
                let dir = p.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                format!("{dir}/{target}")
            };
            p = normalize(&joined)?;
        }
        None
    }
}

/// Normalize an archive path to an absolute path, refusing escapes.
pub fn normalize(raw: &str) -> Option<String> {
    let mut parts: Vec<&str> = vec![];
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

/// Decide whether a file is worth keeping.
pub type Selector<'a> = dyn Fn(&str, &[u8]) -> bool + 'a;

/// Default selector: shell scripts (by extension or shebang) and explicitly wanted paths.
pub fn script_selector(wanted: Vec<String>) -> impl Fn(&str, &[u8]) -> bool {
    move |path: &str, head: &[u8]| {
        wanted.iter().any(|w| w == path)
            || path.ends_with(".sh")
            || head.starts_with(b"#!/bin/sh")
            || head.starts_with(b"#!/bin/bash")
            || head.starts_with(b"#!/usr/bin/env bash")
            || head.starts_with(b"#!/usr/bin/env sh")
    }
}

struct Budget {
    started: Instant,
    limits: LayerLimits,
}

/// Apply one layer (gzip-compressed or plain tar) on top of `acc`.
pub fn apply_layer(
    bytes: &[u8],
    acc: &mut LayerFiles,
    limits: &LayerLimits,
    select: &Selector<'_>,
) -> Result<(), LayerError> {
    let budget = Budget {
        started: Instant::now(),
        limits: limits.clone(),
    };
    let remaining = limits.max_total_bytes.saturating_sub(acc.bytes_seen);
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let reader = GzDecoder::new(bytes).take(remaining + 1);
        read_tar(reader, acc, &budget, select)
    } else {
        read_tar(bytes.take(remaining + 1), acc, &budget, select)
    }
}

fn read_tar<R: Read>(
    reader: Take<R>,
    acc: &mut LayerFiles,
    b: &Budget,
    select: &Selector<'_>,
) -> Result<(), LayerError> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| LayerError::Malformed(e.to_string()))?;
    for entry in entries {
        if b.started.elapsed() > b.limits.timeout {
            return Err(LayerError::Timeout);
        }
        let mut entry = entry.map_err(|e| LayerError::Malformed(e.to_string()))?;
        acc.entries_seen += 1;
        if acc.entries_seen > b.limits.max_entries {
            return Err(LayerError::TooManyEntries(b.limits.max_entries));
        }
        let size = entry.header().size().unwrap_or(0);
        acc.bytes_seen += size;
        if acc.bytes_seen > b.limits.max_total_bytes {
            return Err(LayerError::TooLarge(b.limits.max_total_bytes));
        }
        let raw_path = match entry.path() {
            Ok(p) => p.to_string_lossy().to_string(),
            Err(_) => continue,
        };
        let name = raw_path.rsplit('/').next().unwrap_or("");
        // OCI whiteouts.
        if name == ".wh..wh..opq" {
            if let Some(dir) = normalize(raw_path.trim_end_matches(name)) {
                let prefix = format!("{dir}/");
                acc.files.retain(|k, _| !k.starts_with(&prefix));
                acc.symlinks.retain(|k, _| !k.starts_with(&prefix));
            }
            continue;
        }
        if let Some(hidden) = name.strip_prefix(".wh.") {
            let dir = raw_path.trim_end_matches(name);
            if let Some(p) = normalize(&format!("{dir}{hidden}")) {
                acc.files.remove(&p);
                acc.symlinks.remove(&p);
            }
            continue;
        }
        let Some(path) = normalize(&raw_path) else {
            continue;
        };
        let kind = entry.header().entry_type();
        if kind.is_symlink() {
            if let Ok(Some(target)) = entry.link_name() {
                acc.symlinks
                    .insert(path, target.to_string_lossy().to_string());
            }
            continue;
        }
        if !kind.is_file()
            || size > b.limits.max_file_bytes
            || acc.files.len() >= b.limits.max_kept_files
        {
            continue;
        }
        let mut buf = Vec::with_capacity(size as usize);
        if entry
            .by_ref()
            .take(b.limits.max_file_bytes)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if buf.iter().take(4096).any(|c| *c == 0) || !select(&path, &buf[..buf.len().min(64)]) {
            continue;
        }
        if let Ok(text) = String::from_utf8(buf) {
            acc.symlinks.remove(&path);
            acc.files.insert(path, text);
        }
    }
    Ok(())
}

/// Search every regular file (up to `limits.max_file_bytes * 16`) of one layer
/// for any of `needles`. Returns matching paths (never the values).
pub fn find_values_in_layer(
    bytes: &[u8],
    needles: &[&[u8]],
    limits: &LayerLimits,
    seen: &mut LayerFiles,
) -> Result<Vec<String>, LayerError> {
    let remaining = limits.max_total_bytes.saturating_sub(seen.bytes_seen);
    let started = Instant::now();
    let mut hits = vec![];
    let reader: Box<dyn Read> = if bytes.starts_with(&[0x1f, 0x8b]) {
        Box::new(GzDecoder::new(bytes).take(remaining + 1))
    } else {
        Box::new(bytes.take(remaining + 1))
    };
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| LayerError::Malformed(e.to_string()))?;
    for entry in entries {
        if started.elapsed() > limits.timeout {
            return Err(LayerError::Timeout);
        }
        let mut entry = entry.map_err(|e| LayerError::Malformed(e.to_string()))?;
        seen.entries_seen += 1;
        if seen.entries_seen > limits.max_entries {
            return Err(LayerError::TooManyEntries(limits.max_entries));
        }
        let size = entry.header().size().unwrap_or(0);
        seen.bytes_seen += size;
        if seen.bytes_seen > limits.max_total_bytes {
            return Err(LayerError::TooLarge(limits.max_total_bytes));
        }
        if !entry.header().entry_type().is_file() || size > limits.max_file_bytes * 16 {
            continue;
        }
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut buf = Vec::with_capacity(size as usize);
        if entry.read_to_end(&mut buf).is_err() {
            continue;
        }
        if needles
            .iter()
            .any(|n| !n.is_empty() && buf.windows(n.len()).any(|w| w == *n))
        {
            hits.push(normalize(&path).unwrap_or(path));
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_with(entries: &[(&str, &[u8])], links: &[(&str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (p, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_entry_type(tar::EntryType::Regular);
            // set_path refuses `..`; write raw name bytes to test traversal handling.
            let name = p.as_bytes();
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        for (p, target) in links {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, p, target).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn keeps_scripts_and_resolves_symlinks() {
        let layer = tar_with(
            &[
                (
                    "usr/local/bin/docker-entrypoint.sh",
                    b"#!/bin/sh\nexec \"$@\"\n",
                ),
                ("etc/passwd", b"root:x:0:0\n"),
            ],
            &[("entrypoint.sh", "usr/local/bin/docker-entrypoint.sh")],
        );
        let mut acc = LayerFiles::default();
        let sel = script_selector(vec![]);
        apply_layer(&layer, &mut acc, &LayerLimits::default(), &sel).unwrap();
        assert!(
            acc.files
                .contains_key("/usr/local/bin/docker-entrypoint.sh")
        );
        assert!(!acc.files.contains_key("/etc/passwd"));
        assert_eq!(
            acc.resolve("/entrypoint.sh").as_deref(),
            Some("/usr/local/bin/docker-entrypoint.sh")
        );
    }

    #[test]
    fn traversal_and_whiteouts() {
        let l1 = tar_with(
            &[
                ("../../escape.sh", b"#!/bin/sh\n"),
                ("opt/a.sh", b"#!/bin/sh\n"),
            ],
            &[],
        );
        let l2 = tar_with(&[("opt/.wh.a.sh", b"")], &[]);
        let mut acc = LayerFiles::default();
        let sel = script_selector(vec![]);
        apply_layer(&l1, &mut acc, &LayerLimits::default(), &sel).unwrap();
        assert!(acc.files.keys().all(|k| !k.contains("..")));
        assert!(
            !acc.files.contains_key("/escape.sh"),
            "paths escaping the root are dropped"
        );
        assert!(acc.files.contains_key("/opt/a.sh"));
        apply_layer(&l2, &mut acc, &LayerLimits::default(), &sel).unwrap();
        assert!(!acc.files.contains_key("/opt/a.sh"));
    }

    #[test]
    fn decompression_bomb_is_limited() {
        let big = vec![b'a'; 4096];
        let layer = tar_with(&[("x.sh", &big)], &[]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        std::io::Write::write_all(&mut gz, &layer).unwrap();
        let gz = gz.finish().unwrap();
        let limits = LayerLimits {
            max_total_bytes: 1000,
            ..Default::default()
        };
        let mut acc = LayerFiles::default();
        let sel = script_selector(vec![]);
        assert!(apply_layer(&gz, &mut acc, &limits, &sel).is_err());
    }

    #[test]
    fn finds_values_anywhere() {
        let layer = tar_with(
            &[
                ("etc/leak", b"x=Zq81vN2pLx0RtYc7\n"),
                ("bin/app", b"\0\x01binary Zq81vN2pLx0RtYc7"),
            ],
            &[],
        );
        let mut seen = LayerFiles::default();
        let hits = find_values_in_layer(
            &layer,
            &[b"Zq81vN2pLx0RtYc7"],
            &LayerLimits::default(),
            &mut seen,
        )
        .unwrap();
        assert_eq!(hits, vec!["/etc/leak", "/bin/app"]);
        let none = find_values_in_layer(
            &layer,
            &[b"absent-value"],
            &LayerLimits::default(),
            &mut LayerFiles::default(),
        )
        .unwrap();
        assert!(none.is_empty());
    }
}
