//! Digest-bound intelligence cache (SQLite). Only contracts for subjects with
//! a content digest are cached, keyed by digest + analysis version + depth, so
//! a tag moving to new content can never return a stale contract
//! (THREAT_MODEL: cache poisoning). Contracts contain no secret values.

use std::path::{Path, PathBuf};

use configguard_domain::CredentialContract;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cache database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("cache serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cache directory error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
pub struct ContractCache {
    conn: Connection,
}

/// Default cache location: `$CONFIGGUARD_CACHE_DIR`, else the platform cache dir.
pub fn default_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("CONFIGGUARD_CACHE_DIR") {
        return Some(PathBuf::from(d));
    }
    if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Caches/configguard"))
    } else if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(|h| PathBuf::from(h).join("configguard").join("cache"))
    } else {
        std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .map(|p| p.join("configguard"))
    }
}

fn key(digest: &str, analysis_version: &str, deep: bool) -> String {
    format!(
        "{digest}|v{analysis_version}|{}",
        if deep { "deep" } else { "meta" }
    )
}

impl ContractCache {
    pub fn open(dir: &Path) -> Result<ContractCache, CacheError> {
        std::fs::create_dir_all(dir)?;
        Self::with_connection(Connection::open(dir.join("intelligence.sqlite3"))?)
    }

    pub fn in_memory() -> Result<ContractCache, CacheError> {
        Self::with_connection(Connection::open_in_memory()?)
    }

    fn with_connection(conn: Connection) -> Result<ContractCache, CacheError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS contracts (
                key TEXT PRIMARY KEY,
                digest TEXT NOT NULL,
                contract TEXT NOT NULL,
                created INTEGER NOT NULL
            );",
        )?;
        Ok(ContractCache { conn })
    }

    pub fn get(
        &self,
        digest: &str,
        analysis_version: &str,
        deep: bool,
    ) -> Result<Option<CredentialContract>, CacheError> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT contract FROM contracts WHERE key = ?1",
                params![key(digest, analysis_version, deep)],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            Some(json) => {
                let c: CredentialContract = serde_json::from_str(&json)?;
                // Defense in depth: the stored subject must match the requested digest.
                Ok((c.subject.digest.as_deref() == Some(digest)).then_some(c))
            }
            None => Ok(None),
        }
    }

    pub fn put(&self, contract: &CredentialContract, deep: bool) -> Result<(), CacheError> {
        let Some(digest) = &contract.subject.digest else {
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.conn.execute(
            "INSERT OR REPLACE INTO contracts (key, digest, contract, created) VALUES (?1, ?2, ?3, ?4)",
            params![key(digest, &contract.analysis_version, deep), digest, serde_json::to_string(contract)?, now],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_domain::ImageIdentity;

    fn contract(digest: Option<&str>) -> CredentialContract {
        CredentialContract {
            subject: ImageIdentity {
                reference: "docker.io/library/x:1".into(),
                digest: digest.map(str::to_string),
                platform: None,
            },
            provenance: None,
            credentials: vec![],
            claims: vec![],
            evidence_levels: vec!["L1".into()],
            analysis_version: "1".into(),
        }
    }

    #[test]
    fn digest_bound_roundtrip() {
        let c = ContractCache::in_memory().unwrap();
        c.put(&contract(Some("sha256:aa")), false).unwrap();
        assert!(c.get("sha256:aa", "1", false).unwrap().is_some());
        assert!(
            c.get("sha256:aa", "2", false).unwrap().is_none(),
            "analysis version bump invalidates"
        );
        assert!(
            c.get("sha256:aa", "1", true).unwrap().is_none(),
            "depth is part of the key"
        );
        assert!(c.get("sha256:bb", "1", false).unwrap().is_none());
        c.put(&contract(None), false).unwrap(); // not cached without digest
    }
}
