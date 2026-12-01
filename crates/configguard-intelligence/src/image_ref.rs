//! OCI image reference parsing and normalization.

use std::fmt;

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageRef {
    /// Registry host (and optional port), e.g. `docker.io`, `ghcr.io`, `localhost:5000`.
    pub registry: String,
    /// Repository path, e.g. `library/redis`.
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RefError {
    #[error("empty image reference")]
    Empty,
    #[error("image reference `{0}` contains unresolved variables")]
    Unresolved(String),
    #[error("invalid image reference `{0}`")]
    Invalid(String),
}

impl ImageRef {
    pub fn parse(input: &str) -> Result<ImageRef, RefError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(RefError::Empty);
        }
        if s.contains('$') {
            return Err(RefError::Unresolved(s.to_string()));
        }
        if s.contains(char::is_whitespace) || s.contains("://") {
            return Err(RefError::Invalid(s.to_string()));
        }
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) if d.contains(':') => (r, Some(d.to_string())),
            Some(_) => return Err(RefError::Invalid(s.to_string())),
            None => (s, None),
        };
        // A tag is after the last ':' that comes after the last '/'.
        let last_slash = rest.rfind('/').map(|i| i + 1).unwrap_or(0);
        let (name, tag) = match rest[last_slash..].rfind(':') {
            Some(i) => (
                &rest[..last_slash + i],
                Some(rest[last_slash + i + 1..].to_string()),
            ),
            None => (rest, None),
        };
        let mut parts: Vec<&str> = name.split('/').collect();
        let registry = if parts.len() > 1
            && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost")
        {
            parts.remove(0).to_string()
        } else {
            "docker.io".to_string()
        };
        let mut repository = parts.join("/");
        if repository.is_empty()
            || !repository.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/')
            })
        {
            return Err(RefError::Invalid(s.to_string()));
        }
        if registry == "docker.io" && !repository.contains('/') {
            repository = format!("library/{repository}");
        }
        let tag = if tag.is_none() && digest.is_none() {
            Some("latest".to_string())
        } else {
            tag
        };
        Ok(ImageRef {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Hosts on loopback / private names (used by the network policy).
    pub fn is_local_registry(&self) -> bool {
        let host = self.registry.split(':').next().unwrap_or("");
        host == "localhost"
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.starts_with("127.")
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(t) = &self.tag {
            write!(f, ":{t}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(
            ImageRef::parse("redis").unwrap().to_string(),
            "docker.io/library/redis:latest"
        );
        assert_eq!(
            ImageRef::parse("redis:7-alpine").unwrap().to_string(),
            "docker.io/library/redis:7-alpine"
        );
        assert_eq!(
            ImageRef::parse("bitnami/redis:7").unwrap().to_string(),
            "docker.io/bitnami/redis:7"
        );
        let g = ImageRef::parse("ghcr.io/vendor/custom-service:1.2").unwrap();
        assert_eq!(
            (g.registry.as_str(), g.repository.as_str()),
            ("ghcr.io", "vendor/custom-service")
        );
        let l = ImageRef::parse("localhost:5000/app").unwrap();
        assert_eq!(l.registry, "localhost:5000");
        assert!(l.is_local_registry());
        let d = ImageRef::parse("quay.io/example/app@sha256:abcd").unwrap();
        assert_eq!(d.digest.as_deref(), Some("sha256:abcd"));
        assert_eq!(d.tag, None);
    }

    #[test]
    fn rejects() {
        assert_eq!(ImageRef::parse(""), Err(RefError::Empty));
        assert!(matches!(
            ImageRef::parse("app:${TAG}"),
            Err(RefError::Unresolved(_))
        ));
        assert!(ImageRef::parse("Upper/Case").is_err());
        assert!(ImageRef::parse("https://evil/x").is_err());
    }
}
