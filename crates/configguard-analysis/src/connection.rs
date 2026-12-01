//! Credentials embedded in connection strings (`scheme://user:pass@host/...`).

use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedCredential {
    pub scheme: String,
    pub user: String,
    /// Byte range of the password inside the value.
    pub password: Range<usize>,
}

/// Find `scheme://user:password@` in a value. Returns `None` if no password is embedded.
pub fn embedded_credential(value: &str) -> Option<EmbeddedCredential> {
    let sep = value.find("://")?;
    let scheme = &value[..sep];
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest_start = sep + 3;
    let rest = &value[rest_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at = authority.rfind('@')?;
    let userinfo = &authority[..at];
    let colon = userinfo.find(':')?;
    let pw_start = rest_start + colon + 1;
    let pw_end = rest_start + at;
    if pw_end <= pw_start {
        return None;
    }
    Some(EmbeddedCredential {
        scheme: scheme.to_ascii_lowercase(),
        user: userinfo[..colon].to_string(),
        password: pw_start..pw_end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_password() {
        let v = "postgres://admin:admin123@db:5432/app";
        let c = embedded_credential(v).unwrap();
        assert_eq!(c.scheme, "postgres");
        assert_eq!(c.user, "admin");
        assert_eq!(&v[c.password], "admin123");
        assert!(embedded_credential("https://example.com/path").is_none());
        assert!(embedded_credential("redis://:pw@cache:6379").is_some());
        assert!(embedded_credential("mysql://user@host").is_none());
        assert!(embedded_credential("no scheme").is_none());
    }
}
