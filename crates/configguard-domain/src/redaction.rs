//! Central redaction policy. Any text that may be shown to a user, written to
//! a log, a report, a plan or an LSP diagnostic passes through a [`Redactor`].

use crate::secret_value::{REDACTED, SecretValue};

/// Secrets shorter than this are not substring-redacted (too many false
/// replacements); they must never be rendered in the first place.
pub const MIN_REDACT_LEN: usize = 4;

/// Replaces every known secret occurrence in text with a placeholder.
#[derive(Debug, Default)]
pub struct Redactor {
    secrets: Vec<SecretValue>,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a secret. Duplicates are ignored.
    pub fn register(&mut self, secret: &SecretValue) {
        if secret.len() < MIN_REDACT_LEN || self.secrets.iter().any(|s| s.ct_eq(secret)) {
            return;
        }
        self.secrets.push(secret.duplicate());
        // Longest first so overlapping secrets are fully covered.
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    }

    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    pub fn redact(&self, text: &str) -> String {
        self.redact_except(text, |_| false)
    }

    /// Redact, skipping secrets for which `skip` returns true (used for
    /// structured reports built without values, where publicly-known
    /// dictionary words would otherwise mangle static text).
    pub fn redact_except(&self, text: &str, skip: impl Fn(&str) -> bool) -> String {
        let mut out = text.to_string();
        for s in self.secrets.iter().filter(|s| !skip(s.expose())) {
            let v = s.expose();
            if !out.contains(v) {
                continue;
            }
            out = if is_word_like(v) {
                replace_whole_words(&out, v)
            } else {
                out.replace(v, REDACTED)
            };
        }
        out
    }
}

/// Purely alphabetic secrets (`secret`, `admin`, `changeme`) are dictionary
/// words: redacting them inside longer words ("secrets", "administrator")
/// mangles text without protecting anything. They are replaced only as whole
/// words; any secret with a digit or symbol is replaced everywhere.
fn is_word_like(v: &str) -> bool {
    v.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn replace_whole_words(text: &str, word: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (i, _) in text.match_indices(word) {
        if i < last {
            continue;
        }
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        if before.is_some_and(is_word_char) || after.is_some_and(is_word_char) {
            continue;
        }
        out.push_str(&text[last..i]);
        out.push_str(REDACTED);
        last = i + word.len();
    }
    out.push_str(&text[last..]);
    out
}

/// Mask a value for display, keeping a short non-secret hint about its shape:
/// e.g. `"ad•••••• (8 chars)"` style hints are *not* used because prefixes leak
/// entropy for short secrets. Only the length class is shown.
pub fn mask(secret: &SecretValue) -> String {
    let len = secret.len();
    let class = match len {
        0 => "empty",
        1..=7 => "<8 chars",
        8..=15 => "8-15 chars",
        16..=31 => "16-31 chars",
        _ => "32+ chars",
    };
    format!("{REDACTED} ({class})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn redacts_registered_secrets() {
        let mut r = Redactor::new();
        r.register(&SecretValue::new("supersecret"));
        r.register(&SecretValue::new("secret")); // overlapping, shorter
        let out = r.redact("pw=supersecret other=secret");
        assert_eq!(out, "pw=[REDACTED] other=[REDACTED]");
    }

    #[test]
    fn mask_hides_content() {
        let m = mask(&SecretValue::new("admin123"));
        assert!(!m.contains("admin"));
        assert!(m.contains("8-15"));
    }

    #[test]
    fn dictionary_word_secrets_do_not_mangle_longer_words() {
        let mut r = Redactor::new();
        r.register(&SecretValue::new("secret"));
        r.register(&SecretValue::new("admin1"));
        let out = r.redact("# local secrets; ${{ secrets.X }} JWT=secret url=a:secret@h x_admin1y");
        assert_eq!(
            out,
            "# local secrets; ${{ secrets.X }} JWT=[REDACTED] url=a:[REDACTED]@h x_[REDACTED]y"
        );
    }

    proptest! {
        #[test]
        fn word_like_secrets_are_redacted_as_words(secret in "[a-zA-Z]{4,32}", prefix in "[ =:@/\"']{0,3}", suffix in "[ =:@/\"']{1,3}") {
            let mut r = Redactor::new();
            r.register(&SecretValue::new(secret.clone()));
            let out = r.redact(&format!("{prefix}{secret}{suffix}{secret}"));
            prop_assert!(!out.contains(&secret) || REDACTED.contains(&secret));
        }

        #[test]
        fn redacted_output_never_contains_secret(secret in "[a-zA-Z0-9]{0,16}[0-9][a-zA-Z0-9]{3,15}", prefix in ".{0,20}", suffix in ".{0,20}") {
            let mut r = Redactor::new();
            r.register(&SecretValue::new(secret.clone()));
            let out = r.redact(&format!("{prefix}{secret}{suffix}{secret}"));
            prop_assert!(!out.contains(&secret) || REDACTED.contains(&secret));
        }
    }
}
