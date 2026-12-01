//! Lossless text edits. Every edit replaces exactly one source range; all
//! other bytes (comments, formatting, ordering) are preserved. Each edit
//! carries a fingerprint of the text it expects to replace so stale edits are
//! rejected instead of corrupting files (TOCTOU protection at the edit level).

use std::ops::Range;

use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub range: Range<usize>,
    /// SHA-256 (hex) of the text currently in `range`.
    pub expected_sha256: String,
    pub replacement: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PatchError {
    #[error("edit range {0:?} is outside the file")]
    OutOfBounds(Range<usize>),
    #[error("edits overlap at {0:?}")]
    Overlap(Range<usize>),
    #[error("file content changed at {0:?}; refusing to apply a stale edit")]
    Stale(Range<usize>),
    #[error("edit range {0:?} is not on a UTF-8 boundary")]
    NotCharBoundary(Range<usize>),
}

pub fn sha256_hex(s: &str) -> String {
    hex_encode(&Sha256::digest(s.as_bytes()))
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl TextEdit {
    /// Create an edit for `range` of `text`, capturing the current content hash.
    pub fn new(text: &str, range: Range<usize>, replacement: impl Into<String>) -> TextEdit {
        let current = text.get(range.clone()).unwrap_or_default();
        TextEdit {
            expected_sha256: sha256_hex(current),
            range,
            replacement: replacement.into(),
        }
    }

    /// Insertion at a position (empty range).
    pub fn insert(text: &str, at: usize, content: impl Into<String>) -> TextEdit {
        TextEdit::new(text, at..at, content)
    }
}

/// Apply non-overlapping edits atomically: either all apply or none.
pub fn apply_edits(text: &str, edits: &[TextEdit]) -> Result<String, PatchError> {
    let mut sorted: Vec<&TextEdit> = edits.iter().collect();
    sorted.sort_by_key(|e| (e.range.start, e.range.end));
    let mut prev_end = 0usize;
    for (i, e) in sorted.iter().enumerate() {
        if e.range.end > text.len() || e.range.start > e.range.end {
            return Err(PatchError::OutOfBounds(e.range.clone()));
        }
        if !text.is_char_boundary(e.range.start) || !text.is_char_boundary(e.range.end) {
            return Err(PatchError::NotCharBoundary(e.range.clone()));
        }
        if i > 0 && e.range.start < prev_end {
            return Err(PatchError::Overlap(e.range.clone()));
        }
        if sha256_hex(&text[e.range.clone()]) != e.expected_sha256 {
            return Err(PatchError::Stale(e.range.clone()));
        }
        prev_end = e.range.end;
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for e in sorted {
        out.push_str(&text[cursor..e.range.start]);
        out.push_str(&e.replacement);
        cursor = e.range.end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

/// Render a value for a YAML plain/double-quoted position. Values that need
/// quoting get double quotes with escapes; `$` is escaped as `$$` when
/// `compose_escape` is set (so Compose does not interpolate it).
pub fn yaml_scalar(value: &str, compose_escape: bool) -> String {
    let v = if compose_escape {
        value.replace('$', "$$")
    } else {
        value.to_string()
    };
    let plain_ok = !v.is_empty()
        && v.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '$' | '{' | '}')
        })
        && !v.starts_with(['-', '{', '}'])
        && !matches!(
            v.as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "~"
        )
        && v.parse::<f64>().is_err();
    if plain_ok {
        v
    } else {
        let escaped = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!("\"{escaped}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::parse_yaml;
    use proptest::prelude::*;

    #[test]
    fn applies_and_preserves_everything_else() {
        let text =
            "# keep me\nservices:\n  db:\n    environment:\n      DB_PASSWORD: admin123 # weak\n";
        let start = text.find("admin123").unwrap();
        let edit = TextEdit::new(text, start..start + 8, "${DB_PASSWORD:?set DB_PASSWORD}");
        let out = apply_edits(text, &[edit]).unwrap();
        assert_eq!(
            out,
            "# keep me\nservices:\n  db:\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD:?set DB_PASSWORD} # weak\n"
        );
    }

    #[test]
    fn rejects_stale_and_overlapping() {
        let text = "a: 1\nb: 2\n";
        let e = TextEdit::new(text, 3..4, "9");
        assert_eq!(
            apply_edits("a: 7\nb: 2\n", std::slice::from_ref(&e)),
            Err(PatchError::Stale(3..4))
        );
        let e2 = TextEdit::new(text, 2..4, "x");
        assert!(matches!(
            apply_edits(text, &[e, e2]),
            Err(PatchError::Overlap(_))
        ));
        assert!(matches!(
            apply_edits(text, &[TextEdit::new(text, 3..40, "x")]),
            Err(PatchError::OutOfBounds(_))
        ));
    }

    #[test]
    fn yaml_quoting() {
        assert_eq!(yaml_scalar("abc123", false), "abc123");
        assert_eq!(yaml_scalar("true", false), "\"true\"");
        assert_eq!(yaml_scalar("1234", false), "\"1234\"");
        assert_eq!(yaml_scalar("a b#c", false), "\"a b#c\"");
        assert_eq!(yaml_scalar("p$w", true), "p$$w");
        assert_eq!(yaml_scalar("a:", false), "\"a:\"");
        assert_eq!(yaml_scalar("postgres://u@h", false), "\"postgres://u@h\"");
    }

    proptest! {
        /// Round trip: replacing a scalar with a generated value keeps the YAML valid,
        /// yields the new value, and leaves every other byte untouched.
        #[test]
        fn yaml_value_roundtrip(value in "[ -~]{1,40}") {
            let text = "# c\nkey: old-value   # trailing\nother: 1\n";
            let start = text.find("old-value").unwrap();
            let rendered = yaml_scalar(&value, false);
            let out = apply_edits(text, &[TextEdit::new(text, start..start + 9, rendered.clone())]).unwrap();
            prop_assert!(out.starts_with("# c\nkey: "));
            prop_assert!(out.ends_with("   # trailing\nother: 1\n"));
            let root = parse_yaml("t.yaml", &out).unwrap().remove(0);
            prop_assert_eq!(root.get("key").unwrap().as_scalar().unwrap(), value.as_str());
            prop_assert_eq!(root.get("other").unwrap().as_scalar().unwrap(), "1");
        }
    }
}
