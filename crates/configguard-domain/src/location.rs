use std::fmt;
use std::ops::Range;

use serde::{Deserialize, Serialize};

/// A source location. `line` and `column` are 1-based; `byte_range` is 0-based
/// into the original (unmodified) file contents.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Path relative to the workspace root, using `/` separators.
    pub file: String,
    pub byte_range: Range<usize>,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
}

impl SourceSpan {
    /// Build a span from byte offsets by computing line/column positions in `text`.
    pub fn from_offsets(file: impl Into<String>, text: &str, range: Range<usize>) -> Self {
        let (line, column) = line_col(text, range.start);
        let (end_line, end_column) = line_col(text, range.end);
        SourceSpan {
            file: file.into(),
            byte_range: range,
            line,
            column,
            end_line,
            end_column,
        }
    }
}

/// 1-based line and column (in characters) for a byte offset.
pub fn line_col(text: &str, offset: usize) -> (u32, u32) {
    let offset = offset.min(text.len());
    let before = &text[..floor_char_boundary(text, offset)];
    let line = before.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let column = before[line_start..].chars().count() as u32 + 1;
    (line, column)
}

fn floor_char_boundary(text: &str, mut idx: usize) -> usize {
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

impl fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_line_col() {
        let text = "a: 1\nbb: secret\n";
        let start = text.find("secret").unwrap();
        let span = SourceSpan::from_offsets("x.yaml", text, start..start + 6);
        assert_eq!((span.line, span.column), (2, 5));
        assert_eq!((span.end_line, span.end_column), (2, 11));
        assert_eq!(span.to_string(), "x.yaml:2:5");
    }

    #[test]
    fn handles_multibyte() {
        let text = "é: x";
        assert_eq!(line_col(text, 1), (1, 1));
        assert_eq!(line_col(text, text.len()), (1, 5));
    }
}
