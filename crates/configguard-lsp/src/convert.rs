//! Conversions between ConfigGuard spans and LSP positions (UTF-16 columns).

use configguard_core::{Finding, Severity};
use tower_lsp_server::ls_types::{
    CodeDescription, Diagnostic, DiagnosticSeverity, NumberOrString, Position, Range, Uri,
};

/// LSP position (0-based line, UTF-16 column) of a byte offset in `text`.
pub fn position(text: &str, offset: usize) -> Position {
    let offset = offset.min(text.len());
    let mut off = offset;
    while off > 0 && !text.is_char_boundary(off) {
        off -= 1;
    }
    let before = &text[..off];
    let line = before.bytes().filter(|b| *b == b'\n').count() as u32;
    let line_start = before.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let character = before[line_start..].encode_utf16().count() as u32;
    Position { line, character }
}

/// Byte offset of an LSP position in `text`.
pub fn offset(text: &str, pos: Position) -> usize {
    let mut line_start = 0usize;
    for _ in 0..pos.line {
        match text[line_start..].find('\n') {
            Some(i) => line_start += i + 1,
            None => return text.len(),
        }
    }
    let line_end = text[line_start..]
        .find('\n')
        .map(|i| line_start + i)
        .unwrap_or(text.len());
    let mut units = 0u32;
    for (i, ch) in text[line_start..line_end].char_indices() {
        if units >= pos.character {
            return line_start + i;
        }
        units += ch.len_utf16() as u32;
    }
    line_end
}

pub fn range(text: &str, f: &Finding) -> Range {
    let r = &f.span.byte_range;
    let start = position(text, r.start);
    let mut end = position(text, r.end);
    if end == start {
        end.character += 1;
    }
    Range { start, end }
}

pub fn severity(s: Severity) -> DiagnosticSeverity {
    match s {
        Severity::Critical | Severity::High => DiagnosticSeverity::ERROR,
        Severity::Medium => DiagnosticSeverity::WARNING,
        Severity::Low => DiagnosticSeverity::INFORMATION,
        Severity::Info => DiagnosticSeverity::HINT,
    }
}

/// A diagnostic for a finding. Contains no secret values: only rule metadata,
/// the variable name and redacted reasons.
pub fn diagnostic(text: &str, f: &Finding) -> Diagnostic {
    let confidence = if f.is_confirmed() {
        "confirmed"
    } else {
        "unverified"
    };
    Diagnostic {
        range: range(text, f),
        severity: Some(severity(f.severity)),
        code: Some(NumberOrString::String(f.rule_id.to_string())),
        code_description: format!(
            "https://github.com/dennislee928/ConfigGuard/blob/main/docs/rules/{}.md",
            f.rule_id
        )
        .parse::<Uri>()
        .ok()
        .map(|href| CodeDescription { href }),
        source: Some("configguard".into()),
        message: format!("{}: {} [{}]", f.title, f.message, confidence),
        related_information: None,
        tags: None,
        data: Some(serde_json::json!({ "finding": f.id.0 })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip() {
        let text = "a: 1\n名前: 😀x\n";
        let off = text.find('x').unwrap();
        let p = position(text, off);
        assert_eq!(
            p,
            Position {
                line: 1,
                character: 6
            }
        ); // 名 前 : space 😀(2 units)
        assert_eq!(offset(text, p), off);
        assert_eq!(
            offset(
                text,
                Position {
                    line: 9,
                    character: 0
                }
            ),
            text.len()
        );
    }
}
