//! Masked source excerpts: the line containing a finding with the value span
//! replaced by bullets. Key spans are shown as-is (keys are not secret).

use configguard_core::Finding;

/// Returns (first line number, lines) for the finding's location with the value masked.
pub fn masked_lines(
    text: &str,
    f: &Finding,
    redact: &dyn Fn(&str) -> String,
) -> Option<(u32, Vec<String>)> {
    let r = &f.span.byte_range;
    if r.end > text.len() || !text.is_char_boundary(r.start) || !text.is_char_boundary(r.end) {
        return None;
    }
    let line_start = text[..r.start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = text[r.end..]
        .find('\n')
        .map(|i| r.end + i)
        .unwrap_or(text.len());
    let span_text = &text[r.clone()];
    // A span directly followed by `:` is a YAML key (e.g. a service name): not a value.
    let is_key = span_text == f.subject || text[r.end..].starts_with(':');
    let shown = if is_key || r.is_empty() {
        // Key span: keep the key and its separator, mask whatever follows on the line.
        let rest = &text[r.end..line_end];
        let sep_len = rest
            .find(|c: char| !matches!(c, '=' | ':' | ' ' | '\t' | '"' | '\''))
            .unwrap_or(rest.len());
        let tail = if rest[sep_len..].trim().is_empty() {
            ""
        } else {
            "•••"
        };
        format!("{}{}{}", &text[line_start..r.end], &rest[..sep_len], tail)
    } else {
        let bullets = "•".repeat((r.end - r.start).clamp(3, 12));
        format!(
            "{}{}{}",
            &text[line_start..r.start],
            bullets,
            &text[r.end..line_end]
        )
    };
    Some((f.span.line, shown.lines().map(redact).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_core::logging::SharedRedactor;
    use configguard_core::{LoadOptions, Profile, RunContext, scan};

    #[test]
    fn excerpts_never_show_values() {
        let red = SharedRedactor::new();
        let ctx = RunContext::new(Profile::CliScan, red.clone());
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/vulnerable/basic-compose");
        let (ws, r) = scan(&ctx, &dir, &LoadOptions::default()).unwrap();
        for f in &r.findings {
            let text = &ws.file(&f.span.file).unwrap().text;
            let (_, lines) = masked_lines(text, f, &|l| red.redact(l)).unwrap();
            let joined = lines.join("\n");
            for s in [
                "admin123",
                "changeme",
                "letmein",
                "tok_live",
                "npm_fake",
                "password\"]",
            ] {
                assert!(
                    !joined.contains(s),
                    "{} excerpt leaks a value: {joined}",
                    f.id
                );
            }
        }
    }
}
