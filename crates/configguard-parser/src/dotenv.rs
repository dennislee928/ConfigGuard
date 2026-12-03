//! `.env` parser following Docker Compose dotenv semantics.

use configguard_domain::SecretValue;

use crate::ir::{ConfigEntry, EntryContext, EnvAssignment, span};
use crate::template::Template;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DotEnvModel {
    pub vars: Vec<EnvAssignment>,
}

impl DotEnvModel {
    pub fn get(&self, name: &str) -> Option<&EnvAssignment> {
        // Later definitions win.
        self.vars.iter().rev().find(|v| v.name == name)
    }
}

pub fn parse_dotenv(file: &str, text: &str) -> (DotEnvModel, Vec<ConfigEntry>) {
    let mut vars = vec![];
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < text.len() {
        let line_end = text[pos..]
            .find('\n')
            .map(|i| pos + i)
            .unwrap_or(text.len());
        let line = &text[pos..line_end];
        let indent = line.len() - line.trim_start().len();
        let mut cur = pos + indent;
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            pos = line_end + 1;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("export ") {
            cur += trimmed.len() - rest.len();
            cur += rest.len() - rest.trim_start().len();
        }
        let key_start = cur;
        while cur < line_end
            && (bytes[cur].is_ascii_alphanumeric() || matches!(bytes[cur], b'_' | b'.' | b'-'))
        {
            cur += 1;
        }
        let key_end = cur;
        let name = text[key_start..key_end].to_string();
        // Skip spaces before '='
        while cur < line_end && bytes[cur] == b' ' {
            cur += 1;
        }
        if name.is_empty() || cur >= line_end || bytes[cur] != b'=' {
            // `KEY` without value or malformed: record key without value.
            if !name.is_empty() {
                vars.push(EnvAssignment {
                    name,
                    raw: None,
                    template: None,
                    key_span: span(file, text, key_start..key_end),
                    value_span: None,
                });
            }
            pos = line_end + 1;
            continue;
        }
        cur += 1; // '='
        while cur < line_end && (bytes[cur] == b' ' || bytes[cur] == b'\t') {
            cur += 1;
        }
        let (raw, template, vrange, next) = match bytes.get(cur) {
            Some(b'\'') => {
                let close = text[cur + 1..].find('\'').map(|i| cur + 1 + i);
                match close {
                    Some(c) => {
                        let v = &text[cur + 1..c];
                        (
                            v.to_string(),
                            None,
                            cur..c + 1,
                            text[c..].find('\n').map(|i| c + i).unwrap_or(text.len()),
                        )
                    }
                    None => (
                        text[cur + 1..line_end].to_string(),
                        None,
                        cur..line_end,
                        line_end,
                    ),
                }
            }
            Some(b'"') => {
                // Double quotes: escapes, may span lines.
                let mut i = cur + 1;
                let mut out = String::new();
                let mut closed = None;
                while i < text.len() {
                    match bytes[i] {
                        b'\\' if i + 1 < text.len() => {
                            match bytes[i + 1] {
                                b'n' => out.push('\n'),
                                b't' => out.push('\t'),
                                b'r' => out.push('\r'),
                                b'"' => out.push('"'),
                                b'\\' => out.push('\\'),
                                b'$' => out.push_str("$$"),
                                _ => {
                                    // Keep unknown escapes verbatim. Step over the
                                    // whole next character: it may be multi-byte.
                                    let ch = text[i + 1..].chars().next().unwrap_or(' ');
                                    out.push('\\');
                                    out.push(ch);
                                    i += 1 + ch.len_utf8();
                                    continue;
                                }
                            }
                            i += 2;
                        }
                        b'"' => {
                            closed = Some(i);
                            break;
                        }
                        _ => {
                            let ch = text[i..].chars().next().unwrap_or(' ');
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
                let end = closed.map(|c| c + 1).unwrap_or(line_end);
                let next = text[end.min(text.len())..]
                    .find('\n')
                    .map(|i| end + i)
                    .unwrap_or(text.len());
                let t = Template::parse(&out);
                // Literal text of the template (with `$$` restored to `$`).
                let raw = t
                    .literal()
                    .map(|v| v.expose().to_string())
                    .unwrap_or(out.replace("$$", "$"));
                (raw, Some(t), cur..end, next)
            }
            _ => {
                // Unquoted: strip inline comment (` #`) and trailing whitespace.
                let rest = &text[cur..line_end];
                let cut = rest
                    .find(" #")
                    .or_else(|| rest.find("\t#"))
                    .unwrap_or(rest.len());
                let v = rest[..cut].trim_end().trim_end_matches('\r');
                let t = Template::parse(v);
                (v.to_string(), Some(t), cur..cur + v.len(), line_end)
            }
        };
        vars.push(EnvAssignment {
            name,
            raw: Some(SecretValue::new(raw)),
            template,
            key_span: span(file, text, key_start..key_end),
            value_span: Some(span(file, text, vrange)),
        });
        pos = next + 1;
    }
    let entries = vars
        .iter()
        .map(|v| v.to_entry(file, v.name.clone(), EntryContext::DotEnv))
        .collect();
    (DotEnvModel { vars }, entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_forms() {
        let text = "# comment\nA=plain # trailing\nexport B='single $NOT'\nC=\"dq\\nline\"\nD=\nE\nF = spaced\nG=${A:-x}\n";
        let (m, entries) = parse_dotenv(".env", text);
        let get = |n: &str| m.get(n).unwrap();
        assert_eq!(get("A").raw.as_ref().unwrap().expose(), "plain");
        assert_eq!(get("B").raw.as_ref().unwrap().expose(), "single $NOT");
        assert!(get("B").template.is_none());
        assert_eq!(get("C").raw.as_ref().unwrap().expose(), "dq\nline");
        assert_eq!(get("D").raw.as_ref().unwrap().expose(), "");
        assert!(get("E").raw.is_none());
        assert_eq!(get("F").raw.as_ref().unwrap().expose(), "spaced");
        assert!(!get("G").template.as_ref().unwrap().is_literal());
        assert_eq!(entries.len(), 7);
        let a = get("A");
        let vs = a.value_span.as_ref().unwrap();
        assert_eq!(&text[vs.byte_range.clone()], "plain");
        assert_eq!((vs.line, vs.column), (2, 3));
    }

    #[test]
    fn unknown_escape_before_multibyte_char_does_not_panic() {
        // Fuzz crash (crash-95dcfc13…): `\` followed by a multi-byte character.
        let (_, entries) = parse_dotenv(".env", "KEY=\"a\\ң b\"\n");
        assert_eq!(entries.len(), 1);
        let raw = String::from_utf8_lossy(&[
            0x2e, 0x62, 0x3d, 0x22, 0x24, 0x24, 0x1d, 0x0a, 0x5c, 0x5c, 0x5c, 0xd2, 0xa3, 0x91,
            0x93,
        ])
        .into_owned();
        let _ = parse_dotenv(".env", &raw);
    }

    #[test]
    fn multiline_double_quoted() {
        let text = "KEY=\"-----BEGIN KEY-----\nabc\n-----END KEY-----\"\nNEXT=1\n";
        let (m, _) = parse_dotenv(".env", text);
        assert!(
            m.get("KEY")
                .unwrap()
                .raw
                .as_ref()
                .unwrap()
                .expose()
                .contains("abc")
        );
        assert_eq!(m.get("NEXT").unwrap().raw.as_ref().unwrap().expose(), "1");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in "[A-Za-z_=#'\" \n\\\\$.{}:-]{0,200}") {
            let _ = parse_dotenv(".env", &s);
        }
    }
}
