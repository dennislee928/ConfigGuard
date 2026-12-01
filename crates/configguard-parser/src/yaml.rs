//! Spanned YAML tree built from `yaml-rust2` events.
//!
//! Every node keeps the byte range of its source text so findings can point at
//! exact locations and patches can replace exactly one scalar (lossless edits).
//! Anchors/aliases and `<<` merge keys are resolved with node-count limits.

use std::collections::HashMap;
use std::ops::Range;

use configguard_domain::SecretValue;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::error::ParseError;
use crate::limits::{MAX_DEPTH, MAX_FILE_BYTES, MAX_NODES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    Literal,
    Folded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Scalar {
        value: SecretValue,
        style: ScalarStyle,
    },
    Seq(Vec<YamlNode>),
    Map(Vec<(YamlNode, YamlNode)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlNode {
    pub kind: NodeKind,
    /// Byte range in the source. For quoted scalars the quotes are included.
    pub span: Range<usize>,
}

impl YamlNode {
    /// Scalar text (exposes the value: callers must treat it as potentially secret).
    pub fn as_scalar(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Scalar { value, .. } => Some(value.expose()),
            _ => None,
        }
    }

    pub fn scalar_value(&self) -> Option<&SecretValue> {
        match &self.kind {
            NodeKind::Scalar { value, .. } => Some(value),
            _ => None,
        }
    }

    /// True for a plain, empty or `~`/`null` scalar.
    pub fn is_null(&self) -> bool {
        match &self.kind {
            NodeKind::Scalar {
                value,
                style: ScalarStyle::Plain,
            } => {
                matches!(value.expose(), "" | "~" | "null" | "Null" | "NULL")
            }
            _ => false,
        }
    }

    pub fn as_map(&self) -> Option<&[(YamlNode, YamlNode)]> {
        match &self.kind {
            NodeKind::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_seq(&self) -> Option<&[YamlNode]> {
        match &self.kind {
            NodeKind::Seq(s) => Some(s),
            _ => None,
        }
    }

    /// Look up a mapping value by (scalar) key.
    pub fn get(&self, key: &str) -> Option<&YamlNode> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k.as_scalar() == Some(key))
            .map(|(_, v)| v)
    }

    /// Iterate a mapping as (key text, key node, value node).
    pub fn entries(&self) -> impl Iterator<Item = (&str, &YamlNode, &YamlNode)> {
        self.as_map()
            .unwrap_or(&[])
            .iter()
            .filter_map(|(k, v)| k.as_scalar().map(|ks| (ks, k, v)))
    }

    fn count(&self) -> usize {
        1 + match &self.kind {
            NodeKind::Scalar { .. } => 0,
            NodeKind::Seq(s) => s.iter().map(YamlNode::count).sum(),
            NodeKind::Map(m) => m.iter().map(|(k, v)| k.count() + v.count()).sum(),
        }
    }
}

enum Frame {
    Seq {
        items: Vec<YamlNode>,
        start: usize,
        anchor: usize,
    },
    Map {
        entries: Vec<(YamlNode, YamlNode)>,
        pending_key: Option<YamlNode>,
        start: usize,
        anchor: usize,
    },
}

/// Parse all documents in a YAML stream.
pub fn parse_yaml(file: &str, text: &str) -> Result<Vec<YamlNode>, ParseError> {
    if text.len() > MAX_FILE_BYTES {
        return Err(ParseError::TooLarge {
            file: file.into(),
            limit: MAX_FILE_BYTES,
        });
    }
    let mut parser = Parser::new_from_str(text);
    let mut docs = vec![];
    let mut stack: Vec<Frame> = vec![];
    let mut anchors: HashMap<usize, YamlNode> = HashMap::new();
    let mut nodes = 0usize;
    let mut root: Option<YamlNode> = None;

    loop {
        let (event, mark) = parser.next_token().map_err(|e| {
            let m = e.marker();
            ParseError::Syntax {
                file: file.into(),
                line: m.line() as u32,
                column: m.col() as u32 + 1,
                message: e.info().to_string(),
            }
        })?;
        let pos = char_to_byte(text, mark.index());
        let completed: Option<(YamlNode, usize)> = match event {
            Event::StreamEnd => break,
            Event::DocumentEnd => {
                if let Some(r) = root.take() {
                    docs.push(resolve_merge_keys(r));
                }
                None
            }
            Event::Scalar(value, style, anchor, _) => {
                let style = map_style(style);
                let end = scalar_end(text, pos, style, &value);
                Some((
                    YamlNode {
                        kind: NodeKind::Scalar {
                            value: SecretValue::new(value),
                            style,
                        },
                        span: pos..end,
                    },
                    anchor,
                ))
            }
            Event::Alias(id) => {
                let node = anchors
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| ParseError::Syntax {
                        file: file.into(),
                        line: mark.line() as u32,
                        column: mark.col() as u32 + 1,
                        message: "unknown alias".into(),
                    })?;
                nodes += node.count();
                Some((node, 0))
            }
            Event::SequenceStart(anchor, _) => {
                stack.push(Frame::Seq {
                    items: vec![],
                    start: pos,
                    anchor,
                });
                None
            }
            Event::MappingStart(anchor, _) => {
                stack.push(Frame::Map {
                    entries: vec![],
                    pending_key: None,
                    start: pos,
                    anchor,
                });
                None
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq {
                    items,
                    start,
                    anchor,
                }) => {
                    let end = items.last().map(|n| n.span.end).unwrap_or(pos).max(start);
                    Some((
                        YamlNode {
                            kind: NodeKind::Seq(items),
                            span: start..end,
                        },
                        anchor,
                    ))
                }
                _ => return Err(limit(file, "unbalanced sequence")),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map {
                    entries,
                    start,
                    anchor,
                    ..
                }) => {
                    let end = entries
                        .last()
                        .map(|(_, v)| v.span.end)
                        .unwrap_or(pos)
                        .max(start);
                    Some((
                        YamlNode {
                            kind: NodeKind::Map(entries),
                            span: start..end,
                        },
                        anchor,
                    ))
                }
                _ => return Err(limit(file, "unbalanced mapping")),
            },
            _ => None,
        };

        if stack.len() > MAX_DEPTH {
            return Err(limit(file, "nesting depth"));
        }
        let Some((node, anchor)) = completed else {
            continue;
        };
        nodes += 1;
        if nodes > MAX_NODES {
            return Err(limit(file, "node count"));
        }
        if anchor != 0 {
            anchors.insert(anchor, node.clone());
        }
        match stack.last_mut() {
            None => root = Some(node),
            Some(Frame::Seq { items, .. }) => items.push(node),
            Some(Frame::Map {
                entries,
                pending_key,
                ..
            }) => match pending_key.take() {
                None => *pending_key = Some(node),
                Some(k) => entries.push((k, node)),
            },
        }
    }
    if let Some(r) = root.take() {
        docs.push(resolve_merge_keys(r));
    }
    Ok(docs)
}

fn limit(file: &str, what: &'static str) -> ParseError {
    ParseError::LimitExceeded {
        file: file.into(),
        what,
    }
}

fn map_style(s: TScalarStyle) -> ScalarStyle {
    match s {
        TScalarStyle::SingleQuoted => ScalarStyle::SingleQuoted,
        TScalarStyle::DoubleQuoted => ScalarStyle::DoubleQuoted,
        TScalarStyle::Literal => ScalarStyle::Literal,
        TScalarStyle::Folded => ScalarStyle::Folded,
        _ => ScalarStyle::Plain,
    }
}

/// yaml-rust2 markers count characters; convert to a byte offset.
fn char_to_byte(text: &str, char_idx: usize) -> usize {
    if text.is_ascii() {
        return char_idx.min(text.len());
    }
    text.char_indices()
        .nth(char_idx)
        .map(|(b, _)| b)
        .unwrap_or(text.len())
}

/// Compute the end byte of a scalar starting at `start`.
fn scalar_end(text: &str, start: usize, style: ScalarStyle, value: &str) -> usize {
    let rest = &text[start.min(text.len())..];
    let b = rest.as_bytes();
    match style {
        ScalarStyle::SingleQuoted => {
            let mut i = 1;
            while i < b.len() {
                if b[i] == b'\'' {
                    if b.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    return start + i + 1;
                }
                i += 1;
            }
            text.len()
        }
        ScalarStyle::DoubleQuoted => {
            let mut i = 1;
            while i < b.len() {
                match b[i] {
                    b'\\' => i += 2,
                    b'"' => return start + i + 1,
                    _ => i += 1,
                }
            }
            text.len()
        }
        ScalarStyle::Plain => {
            if value.is_empty() {
                return start;
            }
            if rest.starts_with(value) {
                return start + value.len();
            }
            // Multi-line plain scalar: extend to the end of the last line of content.
            let last = value.rsplit(' ').next().unwrap_or(value);
            match rest.find(last) {
                Some(p) => start + p + last.len(),
                None => start + rest.find('\n').unwrap_or(rest.len()),
            }
        }
        ScalarStyle::Literal | ScalarStyle::Folded => {
            // The marker points at the first content line (after the `|`/`>` header).
            let content = value.trim_end_matches('\n');
            let lines = if style == ScalarStyle::Literal {
                content.split('\n').count()
            } else {
                // Folded: count non-empty source lines until the content is covered.
                content.split(' ').count().max(1)
            };
            let mut end = 0usize;
            let mut seen = 0usize;
            for line in rest.split_inclusive('\n') {
                let trimmed = line.trim_end_matches(['\n', '\r']);
                end += line.len();
                if trimmed.trim().is_empty() && seen == 0 {
                    continue;
                }
                seen += 1;
                let consumed_all = if style == ScalarStyle::Literal {
                    seen >= lines
                } else {
                    let covered: usize = rest[..end].split_whitespace().count();
                    covered >= lines
                };
                if consumed_all {
                    end -= line.len() - trimmed.len();
                    break;
                }
            }
            start + end.min(rest.len())
        }
    }
}

/// Apply YAML `<<` merge keys: entries from merged maps are added when not
/// already present in the target map. Recurses into children.
fn resolve_merge_keys(node: YamlNode) -> YamlNode {
    let span = node.span.clone();
    match node.kind {
        NodeKind::Map(entries) => {
            let mut own = vec![];
            let mut merged = vec![];
            for (k, v) in entries {
                let v = resolve_merge_keys(v);
                if k.as_scalar() == Some("<<")
                    && matches!(
                        k.kind,
                        NodeKind::Scalar {
                            style: ScalarStyle::Plain,
                            ..
                        }
                    )
                {
                    match v.kind {
                        NodeKind::Map(m) => merged.extend(m),
                        NodeKind::Seq(items) => {
                            for it in items {
                                if let NodeKind::Map(m) = it.kind {
                                    merged.extend(m);
                                }
                            }
                        }
                        NodeKind::Scalar { .. } => {}
                    }
                } else {
                    own.push((k, v));
                }
            }
            for (k, v) in merged {
                if !own.iter().any(|(ok, _)| ok.as_scalar() == k.as_scalar()) {
                    own.push((k, v));
                }
            }
            YamlNode {
                kind: NodeKind::Map(own),
                span,
            }
        }
        NodeKind::Seq(items) => YamlNode {
            kind: NodeKind::Seq(items.into_iter().map(resolve_merge_keys).collect()),
            span,
        },
        other => YamlNode { kind: other, span },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> YamlNode {
        parse_yaml("t.yaml", text).unwrap().remove(0)
    }

    #[test]
    fn spans_for_scalars() {
        let text = "a:\n  b: plain value\n  c: 'single ''q'''\n  d: \"dq \\\" x\"\n";
        let root = one(text);
        let a = root.get("a").unwrap();
        for (key, raw) in [
            ("b", "plain value"),
            ("c", "'single ''q'''"),
            ("d", "\"dq \\\" x\""),
        ] {
            let n = a.get(key).unwrap();
            assert_eq!(&text[n.span.clone()], raw, "key {key}");
        }
        assert_eq!(a.get("c").unwrap().as_scalar(), Some("single 'q'"));
    }

    #[test]
    fn multibyte_offsets() {
        let text = "名前: 値\npw: secret\n";
        let root = one(text);
        let n = root.get("pw").unwrap();
        assert_eq!(&text[n.span.clone()], "secret");
    }

    #[test]
    fn flow_and_seq() {
        let text = "env: [A=1, \"B=2\"]\nlist:\n  - x\n  - y\n";
        let root = one(text);
        let env = root.get("env").unwrap().as_seq().unwrap();
        assert_eq!(&text[env[1].span.clone()], "\"B=2\"");
        let list = root.get("list").unwrap().as_seq().unwrap();
        assert_eq!(&text[list[1].span.clone()], "y");
    }

    #[test]
    fn anchors_and_merge_keys() {
        let text = "x-env: &env\n  A: one\n  B: two\nsvc:\n  <<: *env\n  B: override\n";
        let root = one(text);
        let svc = root.get("svc").unwrap();
        assert_eq!(svc.get("A").unwrap().as_scalar(), Some("one"));
        assert_eq!(svc.get("B").unwrap().as_scalar(), Some("override"));
        // Aliased node keeps the span of its definition.
        let a = svc.get("A").unwrap();
        assert_eq!(&text[a.span.clone()], "one");
    }

    #[test]
    fn billion_laughs_is_limited() {
        let mut text = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        let mut prev = 'a';
        for c in 'b'..='j' {
            text.push_str(&format!("{c}: &{c} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"));
            prev = c;
        }
        assert!(matches!(
            parse_yaml("t", &text),
            Err(ParseError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn deep_nesting_is_limited() {
        let text = "[".repeat(200) + &"]".repeat(200);
        assert!(parse_yaml("t", &text).is_err());
    }

    #[test]
    fn block_scalar_span() {
        let text = "run: |\n  echo hi\n  echo there\nnext: 1\n";
        let root = one(text);
        let n = root.get("run").unwrap();
        assert!(text[n.span.clone()].starts_with("echo hi"));
        assert!(text[n.span.clone()].ends_with("echo there"));
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in "[a-z:\\-\\[\\]{}'\" \n&*<>|#,]{0,200}") {
            let _ = parse_yaml("fuzz", &s);
        }
    }
}
