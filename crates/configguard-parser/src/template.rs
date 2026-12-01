//! Compose / shell-style variable interpolation templates.
//!
//! Supports `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`,
//! `${VAR:?error}`, `${VAR?error}`, `${VAR:+alt}`, `${VAR+alt}` and the `$$`
//! escape, with nested templates inside defaults.

use configguard_domain::SecretValue;

use crate::limits::MAX_TEMPLATE_DEPTH;

/// Interpolation operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarOp {
    /// `${VAR}` / `$VAR`
    Plain,
    /// `:-` (unset or empty → default) when `colon`, `-` (unset → default) otherwise.
    Default { colon: bool },
    /// `:?` / `?` — error if unset (or empty with colon).
    Required { colon: bool },
    /// `:+` / `+` — alternative value if set.
    Alternative { colon: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarRef {
    pub name: String,
    pub op: VarOp,
    /// Default / alternative / error-message template.
    pub arg: Option<Template>,
    /// Byte range of the whole `${...}` expression within the template text.
    pub range: std::ops::Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Literal text. May be secret, hence `SecretValue`.
    Literal(SecretValue),
    Var(VarRef),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Template {
    pub segments: Vec<Segment>,
}

impl Template {
    /// Parse a template. Malformed expressions are kept as literal text
    /// (Compose would error; we stay lenient so scanning continues).
    pub fn parse(text: &str) -> Template {
        parse_inner(text, 0, 0)
    }

    pub fn is_literal(&self) -> bool {
        self.segments
            .iter()
            .all(|s| matches!(s, Segment::Literal(_)))
    }

    /// All variable references, including those nested in defaults.
    pub fn variables(&self) -> Vec<&VarRef> {
        let mut out = vec![];
        for s in &self.segments {
            if let Segment::Var(v) = s {
                out.push(v);
                if let Some(arg) = &v.arg {
                    out.extend(arg.variables());
                }
            }
        }
        out
    }

    /// Literal text if the template has no variables.
    pub fn literal(&self) -> Option<SecretValue> {
        if !self.is_literal() {
            return None;
        }
        let mut s = String::new();
        for seg in &self.segments {
            if let Segment::Literal(l) = seg {
                s.push_str(l.expose());
            }
        }
        Some(SecretValue::new(s))
    }

    /// Resolve the template with a variable lookup.
    pub fn resolve(&self, lookup: &dyn Fn(&str) -> Option<String>) -> Resolution {
        let mut out = String::new();
        let mut res = Resolution::default();
        for seg in &self.segments {
            match seg {
                Segment::Literal(l) => out.push_str(l.expose()),
                Segment::Var(v) => {
                    let val = lookup(&v.name);
                    res.used.push(v.name.clone());
                    let set = val.is_some();
                    let nonempty = val.as_deref().is_some_and(|s| !s.is_empty());
                    match v.op {
                        VarOp::Plain => match val {
                            Some(x) => out.push_str(&x),
                            None => res.unset.push(v.name.clone()),
                        },
                        VarOp::Default { colon } => {
                            let use_default = if colon { !nonempty } else { !set };
                            if use_default {
                                res.defaults_used.push(v.name.clone());
                                if let Some(arg) = &v.arg {
                                    let inner = arg.resolve(lookup);
                                    out.push_str(inner.value.expose());
                                    res.merge(inner);
                                }
                            } else if let Some(x) = val {
                                out.push_str(&x);
                            }
                        }
                        VarOp::Required { colon } => {
                            let missing = if colon { !nonempty } else { !set };
                            if missing {
                                res.errors.push(v.name.clone());
                            } else if let Some(x) = val {
                                out.push_str(&x);
                            }
                        }
                        VarOp::Alternative { colon } => {
                            let present = if colon { nonempty } else { set };
                            if present && let Some(arg) = &v.arg {
                                let inner = arg.resolve(lookup);
                                out.push_str(inner.value.expose());
                                res.merge(inner);
                            }
                        }
                    }
                }
            }
        }
        res.value = SecretValue::new(out);
        res
    }
}

/// Result of resolving a template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub value: SecretValue,
    /// Variables referenced.
    pub used: Vec<String>,
    /// Variables for which the default branch was taken.
    pub defaults_used: Vec<String>,
    /// Variables referenced without default that were unset (resolve to "").
    pub unset: Vec<String>,
    /// Required variables (`:?`) that were missing.
    pub errors: Vec<String>,
}

impl Default for Resolution {
    fn default() -> Self {
        Resolution {
            value: SecretValue::new(""),
            used: vec![],
            defaults_used: vec![],
            unset: vec![],
            errors: vec![],
        }
    }
}

impl Resolution {
    fn merge(&mut self, other: Resolution) {
        self.used.extend(other.used);
        self.defaults_used.extend(other.defaults_used);
        self.unset.extend(other.unset);
        self.errors.extend(other.errors);
    }
}

fn is_name_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn parse_inner(text: &str, base: usize, depth: usize) -> Template {
    let bytes = text.as_bytes();
    let mut segments = vec![];
    let mut lit = String::new();
    let mut i = 0;
    let flush = |lit: &mut String, segments: &mut Vec<Segment>| {
        if !lit.is_empty() {
            segments.push(Segment::Literal(SecretValue::new(std::mem::take(lit))));
        }
    };
    while i < bytes.len() {
        if bytes[i] != b'$' {
            let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
            lit.push(ch);
            i += ch.len_utf8().max(1);
            continue;
        }
        // `$$` escape
        if bytes.get(i + 1) == Some(&b'$') {
            lit.push('$');
            i += 2;
            continue;
        }
        // `$VAR`
        if bytes.get(i + 1).is_some_and(|c| is_name_start(*c)) {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len() && is_name_char(bytes[j]) {
                j += 1;
            }
            flush(&mut lit, &mut segments);
            segments.push(Segment::Var(VarRef {
                name: text[i + 1..j].to_string(),
                op: VarOp::Plain,
                arg: None,
                range: base + start..base + j,
            }));
            i = j;
            continue;
        }
        // `${...}`
        if bytes.get(i + 1) == Some(&b'{')
            && depth < MAX_TEMPLATE_DEPTH
            && let Some(close) = find_close(bytes, i + 2)
            && let Some((name, op, arg)) = parse_braced(&text[i + 2..close], base + i + 2, depth)
        {
            flush(&mut lit, &mut segments);
            segments.push(Segment::Var(VarRef {
                name,
                op,
                arg,
                range: base + i..base + close + 1,
            }));
            i = close + 1;
            continue;
        }
        lit.push('$');
        i += 1;
    }
    flush(&mut lit, &mut segments);
    Template { segments }
}

/// Parse the inside of `${...}`: name, operator and argument template.
fn parse_braced(
    inner: &str,
    inner_base: usize,
    depth: usize,
) -> Option<(String, VarOp, Option<Template>)> {
    let name_len = inner.bytes().take_while(|c| is_name_char(*c)).count();
    if name_len == 0 || !is_name_start(inner.as_bytes()[0]) {
        return None;
    }
    let rest = &inner[name_len..];
    let (op, consumed) = parse_op(rest)?;
    let arg = match op {
        VarOp::Plain => None,
        _ => Some(parse_inner(
            &rest[consumed..],
            inner_base + name_len + consumed,
            depth + 1,
        )),
    };
    Some((inner[..name_len].to_string(), op, arg))
}

/// Parse the operator following the variable name. Returns (op, bytes consumed).
fn parse_op(rest: &str) -> Option<(VarOp, usize)> {
    if rest.is_empty() {
        return Some((VarOp::Plain, 0));
    }
    let (colon, off) = if let Some(r) = rest.strip_prefix(':') {
        (true, r)
    } else {
        (false, rest)
    };
    let consumed = usize::from(colon) + 1;
    match off.as_bytes().first()? {
        b'-' => Some((VarOp::Default { colon }, consumed)),
        b'?' => Some((VarOp::Required { colon }, consumed)),
        b'+' => Some((VarOp::Alternative { colon }, consumed)),
        _ => None,
    }
}

/// Find the matching `}` for an expression starting after `${`, honoring nesting.
fn find_close(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                depth += 1;
                i += 2;
                continue;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn resolve(t: &str, e: &HashMap<String, String>) -> Resolution {
        Template::parse(t).resolve(&|k| e.get(k).cloned())
    }

    #[test]
    fn literal_only() {
        let t = Template::parse("admin123");
        assert!(t.is_literal());
        assert_eq!(t.literal().unwrap().expose(), "admin123");
    }

    #[test]
    fn defaults_and_required() {
        let e = env(&[("SET", "x"), ("EMPTY", "")]);
        assert_eq!(resolve("${UNSET:-changeme}", &e).value.expose(), "changeme");
        assert_eq!(
            resolve("${UNSET:-changeme}", &e).defaults_used,
            vec!["UNSET"]
        );
        assert_eq!(resolve("${EMPTY:-d}", &e).value.expose(), "d");
        assert_eq!(resolve("${EMPTY-d}", &e).value.expose(), "");
        assert_eq!(resolve("${SET:-d}", &e).value.expose(), "x");
        assert_eq!(resolve("${UNSET:?need it}", &e).errors, vec!["UNSET"]);
        assert_eq!(resolve("${SET:+alt}", &e).value.expose(), "alt");
        assert_eq!(resolve("${UNSET:+alt}", &e).value.expose(), "");
        assert_eq!(resolve("$SET-$UNSET", &e).unset, vec!["UNSET"]);
        assert_eq!(resolve("a$$b", &e).value.expose(), "a$b");
    }

    #[test]
    fn nested_defaults() {
        let e = env(&[("B", "fromb")]);
        let r = resolve("${A:-${B:-zzz}}", &e);
        assert_eq!(r.value.expose(), "fromb");
        let t = Template::parse("${A:-${B:-zzz}}");
        let names: Vec<_> = t.variables().iter().map(|v| v.name.clone()).collect();
        assert_eq!(names, vec!["A", "B"]);
    }

    #[test]
    fn ranges_point_into_text() {
        let text = "postgres://u:${DB_PASS:-x}@db";
        let t = Template::parse(text);
        let v = t.variables()[0];
        assert_eq!(&text[v.range.clone()], "${DB_PASS:-x}");
    }

    #[test]
    fn malformed_is_literal() {
        let t = Template::parse("${not closed");
        assert!(t.is_literal());
        assert_eq!(t.literal().unwrap().expose(), "${not closed");
        assert!(Template::parse("${1BAD}").is_literal());
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let t = Template::parse(&s);
            let _ = t.resolve(&|_| Some("v".into()));
        }
    }
}
