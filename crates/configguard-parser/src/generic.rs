//! Generic application configuration: YAML/JSON (via the spanned YAML tree) and
//! line-oriented TOML / INI / properties.

use configguard_domain::SecretValue;

use crate::compose::inner_range;
use crate::ir::{ConfigEntry, EntryContext, span};
use crate::yaml::{NodeKind, YamlNode};

/// Flatten leaf scalars of a YAML/JSON tree into entries keyed by their last map key.
pub fn flatten_yaml(
    file: &str,
    text: &str,
    node: &YamlNode,
    context: &EntryContext,
) -> Vec<ConfigEntry> {
    let mut out = vec![];
    walk(file, text, node, "", None, context, &mut out);
    out
}

fn walk(
    file: &str,
    text: &str,
    node: &YamlNode,
    path: &str,
    key: Option<&YamlNode>,
    context: &EntryContext,
    out: &mut Vec<ConfigEntry>,
) {
    match &node.kind {
        NodeKind::Map(entries) => {
            for (k, v) in entries {
                let Some(ks) = k.as_scalar() else { continue };
                let p = if path.is_empty() {
                    ks.to_string()
                } else {
                    format!("{path}.{ks}")
                };
                walk(file, text, v, &p, Some(k), context, out);
            }
        }
        NodeKind::Seq(items) => {
            for (i, it) in items.iter().enumerate() {
                walk(file, text, it, &format!("{path}[{i}]"), key, context, out);
            }
        }
        NodeKind::Scalar { value, .. } => {
            let Some(k) = key else { return };
            let Some(ks) = k.as_scalar() else { return };
            if node.is_null() {
                return;
            }
            out.push(ConfigEntry {
                file: file.into(),
                key: ks.to_string(),
                path: path.to_string(),
                raw: Some(value.clone()),
                template: None,
                key_span: span(file, text, k.span.clone()),
                value_span: Some(span(file, text, inner_range(node))),
                context: context.clone(),
            });
        }
    }
}

/// Line-oriented `key = value` / `key: value` parser for TOML, INI and properties.
pub fn parse_key_values(file: &str, text: &str, allow_colon: bool) -> Vec<ConfigEntry> {
    let mut out = vec![];
    let mut section = String::new();
    let mut off = 0usize;
    let mut in_multiline: Option<&str> = None;
    for raw_line in text.split_inclusive('\n') {
        let line_start = off;
        off += raw_line.len();
        let line = raw_line.trim_end_matches(['\n', '\r']);
        if let Some(delim) = in_multiline {
            if line.contains(delim) {
                in_multiline = None;
            }
            continue;
        }
        let t = line.trim_start();
        let lead = line.len() - t.len();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') || t.starts_with("//") {
            continue;
        }
        if t.starts_with('[') {
            section = t
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_matches(['[', ']'])
                .trim()
                .to_string();
            continue;
        }
        let sep = match (t.find('='), allow_colon.then(|| t.find(':')).flatten()) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => continue,
        };
        let key = t[..sep].trim().trim_matches(['"', '\'']);
        if key.is_empty() || key.contains(' ') && !key.contains('.') {
            continue;
        }
        let after = &t[sep + 1..];
        let vlead = after.len() - after.trim_start().len();
        let mut v = after.trim();
        let mut vstart = line_start + lead + sep + 1 + vlead;
        for delim in ["\"\"\"", "'''"] {
            if v.starts_with(delim) && !v[3..].contains(delim) {
                in_multiline = Some(delim);
            }
        }
        if in_multiline.is_some() || v.starts_with('[') || v.starts_with('{') {
            continue;
        }
        if (v.starts_with('"') && v.len() >= 2 && v[1..].contains('"'))
            || (v.starts_with('\'') && v.len() >= 2 && v[1..].contains('\''))
        {
            let q = &v[..1];
            let close = v[1..].find(q).map(|p| p + 1).unwrap_or(v.len());
            v = &v[1..close];
            vstart += 1;
        } else {
            // Strip trailing comments for unquoted values.
            if let Some(p) = v.find(" #").or_else(|| v.find(" ;")) {
                v = v[..p].trim_end();
            }
        }
        let key_start = line_start + lead + (t[..sep].find(key).unwrap_or(0));
        let full_key = if section.is_empty() {
            key.to_string()
        } else {
            format!("{section}.{key}")
        };
        out.push(ConfigEntry {
            file: file.into(),
            key: key.rsplit('.').next().unwrap_or(key).to_string(),
            path: full_key,
            raw: Some(SecretValue::new(v)),
            template: None,
            key_span: span(file, text, key_start..key_start + key.len()),
            value_span: Some(span(file, text, vstart..vstart + v.len())),
            context: EntryContext::Generic,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::parse_yaml;

    #[test]
    fn flattens_yaml_and_json() {
        let text = "db:\n  password: hunter22\n  hosts: [a, b]\n";
        let root = parse_yaml("app.yaml", text).unwrap().remove(0);
        let e = flatten_yaml("app.yaml", text, &root, &EntryContext::Generic);
        let pw = e.iter().find(|e| e.key == "password").unwrap();
        assert_eq!(pw.path, "db.password");
        assert_eq!(
            &text[pw.value_span.as_ref().unwrap().byte_range.clone()],
            "hunter22"
        );

        let json = "{\n  \"api\": {\"token\": \"tok_123456\"}\n}\n";
        let root = parse_yaml("c.json", json).unwrap().remove(0);
        let e = flatten_yaml("c.json", json, &root, &EntryContext::Generic);
        assert_eq!(e[0].path, "api.token");
        assert_eq!(
            &json[e[0].value_span.as_ref().unwrap().byte_range.clone()],
            "tok_123456"
        );
    }

    #[test]
    fn key_values() {
        let text = "[database]\npassword = \"s3cret\" # c\nuser=admin\n\n[server]\nport: 80\nmulti = \"\"\"\nx = y\n\"\"\"\n";
        let e = parse_key_values("app.toml", text, false);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].path, "database.password");
        assert_eq!(
            &text[e[0].value_span.as_ref().unwrap().byte_range.clone()],
            "s3cret"
        );
        let p = parse_key_values("app.properties", "db.password: abc\n", true);
        assert_eq!(p[0].key, "password");
        assert_eq!(p[0].raw.as_ref().unwrap().expose(), "abc");
    }
}
