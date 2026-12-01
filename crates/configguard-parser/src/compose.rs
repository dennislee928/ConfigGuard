//! Docker Compose file model (structure + spans). Semantic resolution
//! (interpolation, overrides, profiles, precedence) lives in [`crate::resolver`].

use configguard_domain::SecretValue;

use crate::ir::{ConfigEntry, EntryContext, EnvAssignment, Spanned, span};
use crate::shell_words::{self, flag_pairs};
use crate::template::Template;
use crate::yaml::{NodeKind, ScalarStyle, YamlNode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvFileRef {
    pub path: String,
    pub required: bool,
    pub span: configguard_domain::SourceSpan,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildSpec {
    pub context: Option<String>,
    pub dockerfile: Option<String>,
    pub args: Vec<EnvAssignment>,
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeService {
    pub name: String,
    pub name_span: configguard_domain::SourceSpan,
    pub image: Option<Spanned<String>>,
    pub build: Option<BuildSpec>,
    pub environment: Vec<EnvAssignment>,
    pub env_files: Vec<EnvFileRef>,
    pub command: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub depends_on: Vec<String>,
    pub secrets: Vec<String>,
    pub profiles: Vec<String>,
    pub ports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeSecret {
    pub name: String,
    pub file: Option<String>,
    pub environment: Option<String>,
    pub external: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComposeModel {
    pub file: String,
    pub services: Vec<ComposeService>,
    pub secrets: Vec<ComposeSecret>,
    pub include: Vec<String>,
}

impl ComposeModel {
    pub fn service(&self, name: &str) -> Option<&ComposeService> {
        self.services.iter().find(|s| s.name == name)
    }
}

/// Byte range of a scalar's content (without surrounding quotes).
pub(crate) fn inner_range(node: &YamlNode) -> std::ops::Range<usize> {
    match &node.kind {
        NodeKind::Scalar {
            style: ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted,
            ..
        } if node.span.end >= node.span.start + 2 => node.span.start + 1..node.span.end - 1,
        _ => node.span.clone(),
    }
}

fn scalar_list(node: Option<&YamlNode>) -> Vec<String> {
    match node {
        Some(n) => match &n.kind {
            NodeKind::Seq(items) => items
                .iter()
                .filter_map(|i| i.as_scalar().map(str::to_string))
                .collect(),
            NodeKind::Map(m) => m
                .iter()
                .filter_map(|(k, _)| k.as_scalar().map(str::to_string))
                .collect(),
            NodeKind::Scalar { .. } => n
                .as_scalar()
                .map(|s| vec![s.to_string()])
                .unwrap_or_default(),
        },
        None => vec![],
    }
}

/// Parse `environment` / `build.args` in either map or list form.
fn parse_env_like(file: &str, text: &str, node: &YamlNode) -> Vec<EnvAssignment> {
    let mut out = vec![];
    match &node.kind {
        NodeKind::Map(entries) => {
            for (k, v) in entries {
                let Some(name) = k.as_scalar() else { continue };
                if v.is_null() {
                    out.push(EnvAssignment {
                        name: name.to_string(),
                        raw: None,
                        template: None,
                        key_span: span(file, text, k.span.clone()),
                        value_span: None,
                    });
                    continue;
                }
                let Some(val) = v.as_scalar() else { continue };
                out.push(EnvAssignment {
                    name: name.to_string(),
                    raw: Some(SecretValue::new(val)),
                    template: Some(Template::parse(val)),
                    key_span: span(file, text, k.span.clone()),
                    value_span: Some(span(file, text, inner_range(v))),
                });
            }
        }
        NodeKind::Seq(items) => {
            for item in items {
                let Some(s) = item.as_scalar() else { continue };
                let inner = inner_range(item);
                match s.split_once('=') {
                    Some((k, v)) => {
                        let ks = inner.start..(inner.start + k.len()).min(inner.end);
                        let vs = (inner.start + k.len() + 1).min(inner.end)..inner.end;
                        out.push(EnvAssignment {
                            name: k.trim().to_string(),
                            raw: Some(SecretValue::new(v)),
                            template: Some(Template::parse(v)),
                            key_span: span(file, text, ks),
                            value_span: Some(span(file, text, vs)),
                        });
                    }
                    None => out.push(EnvAssignment {
                        name: s.trim().to_string(),
                        raw: None,
                        template: None,
                        key_span: span(file, text, inner),
                        value_span: None,
                    }),
                }
            }
        }
        NodeKind::Scalar { .. } => {}
    }
    out
}

/// `command` / `entrypoint` / `healthcheck.test` → argv with source ranges.
fn argv(node: &YamlNode, text: &str) -> Vec<(String, std::ops::Range<usize>)> {
    match &node.kind {
        NodeKind::Seq(items) => items
            .iter()
            .filter_map(|i| i.as_scalar().map(|s| (s.to_string(), inner_range(i))))
            .collect(),
        NodeKind::Scalar { .. } => {
            let r = inner_range(node);
            let raw = &text[r.clone()];
            shell_words::split(raw)
                .into_iter()
                .map(|w| (w.text, r.start + w.inner.start..r.start + w.inner.end))
                .collect()
        }
        NodeKind::Map(_) => vec![],
    }
}

pub fn parse_compose(file: &str, text: &str, root: &YamlNode) -> (ComposeModel, Vec<ConfigEntry>) {
    let mut model = ComposeModel {
        file: file.to_string(),
        ..Default::default()
    };
    let mut entries = vec![];

    for item in root
        .get("include")
        .and_then(YamlNode::as_seq)
        .unwrap_or(&[])
    {
        match item.as_scalar() {
            Some(p) => model.include.push(p.to_string()),
            None => model.include.extend(scalar_list(item.get("path"))),
        }
    }

    for (name, _, def) in root
        .get("secrets")
        .map(|s| s.entries().collect::<Vec<_>>())
        .unwrap_or_default()
    {
        model.secrets.push(ComposeSecret {
            name: name.to_string(),
            file: def
                .get("file")
                .and_then(YamlNode::as_scalar)
                .map(str::to_string),
            environment: def
                .get("environment")
                .and_then(YamlNode::as_scalar)
                .map(str::to_string),
            external: def.get("external").and_then(YamlNode::as_scalar) == Some("true"),
        });
    }

    let Some(services) = root.get("services") else {
        return (model, entries);
    };
    for (name, key_node, svc) in services.entries() {
        let mut service = ComposeService {
            name: name.to_string(),
            name_span: span(file, text, key_node.span.clone()),
            image: svc.get("image").and_then(|n| {
                n.as_scalar().map(|s| Spanned {
                    value: s.to_string(),
                    span: span(file, text, inner_range(n)),
                })
            }),
            build: None,
            environment: vec![],
            env_files: vec![],
            command: None,
            entrypoint: None,
            depends_on: scalar_list(svc.get("depends_on")),
            secrets: svc
                .get("secrets")
                .and_then(YamlNode::as_seq)
                .unwrap_or(&[])
                .iter()
                .filter_map(|s| {
                    s.as_scalar()
                        .or_else(|| s.get("source").and_then(YamlNode::as_scalar))
                })
                .map(str::to_string)
                .collect(),
            profiles: scalar_list(svc.get("profiles")),
            ports: scalar_list(svc.get("ports")),
        };

        if let Some(env) = svc.get("environment") {
            service.environment = parse_env_like(file, text, env);
            for a in &service.environment {
                entries.push(a.to_entry(
                    file,
                    format!("services.{name}.environment.{}", a.name),
                    EntryContext::ComposeEnvironment {
                        service: name.to_string(),
                    },
                ));
            }
        }

        if let Some(ef) = svc.get("env_file") {
            let items: Vec<&YamlNode> = match &ef.kind {
                NodeKind::Seq(items) => items.iter().collect(),
                _ => vec![ef],
            };
            for it in items {
                if let Some(p) = it.as_scalar() {
                    service.env_files.push(EnvFileRef {
                        path: p.to_string(),
                        required: true,
                        span: span(file, text, inner_range(it)),
                    });
                } else if let Some(p) = it.get("path").and_then(YamlNode::as_scalar) {
                    service.env_files.push(EnvFileRef {
                        path: p.to_string(),
                        required: it.get("required").and_then(YamlNode::as_scalar) != Some("false"),
                        span: span(file, text, it.span.clone()),
                    });
                }
            }
        }

        if let Some(b) = svc.get("build") {
            let mut spec = BuildSpec::default();
            match b.as_scalar() {
                Some(ctx) => spec.context = Some(ctx.to_string()),
                None => {
                    spec.context = b
                        .get("context")
                        .and_then(YamlNode::as_scalar)
                        .map(str::to_string);
                    spec.dockerfile = b
                        .get("dockerfile")
                        .and_then(YamlNode::as_scalar)
                        .map(str::to_string);
                    if let Some(args) = b.get("args") {
                        spec.args = parse_env_like(file, text, args);
                        for a in &spec.args {
                            entries.push(a.to_entry(
                                file,
                                format!("services.{name}.build.args.{}", a.name),
                                EntryContext::ComposeBuildArg {
                                    service: name.to_string(),
                                },
                            ));
                        }
                    }
                    spec.secrets = scalar_list(b.get("secrets"));
                }
            }
            service.build = Some(spec);
        }

        for field in ["command", "entrypoint"] {
            if let Some(n) = svc.get(field) {
                let args = argv(n, text);
                let plain: Vec<String> = args.iter().map(|(a, _)| a.clone()).collect();
                if field == "command" {
                    service.command = Some(plain);
                } else {
                    service.entrypoint = Some(plain);
                }
                push_flags(file, text, name, field, &args, &mut entries);
            }
        }
        if let Some(test) = svc.get("healthcheck").and_then(|h| h.get("test")) {
            push_flags(
                file,
                text,
                name,
                "healthcheck",
                &argv(test, text),
                &mut entries,
            );
        }

        // Other credential-looking scalar fields directly under the service (e.g. x-* extensions, labels).
        if let Some(labels) = svc.get("labels") {
            for a in parse_env_like(file, text, labels) {
                entries.push(a.to_entry(
                    file,
                    format!("services.{name}.labels.{}", a.name),
                    EntryContext::ComposeField {
                        service: Some(name.to_string()),
                    },
                ));
            }
        }
        model.services.push(service);
    }
    (model, entries)
}

fn push_flags(
    file: &str,
    text: &str,
    service: &str,
    field: &str,
    args: &[(String, std::ops::Range<usize>)],
    entries: &mut Vec<ConfigEntry>,
) {
    for p in flag_pairs(args) {
        entries.push(ConfigEntry {
            file: file.into(),
            key: p.flag.clone(),
            path: format!("services.{service}.{field}.{}", p.flag),
            raw: Some(SecretValue::new(p.value.clone())),
            template: Some(Template::parse(&p.value)),
            key_span: span(file, text, p.flag_range.clone()),
            value_span: Some(span(file, text, p.value_range.clone())),
            context: EntryContext::ComposeCommandArg {
                service: service.into(),
                field: field.into(),
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml::parse_yaml;

    const C: &str = r#"x-common: &common
  LOG_LEVEL: info
services:
  db:
    image: custom/db:latest
    environment:
      <<: *common
      DB_PASSWORD: admin123
      EMPTY:
    ports: ["5432:5432"]
  api:
    image: "example/api:1"
    environment:
      - "JWT_SECRET=${JWT_SECRET:-changeme}"
      - PASSTHROUGH
    env_file: [.env, {path: ./opt.env, required: false}]
    command: ["serve", "--requirepass", "password"]
    depends_on: [db]
    profiles: [full]
    build:
      context: ./api
      args:
        NPM_TOKEN: abc123
  cache:
    image: cache:7
    command: cache-server --requirepass "p w"
secrets:
  db_pw:
    file: ./db_pw.txt
"#;

    fn parse() -> (ComposeModel, Vec<ConfigEntry>) {
        let root = parse_yaml("compose.yaml", C).unwrap().remove(0);
        parse_compose("compose.yaml", C, &root)
    }

    #[test]
    fn services_and_env() {
        let (m, _) = parse();
        assert_eq!(m.services.len(), 3);
        let db = m.service("db").unwrap();
        assert_eq!(db.image.as_ref().unwrap().value, "custom/db:latest");
        let pw = db
            .environment
            .iter()
            .find(|e| e.name == "DB_PASSWORD")
            .unwrap();
        assert_eq!(
            &C[pw.value_span.as_ref().unwrap().byte_range.clone()],
            "admin123"
        );
        assert!(db.environment.iter().any(|e| e.name == "LOG_LEVEL"));
        assert!(
            db.environment
                .iter()
                .find(|e| e.name == "EMPTY")
                .unwrap()
                .raw
                .is_none()
        );
        let api = m.service("api").unwrap();
        let jwt = api
            .environment
            .iter()
            .find(|e| e.name == "JWT_SECRET")
            .unwrap();
        assert_eq!(
            &C[jwt.value_span.as_ref().unwrap().byte_range.clone()],
            "${JWT_SECRET:-changeme}"
        );
        assert_eq!(api.env_files.len(), 2);
        assert!(!api.env_files[1].required);
        assert_eq!(api.profiles, vec!["full"]);
        assert_eq!(api.depends_on, vec!["db"]);
        assert_eq!(api.build.as_ref().unwrap().args[0].name, "NPM_TOKEN");
        assert_eq!(m.secrets[0].file.as_deref(), Some("./db_pw.txt"));
    }

    #[test]
    fn command_flags() {
        let (_, entries) = parse();
        let flags: Vec<_> = entries
            .iter()
            .filter(|e| e.key == "--requirepass")
            .collect();
        assert_eq!(flags.len(), 2);
        assert_eq!(
            &C[flags[0].value_span.as_ref().unwrap().byte_range.clone()],
            "password"
        );
        assert_eq!(
            &C[flags[1].value_span.as_ref().unwrap().byte_range.clone()],
            "p w"
        );
    }
}
