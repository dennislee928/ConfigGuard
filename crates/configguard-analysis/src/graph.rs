//! Secret dependency graph (CG-012).
//!
//! Edges point in the direction of data flow: from where a value comes from to
//! where it is used. This answers "if I change X, which services are affected?",
//! detects reuse of one credential value across consumers, and records
//! persistence/exposure of values into image layers or process arguments.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;

use configguard_domain::{FingerprintKey, SecretFingerprint, SecretValue, SourceSpan};
use configguard_parser::project::ResolvedProject;
use configguard_parser::resolver::{VarOrigin, VarSource, join_relative};
use configguard_parser::{ConfigEntry, EntryContext, ParsedFile, Segment, Template, VarOp};
use petgraph::Direction;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::Serialize;

use crate::connection::embedded_credential;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretEdge {
    /// A literal value defines a variable.
    Defines,
    /// A variable's value flows into another through interpolation or env_file.
    References,
    /// A higher-precedence definition overrides a lower one (not a data flow).
    Overrides,
    /// A template default is used because the variable is unset.
    FallsBackTo,
    /// A value is embedded/derived (e.g. password inside a connection URL).
    Transforms,
    /// A service/stage consumes a variable at runtime.
    Consumes,
    /// A service authenticates against another service using a shared credential.
    AuthenticatesAgainst,
    /// A value is exposed (process arguments, build history).
    Exposes,
    /// A value persists in an image layer / image metadata.
    Persists,
}

impl SecretEdge {
    fn is_flow(self) -> bool {
        !matches!(
            self,
            SecretEdge::Overrides | SecretEdge::AuthenticatesAgainst
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Scope {
    /// Shell environment (interpolation source).
    Shell,
    /// A dotenv file (`.env`, env_file).
    EnvFile { file: String },
    /// Effective container environment of a Compose service.
    Service { project: String, service: String },
    /// A Dockerfile stage (ARG/ENV).
    Stage { file: String, stage: String },
    /// CI configuration.
    Ci { file: String, job: Option<String> },
    /// Generic application config file.
    Config { file: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "node", rename_all = "snake_case")]
pub enum Node {
    Variable {
        name: String,
        scope: Scope,
    },
    /// A literal value, identified only by a keyed fingerprint.
    Value {
        fingerprint: SecretFingerprint,
    },
    Service {
        project: String,
        name: String,
    },
    Stage {
        file: String,
        name: String,
    },
}

impl Node {
    pub fn label(&self) -> String {
        match self {
            Node::Variable { name, scope } => match scope {
                Scope::Shell => format!("${name} (shell)"),
                Scope::EnvFile { file } => format!("{name} @ {file}"),
                Scope::Service { service, .. } => format!("{name} @ service:{service}"),
                Scope::Stage { file, stage } => format!("{name} @ {file}#{stage}"),
                Scope::Ci { file, job } => format!(
                    "{name} @ {file}{}",
                    job.as_ref().map(|j| format!("#{j}")).unwrap_or_default()
                ),
                Scope::Config { file } => format!("{name} @ {file}"),
            },
            Node::Value { fingerprint } => format!("value {fingerprint}"),
            Node::Service { name, .. } => format!("service:{name}"),
            Node::Stage { file, name } => format!("stage:{file}#{name}"),
        }
    }
}

/// Graph over variables, values and consumers. Contains no plaintext values.
#[derive(Debug, Default)]
pub struct SecretGraph {
    pub graph: DiGraph<Node, SecretEdge>,
    index: HashMap<Node, NodeIndex>,
    /// Source locations where a variable node is defined / a value node occurs.
    pub locations: HashMap<NodeIndex, Vec<SourceSpan>>,
}

impl SecretGraph {
    fn node(&mut self, n: Node) -> NodeIndex {
        if let Some(i) = self.index.get(&n) {
            return *i;
        }
        let i = self.graph.add_node(n.clone());
        self.index.insert(n, i);
        i
    }

    fn edge(&mut self, a: NodeIndex, b: NodeIndex, e: SecretEdge) {
        if !self.graph.edges_connecting(a, b).any(|x| *x.weight() == e) {
            self.graph.add_edge(a, b, e);
        }
    }

    fn locate(&mut self, i: NodeIndex, span: &SourceSpan) {
        let v = self.locations.entry(i).or_default();
        if !v.contains(span) {
            v.push(span.clone());
        }
    }

    pub fn find(&self, n: &Node) -> Option<NodeIndex> {
        self.index.get(n).copied()
    }

    /// Add a literal value node (empty values are ignored).
    fn value(
        &mut self,
        v: &SecretValue,
        key: &FingerprintKey,
        span: Option<&SourceSpan>,
    ) -> Option<NodeIndex> {
        if v.is_empty() {
            return None;
        }
        let i = self.node(Node::Value {
            fingerprint: v.fingerprint(key),
        });
        if let Some(s) = span {
            self.locate(i, s);
        }
        Some(i)
    }

    /// Build the graph from parsed files and resolved Compose projects.
    pub fn build(
        files: &[ParsedFile],
        projects: &[ResolvedProject],
        key: &FingerprintKey,
    ) -> SecretGraph {
        let mut g = SecretGraph::default();
        for f in files {
            for e in &f.entries {
                g.add_entry(e, key);
            }
        }
        for p in projects {
            g.add_project(p, files, key);
        }
        g.link_authentication(projects, key);
        g
    }

    fn add_entry(&mut self, e: &ConfigEntry, key: &FingerprintKey) {
        let scope = match &e.context {
            // Compose environment is represented through resolved projects.
            EntryContext::ComposeEnvironment { .. } | EntryContext::ComposeBuildArg { .. } => {
                return;
            }
            EntryContext::ComposeCommandArg { service, .. }
            | EntryContext::ComposeField {
                service: Some(service),
            } => {
                // Process arguments of a service: exposed to anyone who can list processes.
                let var = self.node(Node::Variable {
                    name: e.key.clone(),
                    scope: Scope::Config {
                        file: e.file.clone(),
                    },
                });
                self.locate(var, &e.key_span);
                if let Some(v) = e.literal()
                    && let Some(vi) = self.value(&v, key, e.value_span.as_ref())
                {
                    self.edge(vi, var, SecretEdge::Defines);
                }
                for project_service in self.services_named(service) {
                    self.edge(var, project_service, SecretEdge::Exposes);
                }
                return;
            }
            EntryContext::ComposeField { service: None } => Scope::Config {
                file: e.file.clone(),
            },
            EntryContext::DockerfileArg { stage }
            | EntryContext::DockerfileEnv { stage }
            | EntryContext::DockerfileLabel { stage }
            | EntryContext::DockerfileCommandArg { stage, .. } => Scope::Stage {
                file: e.file.clone(),
                stage: stage.clone(),
            },
            EntryContext::DotEnv => Scope::EnvFile {
                file: e.file.clone(),
            },
            EntryContext::CiVariable { job } | EntryContext::CiInput { job, .. } => Scope::Ci {
                file: e.file.clone(),
                job: job.clone(),
            },
            EntryContext::Generic => Scope::Config {
                file: e.file.clone(),
            },
        };
        let var = self.node(Node::Variable {
            name: e.key.clone(),
            scope: scope.clone(),
        });
        self.locate(var, &e.key_span);

        match &e.template {
            Some(t) if !t.is_literal() => {
                for r in t.variables() {
                    let src_scope = match &scope {
                        Scope::Stage { .. } => scope.clone(),
                        _ => Scope::Shell,
                    };
                    let src = self.node(Node::Variable {
                        name: r.name.clone(),
                        scope: src_scope,
                    });
                    self.edge(src, var, SecretEdge::References);
                }
                self.add_defaults(t, var, key, e.value_span.as_ref());
            }
            _ => {
                if let Some(v) = e.literal()
                    && let Some(vi) = self.value(&v, key, e.value_span.as_ref())
                {
                    self.edge(vi, var, SecretEdge::Defines);
                    self.add_embedded(&v, var, key, e.value_span.as_ref());
                }
            }
        }

        if let Scope::Stage { file, stage } = &scope {
            let st = self.node(Node::Stage {
                file: file.clone(),
                name: stage.clone(),
            });
            let edge = match &e.context {
                EntryContext::DockerfileEnv { .. } | EntryContext::DockerfileLabel { .. } => {
                    SecretEdge::Persists
                }
                _ => SecretEdge::Exposes,
            };
            self.edge(var, st, edge);
        }
    }

    fn add_defaults(
        &mut self,
        t: &Template,
        var: NodeIndex,
        key: &FingerprintKey,
        span: Option<&SourceSpan>,
    ) {
        for seg in &t.segments {
            if let Segment::Var(r) = seg
                && matches!(r.op, VarOp::Default { .. })
                && let Some(arg) = &r.arg
                && let Some(lit) = arg.literal()
                && let Some(vi) = self.value(&lit, key, span)
            {
                self.edge(vi, var, SecretEdge::FallsBackTo);
            }
        }
    }

    fn add_embedded(
        &mut self,
        v: &SecretValue,
        var: NodeIndex,
        key: &FingerprintKey,
        span: Option<&SourceSpan>,
    ) {
        if let Some(c) = embedded_credential(v.expose()) {
            let pw = SecretValue::new(&v.expose()[c.password]);
            if let Some(pi) = self.value(&pw, key, span) {
                self.edge(pi, var, SecretEdge::Transforms);
            }
        }
    }

    fn services_named(&self, name: &str) -> Vec<NodeIndex> {
        self.graph
            .node_indices()
            .filter(|i| matches!(&self.graph[*i], Node::Service { name: n, .. } if n == name))
            .collect()
    }

    fn add_project(&mut self, p: &ResolvedProject, files: &[ParsedFile], key: &FingerprintKey) {
        let project = p.spec.id();
        for svc in p.effective.services.values() {
            let sn = self.node(Node::Service {
                project: project.clone(),
                name: svc.name.clone(),
            });
            for def in &svc.definitions {
                self.locate(sn, def);
            }
            for (name, ev) in &svc.environment {
                let var = self.node(Node::Variable {
                    name: name.clone(),
                    scope: Scope::Service {
                        project: project.clone(),
                        service: svc.name.clone(),
                    },
                });
                self.locate(var, &ev.key_span);
                for o in &ev.overridden {
                    self.locate(var, o);
                }
                self.edge(var, sn, SecretEdge::Consumes);
                match &ev.origin {
                    VarOrigin::EnvFile(file) => {
                        let src = self.node(Node::Variable {
                            name: name.clone(),
                            scope: Scope::EnvFile { file: file.clone() },
                        });
                        self.edge(src, var, SecretEdge::References);
                    }
                    VarOrigin::Environment | VarOrigin::Passthrough => {}
                }
                match &ev.template {
                    Some(t) if !t.is_literal() => {
                        self.add_defaults(t, var, key, ev.value_span.as_ref())
                    }
                    _ => {
                        if matches!(ev.origin, VarOrigin::Environment)
                            && let Some(v) = &ev.value
                            && let Some(vi) = self.value(v, key, ev.value_span.as_ref())
                        {
                            self.edge(vi, var, SecretEdge::Defines);
                        }
                    }
                }
                if let Some(info) = &ev.interpolation {
                    for (src_name, src) in &info.sources {
                        let scope = match src {
                            VarSource::DotEnv(span) => Some(Scope::EnvFile {
                                file: span.file.clone(),
                            }),
                            VarSource::Shell | VarSource::Unset => Some(Scope::Shell),
                            VarSource::Default => None,
                        };
                        if let Some(scope) = scope {
                            let s = self.node(Node::Variable {
                                name: src_name.clone(),
                                scope,
                            });
                            self.edge(s, var, SecretEdge::References);
                        }
                    }
                }
                // Only literal values embed credentials; interpolated references
                // (`${DB_PASSWORD}`) are intended sharing through one source of truth.
                if let Some(v) = &ev.value
                    && ev.template.as_ref().is_none_or(|t| t.is_literal())
                {
                    self.add_embedded(v, var, key, ev.value_span.as_ref());
                }
            }
            // Build context → Dockerfile stages feed the service image.
            if let Some(build) = &svc.build {
                let ctx = join_relative(&svc.base_file, build.context.as_deref().unwrap_or("."));
                let df = build
                    .dockerfile
                    .clone()
                    .unwrap_or_else(|| "Dockerfile".into());
                let df_path = if ctx.is_empty() {
                    df
                } else {
                    format!("{ctx}/{df}")
                };
                if let Some(model) = files
                    .iter()
                    .find(|f| f.file == df_path)
                    .and_then(|f| f.dockerfile.as_ref())
                    && let Some(fin) = model.final_stage()
                {
                    let st = self.node(Node::Stage {
                        file: df_path.clone(),
                        name: fin.label(),
                    });
                    self.edge(st, sn, SecretEdge::Consumes);
                }
            }
        }
    }

    /// `A depends_on B` and both consume the same credential value → A authenticates against B.
    fn link_authentication(&mut self, projects: &[ResolvedProject], key: &FingerprintKey) {
        for p in projects {
            let project = p.spec.id();
            let values_of = |svc: &str| -> BTreeSet<SecretFingerprint> {
                let mut out = BTreeSet::new();
                if let Some(s) = p.effective.services.get(svc) {
                    for ev in s.environment.values() {
                        if let Some(v) = &ev.value {
                            if v.len() >= 4 {
                                out.insert(v.fingerprint(key));
                            }
                            if let Some(c) = embedded_credential(v.expose()) {
                                out.insert(
                                    SecretValue::new(&v.expose()[c.password]).fingerprint(key),
                                );
                            }
                        }
                    }
                }
                out
            };
            for svc in p.effective.services.values() {
                let mine = values_of(&svc.name);
                for dep in &svc.depends_on {
                    if !mine.is_disjoint(&values_of(dep)) {
                        let a = self.node(Node::Service {
                            project: project.clone(),
                            name: svc.name.clone(),
                        });
                        let b = self.node(Node::Service {
                            project: project.clone(),
                            name: dep.clone(),
                        });
                        self.edge(a, b, SecretEdge::AuthenticatesAgainst);
                    }
                }
            }
        }
    }

    /// Services affected by a configuration entry (directly, or through the graph).
    pub fn services_for_entry(&self, e: &ConfigEntry) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        if let Some(svc) = e.context.service() {
            out.insert(svc.to_string());
        }
        let scope = match &e.context {
            EntryContext::DockerfileArg { stage }
            | EntryContext::DockerfileEnv { stage }
            | EntryContext::DockerfileLabel { stage }
            | EntryContext::DockerfileCommandArg { stage, .. } => Some(Scope::Stage {
                file: e.file.clone(),
                stage: stage.clone(),
            }),
            EntryContext::DotEnv => Some(Scope::EnvFile {
                file: e.file.clone(),
            }),
            EntryContext::CiVariable { job } | EntryContext::CiInput { job, .. } => {
                Some(Scope::Ci {
                    file: e.file.clone(),
                    job: job.clone(),
                })
            }
            EntryContext::Generic | EntryContext::ComposeField { service: None } => {
                Some(Scope::Config {
                    file: e.file.clone(),
                })
            }
            _ => None,
        };
        if let Some(scope) = scope
            && let Some(i) = self.find(&Node::Variable {
                name: e.key.clone(),
                scope,
            })
        {
            for n in self.reachable_consumers(vec![i]) {
                if let Node::Service { name, .. } = n {
                    out.insert(name);
                }
            }
        }
        out.into_iter().collect()
    }

    /// True if a dotenv variable is referenced by any Compose interpolation or env_file.
    pub fn is_referenced(&self, name: &str, file: &str) -> bool {
        self.find(&Node::Variable {
            name: name.to_string(),
            scope: Scope::EnvFile {
                file: file.to_string(),
            },
        })
        .is_some_and(|i| {
            self.graph
                .edges_directed(i, Direction::Outgoing)
                .next()
                .is_some()
        })
    }

    /// Consumers (services and build stages) affected by changing variable `name` in any scope.
    pub fn impact_of_variable(&self, name: &str) -> Vec<Node> {
        let starts: Vec<NodeIndex> = self
            .graph
            .node_indices()
            .filter(|i| matches!(&self.graph[*i], Node::Variable { name: n, .. } if n == name))
            .collect();
        self.reachable_consumers(starts)
    }

    pub fn reachable_consumers(&self, starts: Vec<NodeIndex>) -> Vec<Node> {
        let mut seen: BTreeSet<NodeIndex> = BTreeSet::new();
        let mut queue: VecDeque<NodeIndex> = starts.into();
        let mut out = vec![];
        while let Some(i) = queue.pop_front() {
            if !seen.insert(i) {
                continue;
            }
            if matches!(self.graph[i], Node::Service { .. } | Node::Stage { .. }) {
                out.push(self.graph[i].clone());
            }
            for e in self.graph.edges_directed(i, Direction::Outgoing) {
                if e.weight().is_flow() {
                    queue.push_back(e.target());
                }
            }
        }
        out.sort_by_key(Node::label);
        out
    }

    /// Value fingerprints that define more than one distinct variable name.
    pub fn reused_values(&self) -> BTreeMap<SecretFingerprint, Vec<NodeIndex>> {
        let mut out = BTreeMap::new();
        for i in self.graph.node_indices() {
            let Node::Value { fingerprint } = &self.graph[i] else {
                continue;
            };
            let targets: Vec<NodeIndex> = self
                .graph
                .edges_directed(i, Direction::Outgoing)
                .filter(|e| {
                    matches!(
                        e.weight(),
                        SecretEdge::Defines | SecretEdge::Transforms | SecretEdge::FallsBackTo
                    )
                })
                .map(|e| e.target())
                .collect();
            let names: BTreeSet<&str> = targets
                .iter()
                .filter_map(|t| match &self.graph[*t] {
                    Node::Variable { name, .. } => Some(name.as_str()),
                    _ => None,
                })
                .collect();
            if names.len() > 1 {
                out.insert(fingerprint.clone(), targets);
            }
        }
        out
    }

    /// Graphviz DOT rendering (no plaintext values).
    pub fn to_dot(&self) -> String {
        let mut s = String::from(
            "digraph configguard {\n  rankdir=LR;\n  node [fontname=\"Helvetica\"];\n",
        );
        for i in self.graph.node_indices() {
            let shape = match self.graph[i] {
                Node::Variable { .. } => "box",
                Node::Value { .. } => "note",
                Node::Service { .. } => "component",
                Node::Stage { .. } => "cylinder",
            };
            let _ = writeln!(
                s,
                "  n{} [label=\"{}\", shape={shape}];",
                i.index(),
                self.graph[i].label().replace('"', "'")
            );
        }
        for e in self.graph.edge_references() {
            let _ = writeln!(
                s,
                "  n{} -> n{} [label=\"{:?}\"];",
                e.source().index(),
                e.target().index(),
                e.weight()
            );
        }
        s.push_str("}\n");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_parser::project::resolve_projects;
    use configguard_parser::{FileKind, SourceFile, parse_file};

    fn key() -> FingerprintKey {
        FingerprintKey::from_bytes([1; 32])
    }

    fn build(files: &[(&str, FileKind, &str)]) -> SecretGraph {
        let parsed: Vec<ParsedFile> = files
            .iter()
            .map(|(p, k, t)| parse_file(&SourceFile::new(*p, *k, *t)))
            .collect();
        let projects = resolve_projects(&parsed, &BTreeMap::new(), &[]);
        SecretGraph::build(&parsed, &projects, &key())
    }

    const COMPOSE: &str = "services:
  db:
    image: postgres
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}
  api:
    build: ./api
    depends_on: [db]
    environment:
      DATABASE_URL: postgres://app:${DB_PASSWORD}@db/app
      JWT_SECRET: ${JWT_SECRET:-changeme}
  worker:
    image: w
    environment:
      COPY_OF_PW: s3cret-pass
";

    fn graph() -> SecretGraph {
        build(&[
            ("compose.yaml", FileKind::Compose, COMPOSE),
            (".env", FileKind::DotEnv, "DB_PASSWORD=s3cret-pass\n"),
            (
                "api/Dockerfile",
                FileKind::Dockerfile,
                "FROM node\nENV API_KEY=abcd1234\n",
            ),
        ])
    }

    #[test]
    fn impact_of_shared_variable() {
        let g = graph();
        let affected: Vec<String> = g
            .impact_of_variable("DB_PASSWORD")
            .iter()
            .map(Node::label)
            .collect();
        assert_eq!(affected, vec!["service:api", "service:db"]);
        let jwt: Vec<String> = g
            .impact_of_variable("JWT_SECRET")
            .iter()
            .map(Node::label)
            .collect();
        assert_eq!(jwt, vec!["service:api"]);
    }

    #[test]
    fn dockerfile_env_persists_and_flows_to_service() {
        let g = graph();
        let affected: Vec<String> = g
            .impact_of_variable("API_KEY")
            .iter()
            .map(Node::label)
            .collect();
        assert_eq!(
            affected,
            vec!["service:api", "stage:api/Dockerfile#stage-0"]
        );
    }

    #[test]
    fn reuse_and_authentication() {
        let g = graph();
        // The .env value is reused verbatim by worker's COPY_OF_PW.
        assert_eq!(g.reused_values().len(), 1);
        let auth = g
            .graph
            .edge_references()
            .filter(|e| *e.weight() == SecretEdge::AuthenticatesAgainst)
            .count();
        assert_eq!(auth, 1);
    }

    #[test]
    fn dot_has_no_plaintext() {
        let dot = graph().to_dot();
        assert!(dot.starts_with("digraph"));
        assert!(!dot.contains("s3cret-pass"));
        assert!(!dot.contains("abcd1234"));
        assert!(!dot.contains("changeme"));
    }
}
