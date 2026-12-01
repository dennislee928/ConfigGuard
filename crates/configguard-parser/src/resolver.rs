//! Semantic Docker Compose resolver: interpolation, multi-file overrides,
//! profiles, `env_file` and environment precedence — with provenance for every
//! effective value. Differential-tested against `docker compose config`
//! (see `tests/differential_compose.rs`).
//!
//! Precedence of a container environment variable (highest first):
//! 1. `environment:` (later compose files override earlier ones)
//! 2. `env_file:` entries (later files in the list override earlier ones)
//! 3. image `ENV` (not visible statically; handled by image intelligence)
//!
//! Interpolation lookups (`${VAR}`) use the shell environment first, then the
//! project `.env` file.

use std::collections::{BTreeMap, HashMap};

use configguard_domain::{SecretValue, SourceSpan};

use crate::compose::{BuildSpec, ComposeModel};
use crate::dotenv::DotEnvModel;
use crate::ir::EnvAssignment;
use crate::template::Template;

/// Inputs for resolving one Compose project.
#[derive(Debug, Default)]
pub struct ComposeProject<'a> {
    /// Compose files in merge order (base first, overrides after).
    pub files: Vec<&'a ComposeModel>,
    /// The project `.env` file used for interpolation.
    pub dotenv: Option<&'a DotEnvModel>,
    /// Parsed env files by normalized workspace-relative path.
    pub env_files: HashMap<String, &'a DotEnvModel>,
    /// Shell environment visible to `docker compose`.
    pub shell_env: BTreeMap<String, String>,
    /// Enabled profiles.
    pub profiles: Vec<String>,
}

/// Where an interpolated variable got its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarSource {
    Shell,
    DotEnv(SourceSpan),
    /// The template's default branch was used.
    Default,
    Unset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpolationInfo {
    pub sources: Vec<(String, VarSource)>,
    pub defaults_used: Vec<String>,
    pub unset: Vec<String>,
    /// `${VAR:?}` variables that were missing.
    pub errors: Vec<String>,
}

/// How an effective variable was defined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarOrigin {
    /// `environment:` in a compose file.
    Environment,
    /// From an `env_file` (path).
    EnvFile(String),
    /// `environment: [KEY]` / `KEY:` with no value: copied from shell/.env.
    Passthrough,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveVar {
    pub name: String,
    /// Resolved value; `None` if unset (variable will not exist in the container).
    pub value: Option<SecretValue>,
    pub origin: VarOrigin,
    pub key_span: SourceSpan,
    pub value_span: Option<SourceSpan>,
    pub template: Option<Template>,
    pub interpolation: Option<InterpolationInfo>,
    /// Lower-precedence definitions that were overridden.
    pub overridden: Vec<SourceSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveService {
    pub name: String,
    pub active: bool,
    pub image: Option<String>,
    pub build: Option<BuildSpec>,
    pub environment: BTreeMap<String, EffectiveVar>,
    pub depends_on: Vec<String>,
    pub secrets: Vec<String>,
    pub command: Option<Vec<String>>,
    pub entrypoint: Option<Vec<String>>,
    pub profiles: Vec<String>,
    /// Published ports (merged across files).
    pub ports: Vec<String>,
    /// Definition sites of the service across compose files.
    pub definitions: Vec<SourceSpan>,
    /// Compose file that first defined the service (for resolving relative paths).
    pub base_file: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveCompose {
    pub services: BTreeMap<String, EffectiveService>,
    /// Non-fatal problems (missing required variables, missing env files...).
    pub warnings: Vec<String>,
}

/// Normalize `base_dir/rel` to a workspace-relative path with `/` separators.
pub fn join_relative(base_file: &str, rel: &str) -> String {
    let rel = rel.replace('\\', "/");
    if rel.starts_with('/') {
        return rel;
    }
    let mut parts: Vec<&str> = base_file.split('/').collect();
    parts.pop(); // drop file name
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.retain(|p| !p.is_empty());
    parts.join("/")
}

impl ComposeProject<'_> {
    fn lookup(&self, name: &str) -> (Option<String>, VarSource) {
        if let Some(v) = self.shell_env.get(name) {
            return (Some(v.clone()), VarSource::Shell);
        }
        if let Some(a) = self.dotenv.and_then(|d| d.get(name))
            && let Some(v) = a.literal().or_else(|| a.raw.clone())
        {
            return (
                Some(v.expose().to_string()),
                VarSource::DotEnv(a.key_span.clone()),
            );
        }
        (None, VarSource::Unset)
    }

    fn interpolate(&self, template: &Template) -> (SecretValue, InterpolationInfo) {
        let res = template.resolve(&|k| self.lookup(k).0);
        let sources = res
            .used
            .iter()
            .map(|v| {
                let (_, src) = self.lookup(v);
                let src = if res.defaults_used.contains(v) {
                    VarSource::Default
                } else {
                    src
                };
                (v.clone(), src)
            })
            .collect();
        let info = InterpolationInfo {
            sources,
            defaults_used: res.defaults_used.clone(),
            unset: res.unset.clone(),
            errors: res.errors.clone(),
        };
        (res.value, info)
    }

    fn effective_from_assignment(&self, a: &EnvAssignment, origin: VarOrigin) -> EffectiveVar {
        match &a.template {
            Some(t) => {
                let (value, info) = self.interpolate(t);
                EffectiveVar {
                    name: a.name.clone(),
                    value: Some(value),
                    origin,
                    key_span: a.key_span.clone(),
                    value_span: a.value_span.clone(),
                    template: Some(t.clone()),
                    interpolation: Some(info),
                    overridden: vec![],
                }
            }
            None => match &a.raw {
                Some(v) => EffectiveVar {
                    name: a.name.clone(),
                    value: Some(v.clone()),
                    origin,
                    key_span: a.key_span.clone(),
                    value_span: a.value_span.clone(),
                    template: None,
                    interpolation: None,
                    overridden: vec![],
                },
                None => {
                    // Pass-through from the environment.
                    let (v, src) = self.lookup(&a.name);
                    EffectiveVar {
                        name: a.name.clone(),
                        value: v.map(SecretValue::new),
                        origin: VarOrigin::Passthrough,
                        key_span: a.key_span.clone(),
                        value_span: None,
                        template: None,
                        interpolation: Some(InterpolationInfo {
                            unset: if src == VarSource::Unset {
                                vec![a.name.clone()]
                            } else {
                                vec![]
                            },
                            sources: vec![(a.name.clone(), src)],
                            defaults_used: vec![],
                            errors: vec![],
                        }),
                        overridden: vec![],
                    }
                }
            },
        }
    }

    /// Resolve the project into effective per-service configuration.
    pub fn resolve(&self) -> EffectiveCompose {
        let mut out = EffectiveCompose::default();
        // Merge services across files.
        let mut order: Vec<String> = vec![];
        let mut merged: HashMap<String, EffectiveService> = HashMap::new();
        // env_file vars and environment vars kept separately to apply precedence after merging.
        let mut env_files: HashMap<String, Vec<(String, String)>> = HashMap::new(); // service -> (compose file, path)
        let mut env_attr: HashMap<String, BTreeMap<String, EffectiveVar>> = HashMap::new();

        for model in &self.files {
            for svc in &model.services {
                let entry = merged.entry(svc.name.clone()).or_insert_with(|| {
                    order.push(svc.name.clone());
                    EffectiveService {
                        name: svc.name.clone(),
                        active: true,
                        image: None,
                        build: None,
                        environment: BTreeMap::new(),
                        depends_on: vec![],
                        secrets: vec![],
                        command: None,
                        entrypoint: None,
                        profiles: vec![],
                        ports: vec![],
                        definitions: vec![],
                        base_file: model.file.clone(),
                    }
                });
                entry.definitions.push(svc.name_span.clone());
                if let Some(img) = &svc.image {
                    let (v, _) = self.interpolate(&Template::parse(&img.value));
                    entry.image = Some(v.expose().to_string());
                }
                if svc.build.is_some() {
                    entry.build = svc.build.clone();
                }
                if svc.command.is_some() {
                    entry.command = svc.command.clone();
                }
                if svc.entrypoint.is_some() {
                    entry.entrypoint = svc.entrypoint.clone();
                }
                if !svc.profiles.is_empty() {
                    entry.profiles = svc.profiles.clone();
                }
                for d in &svc.depends_on {
                    if !entry.depends_on.contains(d) {
                        entry.depends_on.push(d.clone());
                    }
                }
                for p in &svc.ports {
                    if !entry.ports.contains(p) {
                        entry.ports.push(p.clone());
                    }
                }
                for s in &svc.secrets {
                    if !entry.secrets.contains(s) {
                        entry.secrets.push(s.clone());
                    }
                }
                let files = env_files.entry(svc.name.clone()).or_default();
                for f in &svc.env_files {
                    files.push((model.file.clone(), f.path.clone()));
                }
                let attrs = env_attr.entry(svc.name.clone()).or_default();
                for a in &svc.environment {
                    let mut ev = self.effective_from_assignment(a, VarOrigin::Environment);
                    if let Some(prev) = attrs.remove(&a.name) {
                        ev.overridden.push(prev.key_span.clone());
                        ev.overridden.extend(prev.overridden);
                    }
                    if let Some(info) = &ev.interpolation {
                        for e in &info.errors {
                            out.warnings.push(format!(
                                "service `{}`: required variable `{e}` is not set ({})",
                                svc.name, a.key_span
                            ));
                        }
                    }
                    attrs.insert(a.name.clone(), ev);
                }
            }
        }

        for name in order {
            let Some(mut svc) = merged.remove(&name) else {
                continue;
            };
            svc.active =
                svc.profiles.is_empty() || svc.profiles.iter().any(|p| self.profiles.contains(p));
            let mut env: BTreeMap<String, EffectiveVar> = BTreeMap::new();
            // 1) env_file (lowest), in order
            for (compose_file, path) in env_files.remove(&name).unwrap_or_default() {
                let key = join_relative(&compose_file, &path);
                match self.env_files.get(&key) {
                    Some(model) => {
                        for a in &model.vars {
                            let mut ev =
                                self.effective_from_assignment(a, VarOrigin::EnvFile(key.clone()));
                            if a.raw.is_none() {
                                // `KEY` alone in an env_file: pass-through from the environment.
                                ev.origin = VarOrigin::EnvFile(key.clone());
                            }
                            if let Some(prev) = env.remove(&a.name) {
                                ev.overridden.push(prev.key_span.clone());
                            }
                            env.insert(a.name.clone(), ev);
                        }
                    }
                    None => out
                        .warnings
                        .push(format!("service `{name}`: env_file `{key}` not found")),
                }
            }
            // 2) environment attribute (highest)
            for (k, mut ev) in env_attr.remove(&name).unwrap_or_default() {
                if let Some(prev) = env.remove(&k) {
                    ev.overridden.push(prev.key_span.clone());
                    ev.overridden.extend(prev.overridden);
                }
                env.insert(k, ev);
            }
            // Pass-through variables that are unset do not exist in the container.
            env.retain(|_, v| v.value.is_some());
            svc.environment = env;
            out.services.insert(name, svc);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose::parse_compose;
    use crate::dotenv::parse_dotenv;
    use crate::yaml::parse_yaml;

    fn compose(file: &str, text: &str) -> ComposeModel {
        let root = parse_yaml(file, text).unwrap().remove(0);
        parse_compose(file, text, &root).0
    }

    #[test]
    fn join() {
        assert_eq!(join_relative("compose.yaml", ".env"), ".env");
        assert_eq!(
            join_relative("deploy/compose.yaml", "./app.env"),
            "deploy/app.env"
        );
        assert_eq!(join_relative("deploy/x/compose.yaml", "../../.env"), ".env");
    }

    #[test]
    fn precedence_and_interpolation() {
        let base = compose(
            "compose.yaml",
            "services:\n  api:\n    image: app:${TAG:-latest}\n    env_file: [app.env]\n    environment:\n      A: base\n      PW: ${DB_PW:-changeme}\n      PASS:\n      MISSING:\n",
        );
        let over = compose(
            "compose.override.yaml",
            "services:\n  api:\n    environment:\n      A: override\n",
        );
        let (dotenv, _) = parse_dotenv(".env", "TAG=1.2\nPASS=fromdotenv\n");
        let (appenv, _) = parse_dotenv("app.env", "A=fromfile\nONLY_FILE=x\n");
        let mut files = HashMap::new();
        files.insert("app.env".to_string(), &appenv);
        let project = ComposeProject {
            files: vec![&base, &over],
            dotenv: Some(&dotenv),
            env_files: files,
            shell_env: BTreeMap::new(),
            profiles: vec![],
        };
        let eff = project.resolve();
        let api = &eff.services["api"];
        assert_eq!(api.image.as_deref(), Some("app:1.2"));
        let v = |k: &str| {
            api.environment
                .get(k)
                .map(|e| e.value.as_ref().unwrap().expose().to_string())
        };
        assert_eq!(v("A").as_deref(), Some("override"));
        assert_eq!(api.environment["A"].overridden.len(), 2);
        assert_eq!(v("PW").as_deref(), Some("changeme"));
        assert_eq!(
            api.environment["PW"]
                .interpolation
                .as_ref()
                .unwrap()
                .defaults_used,
            vec!["DB_PW"]
        );
        assert_eq!(v("PASS").as_deref(), Some("fromdotenv"));
        assert_eq!(v("ONLY_FILE").as_deref(), Some("x"));
        assert!(!api.environment.contains_key("MISSING"));
    }

    #[test]
    fn shell_beats_dotenv_and_profiles() {
        let base = compose(
            "compose.yaml",
            "services:\n  a:\n    image: x\n    environment: [\"V=${V}\"]\n  dbg:\n    image: y\n    profiles: [debug]\n",
        );
        let (dotenv, _) = parse_dotenv(".env", "V=dot\n");
        let mut shell = BTreeMap::new();
        shell.insert("V".to_string(), "shell".to_string());
        let project = ComposeProject {
            files: vec![&base],
            dotenv: Some(&dotenv),
            env_files: HashMap::new(),
            shell_env: shell,
            profiles: vec![],
        };
        let eff = project.resolve();
        assert_eq!(
            eff.services["a"].environment["V"]
                .value
                .as_ref()
                .unwrap()
                .expose(),
            "shell"
        );
        assert!(!eff.services["dbg"].active);
    }
}
