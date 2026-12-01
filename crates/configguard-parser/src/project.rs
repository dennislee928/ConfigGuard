//! Group parsed files into Compose projects (base file + overrides + `.env`)
//! and resolve them. Pure: works on already-parsed files.

use std::collections::{BTreeMap, HashMap};

use crate::compose::ComposeModel;
use crate::dotenv::DotEnvModel;
use crate::ir::{FileKind, ParsedFile};
use crate::resolver::{ComposeProject, EffectiveCompose};

/// Compose project layout discovered in the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSpec {
    /// Directory of the project (workspace-relative, "" for the root).
    pub dir: String,
    /// Compose files in merge order.
    pub compose_files: Vec<String>,
    /// Project `.env` used for interpolation.
    pub dotenv: Option<String>,
}

impl ProjectSpec {
    /// Stable project identifier, e.g. `compose.yaml` or `deploy/compose.yaml+compose.prod.yaml`.
    pub fn id(&self) -> String {
        let names: Vec<&str> = self
            .compose_files
            .iter()
            .map(|f| f.rsplit('/').next().unwrap_or(f))
            .collect();
        if self.dir.is_empty() {
            names.join("+")
        } else {
            format!("{}/{}", self.dir, names.join("+"))
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedProject {
    pub spec: ProjectSpec,
    pub effective: EffectiveCompose,
}

const BASE_NAMES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

fn dir_and_name(path: &str) -> (String, String) {
    match path.rsplit_once('/') {
        Some((d, n)) => (d.to_string(), n.to_string()),
        None => (String::new(), path.to_string()),
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Discover Compose projects among parsed files.
pub fn discover_projects(files: &[ParsedFile]) -> Vec<ProjectSpec> {
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut dotenvs: HashMap<String, String> = HashMap::new();
    for f in files {
        let (dir, name) = dir_and_name(&f.file);
        match f.kind {
            Some(FileKind::Compose) if f.compose.is_some() => {
                by_dir.entry(dir).or_default().push(name)
            }
            Some(FileKind::DotEnv) if name == ".env" => {
                dotenvs.insert(dir, f.file.clone());
            }
            _ => {}
        }
    }
    let mut out = vec![];
    for (dir, mut names) in by_dir {
        names.sort();
        let dotenv = dotenvs.get(&dir).cloned();
        let base = BASE_NAMES
            .iter()
            .find(|b| names.iter().any(|n| n == *b))
            .map(|b| b.to_string());
        let is_override = |n: &str| n.contains(".override.");
        match base {
            Some(base) => {
                let stem = base
                    .trim_end_matches(".yaml")
                    .trim_end_matches(".yml")
                    .to_string();
                let mut files = vec![join(&dir, &base)];
                for n in names
                    .iter()
                    .filter(|n| is_override(n) && n.starts_with(&stem))
                {
                    files.push(join(&dir, n));
                }
                out.push(ProjectSpec {
                    dir: dir.clone(),
                    compose_files: files.clone(),
                    dotenv: dotenv.clone(),
                });
                // Environment-specific files (compose.prod.yaml) layered on the base.
                for n in names
                    .iter()
                    .filter(|n| **n != base && !is_override(n) && !BASE_NAMES.contains(&n.as_str()))
                {
                    let mut layered = files.clone();
                    layered.push(join(&dir, n));
                    out.push(ProjectSpec {
                        dir: dir.clone(),
                        compose_files: layered,
                        dotenv: dotenv.clone(),
                    });
                }
            }
            None => {
                for n in &names {
                    out.push(ProjectSpec {
                        dir: dir.clone(),
                        compose_files: vec![join(&dir, n)],
                        dotenv: dotenv.clone(),
                    });
                }
            }
        }
    }
    out
}

/// Discover and resolve all Compose projects.
pub fn resolve_projects(
    files: &[ParsedFile],
    shell_env: &BTreeMap<String, String>,
    profiles: &[String],
) -> Vec<ResolvedProject> {
    let by_path: HashMap<&str, &ParsedFile> = files.iter().map(|f| (f.file.as_str(), f)).collect();
    let env_files: HashMap<String, &DotEnvModel> = files
        .iter()
        .filter_map(|f| f.dotenv.as_ref().map(|d| (f.file.clone(), d)))
        .collect();
    discover_projects(files)
        .into_iter()
        .map(|spec| {
            let models: Vec<&ComposeModel> = spec
                .compose_files
                .iter()
                .filter_map(|p| by_path.get(p.as_str())?.compose.as_ref())
                .collect();
            let project = ComposeProject {
                files: models,
                dotenv: spec
                    .dotenv
                    .as_deref()
                    .and_then(|p| env_files.get(p).copied()),
                env_files: env_files.clone(),
                shell_env: shell_env.clone(),
                profiles: profiles.to_vec(),
            };
            let effective = project.resolve();
            ResolvedProject { spec, effective }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SourceFile, parse_file};

    fn pf(path: &str, kind: FileKind, text: &str) -> ParsedFile {
        parse_file(&SourceFile::new(path, kind, text))
    }

    #[test]
    fn groups_base_override_and_env_specific() {
        let files = vec![
            pf(
                "compose.yaml",
                FileKind::Compose,
                "services:\n  a:\n    image: x\n",
            ),
            pf(
                "compose.override.yaml",
                FileKind::Compose,
                "services:\n  a:\n    image: y\n",
            ),
            pf(
                "compose.prod.yaml",
                FileKind::Compose,
                "services:\n  a:\n    image: z\n",
            ),
            pf(".env", FileKind::DotEnv, "A=1\n"),
            pf(
                "other/docker-compose.yml",
                FileKind::Compose,
                "services:\n  b:\n    image: b\n",
            ),
        ];
        let specs = discover_projects(&files);
        assert_eq!(specs.len(), 3);
        assert_eq!(
            specs[0].compose_files,
            vec!["compose.yaml", "compose.override.yaml"]
        );
        assert_eq!(specs[0].dotenv.as_deref(), Some(".env"));
        assert_eq!(
            specs[1].compose_files,
            vec!["compose.yaml", "compose.override.yaml", "compose.prod.yaml"]
        );
        assert_eq!(specs[2].id(), "other/docker-compose.yml");
        let resolved = resolve_projects(&files, &BTreeMap::new(), &[]);
        assert_eq!(
            resolved[0].effective.services["a"].image.as_deref(),
            Some("y")
        );
        assert_eq!(
            resolved[1].effective.services["a"].image.as_deref(),
            Some("z")
        );
    }
}
