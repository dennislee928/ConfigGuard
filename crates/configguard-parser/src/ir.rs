//! Configuration intermediate representation shared by all parsers.

use configguard_domain::{SecretValue, SourceSpan};
use serde::{Deserialize, Serialize};

use crate::compose::ComposeModel;
use crate::dockerfile::DockerfileModel;
use crate::error::ParseError;
use crate::template::Template;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Compose,
    Dockerfile,
    DotEnv,
    Yaml,
    Json,
    Toml,
    Ini,
    Properties,
    GithubWorkflow,
    GitlabCi,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Compose => "compose",
            FileKind::Dockerfile => "dockerfile",
            FileKind::DotEnv => "dotenv",
            FileKind::Yaml => "yaml",
            FileKind::Json => "json",
            FileKind::Toml => "toml",
            FileKind::Ini => "ini",
            FileKind::Properties => "properties",
            FileKind::GithubWorkflow => "github_workflow",
            FileKind::GitlabCi => "gitlab_ci",
        }
    }
}

/// A file handed to the parser (read by an adapter; the parser does no I/O).
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Workspace-relative path with `/` separators.
    pub path: String,
    pub kind: FileKind,
    pub text: String,
    /// True when the file is excluded from version control (e.g. a gitignored `.env`).
    pub ignored_by_vcs: bool,
    /// Whether git tracks the file: `Some(true)` committed or staged,
    /// `Some(false)` untracked, `None` unknown (not a git work tree).
    pub tracked_by_vcs: Option<bool>,
}

impl SourceFile {
    pub fn new(path: impl Into<String>, kind: FileKind, text: impl Into<String>) -> Self {
        SourceFile {
            path: path.into(),
            kind,
            text: text.into(),
            ignored_by_vcs: false,
            tracked_by_vcs: None,
        }
    }
}

/// Where a key/value lives semantically.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntryContext {
    ComposeEnvironment {
        service: String,
    },
    ComposeBuildArg {
        service: String,
    },
    /// A `--flag value` / `--flag=value` pair inside `command`/`entrypoint`/`healthcheck`.
    ComposeCommandArg {
        service: String,
        field: String,
    },
    ComposeField {
        service: Option<String>,
    },
    DockerfileArg {
        stage: String,
    },
    DockerfileEnv {
        stage: String,
    },
    DockerfileLabel {
        stage: String,
    },
    DockerfileCommandArg {
        stage: String,
        instruction: String,
    },
    DotEnv,
    CiVariable {
        job: Option<String>,
    },
    CiInput {
        job: Option<String>,
        step: Option<String>,
    },
    Generic,
}

impl EntryContext {
    pub fn service(&self) -> Option<&str> {
        match self {
            EntryContext::ComposeEnvironment { service }
            | EntryContext::ComposeBuildArg { service }
            | EntryContext::ComposeCommandArg { service, .. } => Some(service),
            EntryContext::ComposeField { service } => service.as_deref(),
            _ => None,
        }
    }

    /// Dockerfile contexts whose values persist into image layers / metadata.
    pub fn is_dockerfile_persisted(&self) -> bool {
        matches!(
            self,
            EntryContext::DockerfileEnv { .. } | EntryContext::DockerfileLabel { .. }
        )
    }
}

/// A key/value occurrence in a configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigEntry {
    pub file: String,
    /// Leaf key (e.g. `DB_PASSWORD`, `--requirepass`, `password`).
    pub key: String,
    /// Logical dotted path (e.g. `services.database.environment.DB_PASSWORD`).
    pub path: String,
    /// Raw value text after unquoting; `None` if the key has no value.
    pub raw: Option<SecretValue>,
    /// Parsed interpolation template of the value (if the format interpolates).
    pub template: Option<Template>,
    pub key_span: SourceSpan,
    pub value_span: Option<SourceSpan>,
    pub context: EntryContext,
}

impl ConfigEntry {
    /// Literal value if the entry has a value without interpolation.
    pub fn literal(&self) -> Option<SecretValue> {
        match &self.template {
            Some(t) => t.literal(),
            None => self.raw.clone(),
        }
    }

    /// Location used for findings: the value if present, else the key.
    pub fn span(&self) -> &SourceSpan {
        self.value_span.as_ref().unwrap_or(&self.key_span)
    }
}

/// Result of parsing a single file.
#[derive(Debug, Clone, Default)]
pub struct ParsedFile {
    pub file: String,
    pub kind: Option<FileKind>,
    pub entries: Vec<ConfigEntry>,
    pub compose: Option<ComposeModel>,
    pub dockerfile: Option<DockerfileModel>,
    pub dotenv: Option<crate::dotenv::DotEnvModel>,
    pub errors: Vec<ParseError>,
}

/// A string value with its location (for non-secret structural fields).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Spanned<T> {
    pub value: T,
    pub span: SourceSpan,
}

/// An environment-style assignment (`KEY=VALUE`), shared by Compose, Dockerfile and dotenv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAssignment {
    pub name: String,
    pub raw: Option<SecretValue>,
    pub template: Option<Template>,
    pub key_span: SourceSpan,
    pub value_span: Option<SourceSpan>,
}

impl EnvAssignment {
    pub fn literal(&self) -> Option<SecretValue> {
        match &self.template {
            Some(t) => t.literal(),
            None => self.raw.clone(),
        }
    }

    pub fn to_entry(&self, file: &str, path: String, context: EntryContext) -> ConfigEntry {
        ConfigEntry {
            file: file.to_string(),
            key: self.name.clone(),
            path,
            raw: self.raw.clone(),
            template: self.template.clone(),
            key_span: self.key_span.clone(),
            value_span: self.value_span.clone(),
            context,
        }
    }
}

pub(crate) fn span(file: &str, text: &str, range: std::ops::Range<usize>) -> SourceSpan {
    SourceSpan::from_offsets(file, text, range)
}
