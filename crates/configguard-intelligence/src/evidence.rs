//! Evidence about an image or build context, as handed over by collectors.

use std::collections::BTreeMap;

use configguard_domain::{EvidenceRef, EvidenceSource, ImageIdentity, SecretValue, SourceSpan};
use configguard_parser::dockerfile::DockerfileModel;

/// Where a file inside the image came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOrigin {
    /// Copied from the workspace build context (workspace-relative path).
    Workspace(String),
    /// Read from an image layer.
    Layer,
}

#[derive(Debug, Clone)]
pub struct ImageFile {
    pub content: String,
    pub origin: FileOrigin,
}

#[derive(Debug, Clone)]
pub struct EnvEvidence {
    pub name: String,
    pub value: SecretValue,
    pub origin: EvidenceRef,
}

/// Collected evidence for one subject.
#[derive(Debug, Clone)]
pub struct ImageEvidence {
    pub identity: ImageIdentity,
    pub env: Vec<EnvEvidence>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub workdir: Option<String>,
    /// Files available, keyed by absolute path inside the image.
    pub files: BTreeMap<String, ImageFile>,
    /// Evidence levels consulted (L0..L6).
    pub levels: Vec<String>,
    /// L2 provenance, when known.
    pub provenance: Option<configguard_domain::ImageProvenance>,
}

impl ImageEvidence {
    /// Evidence reference pointing at a line of a file inside the image.
    pub fn file_ref(&self, path: &str, line: u32, what: impl Into<String>) -> EvidenceRef {
        let description = what.into();
        match self.files.get(path) {
            Some(ImageFile {
                origin: FileOrigin::Workspace(ws),
                content,
            }) => {
                let start = content
                    .split_inclusive('\n')
                    .take(line.saturating_sub(1) as usize)
                    .map(str::len)
                    .sum::<usize>();
                let end = content[start.min(content.len())..]
                    .find('\n')
                    .map(|e| start + e)
                    .unwrap_or(content.len());
                EvidenceRef::workspace(
                    SourceSpan::from_offsets(ws.clone(), content, start.min(content.len())..end),
                    description,
                )
            }
            _ => EvidenceRef {
                source: EvidenceSource::ImageLayer {
                    image: self.identity.reference.clone(),
                    digest: self.identity.digest.clone(),
                    path: format!("{path}:{line}"),
                },
                description,
            },
        }
    }

    pub fn config_ref(&self, field: &str, what: impl Into<String>) -> EvidenceRef {
        EvidenceRef {
            source: EvidenceSource::ImageConfig {
                image: self.identity.reference.clone(),
                digest: self.identity.digest.clone(),
                field: field.to_string(),
            },
            description: what.into(),
        }
    }
}

/// Read access to the workspace for build-context collection (implemented by core).
pub trait ContextReader {
    /// Read a workspace-relative file (text only, size-limited); `None` if unavailable.
    fn read(&self, path: &str) -> Option<String>;
    /// List workspace-relative files under a workspace-relative directory (recursive, bounded).
    fn list(&self, dir: &str) -> Vec<String>;
}

fn join(base: &str, rel: &str) -> String {
    configguard_parser::resolver::join_relative(&format!("{base}/x"), rel)
}

fn image_join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// L0: evidence from a Dockerfile and its build context in the workspace.
pub fn from_build_context(
    dockerfile_path: &str,
    context_dir: &str,
    model: &DockerfileModel,
    reader: &dyn ContextReader,
) -> Option<ImageEvidence> {
    let stage = model.final_stage()?;
    let workdir = stage.workdir.clone();
    let mut files = BTreeMap::new();
    for copy in stage.copies.iter().filter(|c| c.from.is_none()) {
        let dest_is_dir = copy.dest.ends_with('/') || copy.sources.len() > 1 || copy.dest == ".";
        let dest_abs = if copy.dest.starts_with('/') {
            copy.dest.clone()
        } else {
            image_join(
                workdir.as_deref().unwrap_or("/"),
                copy.dest.trim_start_matches("./"),
            )
        };
        for src in &copy.sources {
            if src.contains('*') || src.contains("://") {
                continue;
            }
            let ws_src = join(context_dir, src);
            if let Some(content) = reader.read(&ws_src) {
                let name = ws_src.rsplit('/').next().unwrap_or(&ws_src);
                let dest = if dest_is_dir {
                    image_join(&dest_abs, name)
                } else {
                    dest_abs.clone()
                };
                files.insert(
                    dest,
                    ImageFile {
                        content,
                        origin: FileOrigin::Workspace(ws_src),
                    },
                );
            } else {
                // Directory copy: map every file below it.
                let prefix = if ws_src.is_empty() {
                    String::new()
                } else {
                    format!("{ws_src}/")
                };
                for f in reader.list(&ws_src).into_iter().take(500) {
                    let rel = f.strip_prefix(&prefix).unwrap_or(&f).to_string();
                    if let Some(content) = reader.read(&f) {
                        files.insert(
                            image_join(&dest_abs, &rel),
                            ImageFile {
                                content,
                                origin: FileOrigin::Workspace(f),
                            },
                        );
                    }
                }
            }
        }
    }
    let mut ev = ImageEvidence {
        identity: ImageIdentity {
            reference: format!("context:{context_dir}"),
            digest: None,
            platform: None,
        },
        env: vec![],
        entrypoint: stage.entrypoint.clone().unwrap_or_default(),
        cmd: stage.cmd.clone().unwrap_or_default(),
        workdir,
        files,
        levels: vec!["L0".into()],
        provenance: None,
    };
    for e in &stage.envs {
        if let Some(v) = e.literal() {
            ev.env.push(EnvEvidence {
                name: e.name.clone(),
                value: v,
                origin: EvidenceRef::workspace(
                    e.key_span.clone(),
                    format!("ENV `{}` in {dockerfile_path}", e.name),
                ),
            });
        }
    }
    Some(ev)
}
