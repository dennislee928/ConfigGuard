//! Image intelligence orchestration: build contexts (L0, always, local only),
//! local Docker images and registries (only with `--intelligence auto`).

use std::path::{Path, PathBuf};

use configguard_adapters::cache::{ContractCache, default_dir};
use configguard_adapters::fs::{read_bounded, resolve_in_workspace};
use configguard_adapters::image::{
    CollectOptions, ImageError, collect_from_docker, collect_from_registry,
};
use configguard_analysis::ServiceContract;
use configguard_domain::{Capability, CapabilityGate, CredentialContract};
use configguard_intelligence::{
    ANALYSIS_VERSION, ContextReader, ImageEvidence, from_build_context, infer_contract,
};
use configguard_parser::ParsedFile;
use configguard_parser::project::ResolvedProject;
use configguard_parser::resolver::join_relative;

const CONTEXT_FILE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IntelligenceMode {
    /// Build contexts only (no network, no Docker engine).
    #[default]
    Local,
    /// Also query the local Docker engine and registries for referenced images.
    Auto,
}

#[derive(Debug, Clone, Default)]
pub struct IntelligenceOptions {
    pub mode: IntelligenceMode,
    pub deep: bool,
    pub allow_private_registry: bool,
}

/// Workspace reader for build contexts (gated, bounded, symlink-safe).
struct WorkspaceContext<'a> {
    root: &'a Path,
    gate: &'a CapabilityGate,
}

impl ContextReader for WorkspaceContext<'_> {
    fn read(&self, path: &str) -> Option<String> {
        self.gate.require(Capability::ReadWorkspace).ok()?;
        let p = resolve_in_workspace(self.root, path).ok()?;
        if !p.is_file() {
            return None;
        }
        read_bounded(&self.root.canonicalize().ok()?, &p, CONTEXT_FILE_LIMIT).ok()
    }

    fn list(&self, dir: &str) -> Vec<String> {
        if self.gate.require(Capability::ReadWorkspace).is_err() {
            return vec![];
        }
        let Ok(base) = resolve_in_workspace(self.root, if dir.is_empty() { "." } else { dir })
        else {
            return vec![];
        };
        let mut out = vec![];
        let mut stack: Vec<(PathBuf, String, usize)> = vec![(base, dir.to_string(), 0)];
        while let Some((p, rel, depth)) = stack.pop() {
            if depth > 6 || out.len() >= 500 {
                break;
            }
            let Ok(rd) = std::fs::read_dir(&p) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if matches!(name.as_str(), ".git" | "node_modules" | "target" | ".venv") {
                    continue;
                }
                let child_rel = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                match e.file_type() {
                    Ok(t) if t.is_dir() => stack.push((e.path(), child_rel, depth + 1)),
                    Ok(t) if t.is_file() => out.push(child_rel),
                    _ => {}
                }
            }
        }
        out
    }
}

/// Contract from a build context in the workspace (L0).
pub fn contract_for_context(
    gate: &CapabilityGate,
    root: &Path,
    parsed: &[ParsedFile],
    dockerfile_path: &str,
    context_dir: &str,
) -> Option<CredentialContract> {
    let model = parsed
        .iter()
        .find(|p| p.file == dockerfile_path)?
        .dockerfile
        .as_ref()?;
    let reader = WorkspaceContext { root, gate };
    let ev = from_build_context(dockerfile_path, context_dir, model, &reader)?;
    Some(infer_contract(&ev))
}

/// Contract for an image reference: local Docker first, then the registry.
pub fn contract_for_image(
    gate: &CapabilityGate,
    image: &str,
    opts: &IntelligenceOptions,
) -> Result<(CredentialContract, String), ImageError> {
    let collect = CollectOptions {
        deep: opts.deep,
        allow_private_registry: opts.allow_private_registry,
        ..Default::default()
    };
    let cache = default_dir().and_then(|d| ContractCache::open(&d).ok());
    let from = |ev: ImageEvidence, source: &str| -> (CredentialContract, String) {
        let c = infer_contract(&ev);
        if let Some(cache) = &cache {
            let _ = cache.put(&c, opts.deep);
        }
        (c, source.to_string())
    };
    match collect_from_docker(gate, image, &collect) {
        Ok(ev) => return Ok(from(ev, "local docker")),
        Err(ImageError::Capability(e)) => return Err(ImageError::Capability(e)),
        Err(e) => tracing::debug!(image, error = %e, "local docker lookup failed; trying registry"),
    }
    // Metadata first: gives the digest, which keys the deep cache.
    let meta = collect_from_registry(
        gate,
        image,
        &CollectOptions {
            deep: false,
            ..collect.clone()
        },
    )?;
    if opts.deep {
        if let (Some(cache), Some(d)) = (&cache, meta.identity.digest.as_deref())
            && let Ok(Some(hit)) = cache.get(d, ANALYSIS_VERSION, true)
        {
            return Ok((hit, "registry (cached)".into()));
        }
        return Ok(from(
            collect_from_registry(gate, image, &collect)?,
            "registry",
        ));
    }
    Ok(from(meta, "registry"))
}

/// Contracts for every Compose service in the workspace.
pub fn collect_contracts(
    gate: &CapabilityGate,
    root: &Path,
    parsed: &[ParsedFile],
    projects: &[ResolvedProject],
    opts: &IntelligenceOptions,
) -> (Vec<ServiceContract>, Vec<String>) {
    let mut out = vec![];
    let mut warnings = vec![];
    for p in projects {
        for svc in p.effective.services.values().filter(|s| s.active) {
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
                if let Some(c) = contract_for_context(gate, root, parsed, &df_path, &ctx) {
                    out.push(ServiceContract {
                        project: p.spec.id(),
                        service: svc.name.clone(),
                        contract: c,
                        source: format!(
                            "build context `{}`",
                            if ctx.is_empty() { "." } else { &ctx }
                        ),
                    });
                }
                continue;
            }
            let Some(image) = &svc.image else { continue };
            if opts.mode != IntelligenceMode::Auto {
                continue;
            }
            match contract_for_image(gate, image, opts) {
                Ok((c, source)) => out.push(ServiceContract {
                    project: p.spec.id(),
                    service: svc.name.clone(),
                    contract: c,
                    source,
                }),
                Err(e) => warnings.push(format!(
                    "image intelligence for `{image}` (service `{}`): {e}",
                    svc.name
                )),
            }
        }
    }
    (out, warnings)
}
