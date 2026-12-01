//! Docker CLI helpers for verification (build and sandboxed Compose runs),
//! executed through the trusted process adapter.

use std::path::{Path, PathBuf};

use configguard_domain::{Capability, CapabilityGate, SecretValue};

use crate::layers::{LayerFiles, LayerLimits, find_values_in_layer};
use crate::process::{ProcessError, resolve_binary, run};

#[derive(Debug, Clone)]
pub struct Docker {
    pub gate: CapabilityGate,
    pub binary: PathBuf,
}

impl Docker {
    pub fn new(
        gate: CapabilityGate,
        path_var: &str,
        workspace: &Path,
    ) -> Result<Docker, ProcessError> {
        Ok(Docker {
            binary: resolve_binary("docker", path_var, Some(workspace))?,
            gate,
        })
    }

    fn run(&self, args: &[&str]) -> Result<String, ProcessError> {
        Ok(run(&self.gate, &self.binary, args, None)?.stdout)
    }

    /// `docker build` a context; returns the image id.
    pub fn build(
        &self,
        context: &Path,
        dockerfile: &Path,
        tag: &str,
    ) -> Result<String, ProcessError> {
        let ctx = context.to_string_lossy();
        let df = dockerfile.to_string_lossy();
        Ok(self
            .run(&["build", "-q", "-t", tag, "-f", &df, &ctx])?
            .trim()
            .to_string())
    }

    pub fn remove_image(&self, tag: &str) {
        let _ = self.run(&["image", "rm", "-f", tag]);
    }

    /// Start services of a Compose project in an isolated project namespace (sandbox).
    pub fn compose_up(
        &self,
        project: &str,
        root: &Path,
        files: &[PathBuf],
        services: &[String],
    ) -> Result<(), ProcessError> {
        self.gate.require(Capability::ExecuteSandbox)?;
        let root_s = root.to_string_lossy().to_string();
        let file_args: Vec<String> = files
            .iter()
            .flat_map(|f| ["-f".to_string(), f.to_string_lossy().to_string()])
            .collect();
        let mut args: Vec<&str> = vec!["compose", "-p", project, "--project-directory", &root_s];
        args.extend(file_args.iter().map(String::as_str));
        args.extend(["up", "-d", "--wait", "--wait-timeout", "120"]);
        args.extend(services.iter().map(String::as_str));
        self.run(&args).map(|_| ())
    }

    /// Host address of a published container port.
    pub fn compose_port(
        &self,
        project: &str,
        root: &Path,
        files: &[PathBuf],
        service: &str,
        port: u16,
    ) -> Option<String> {
        let root_s = root.to_string_lossy().to_string();
        let file_args: Vec<String> = files
            .iter()
            .flat_map(|f| ["-f".to_string(), f.to_string_lossy().to_string()])
            .collect();
        let port_s = port.to_string();
        let mut args: Vec<&str> = vec!["compose", "-p", project, "--project-directory", &root_s];
        args.extend(file_args.iter().map(String::as_str));
        args.extend(["port", service, &port_s]);
        self.run(&args)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn compose_down(&self, project: &str, root: &Path, files: &[PathBuf]) {
        let root_s = root.to_string_lossy().to_string();
        let file_args: Vec<String> = files
            .iter()
            .flat_map(|f| ["-f".to_string(), f.to_string_lossy().to_string()])
            .collect();
        let mut args: Vec<&str> = vec!["compose", "-p", project, "--project-directory", &root_s];
        args.extend(file_args.iter().map(String::as_str));
        args.extend(["down", "-v", "--remove-orphans"]);
        let _ = self.run(&args);
    }
}

/// Search a local image (all layers and the config) for any of `needles`.
/// Returns locations such as `layer:/app/.env` or `config:Env`.
pub fn find_values_in_image(
    gate: &CapabilityGate,
    image: &str,
    needles: &[SecretValue],
    limits: &LayerLimits,
) -> Result<Vec<String>, crate::image::ImageError> {
    use futures_util::StreamExt;
    gate.require(Capability::ReadImageMetadata)?;
    gate.require(Capability::DownloadImageLayers)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| crate::image::ImageError::Docker(e.to_string()))?;
    rt.block_on(async {
        let docker = bollard::Docker::connect_with_local_defaults()
            .map_err(|e| crate::image::ImageError::Docker(e.to_string()))?;
        let inspect = docker
            .inspect_image(
                image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .map_err(|e| crate::image::ImageError::Docker(e.to_string()))?;
        let config_text = serde_json::to_string(&inspect.config).unwrap_or_default();
        let mut hits = vec![];
        if needles
            .iter()
            .any(|n| !n.is_empty() && config_text.contains(n.expose()))
        {
            hits.push("config (Env/Cmd/Labels)".to_string());
        }
        let mut stream =
            docker.export_image(image, None::<bollard::query_parameters::ExportImageOptions>);
        let mut outer = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| crate::image::ImageError::Docker(e.to_string()))?;
            if outer.len() as u64 + chunk.len() as u64 > limits.max_total_bytes {
                return Err(crate::image::ImageError::Layer(
                    crate::layers::LayerError::TooLarge(limits.max_total_bytes),
                ));
            }
            outer.extend_from_slice(&chunk);
        }
        let bytes_needles: Vec<&[u8]> = needles.iter().map(|n| n.expose().as_bytes()).collect();
        let mut seen = LayerFiles::default();
        let mut archive = tar::Archive::new(outer.as_slice());
        for entry in archive
            .entries()
            .map_err(|e| crate::image::ImageError::Config(e.to_string()))?
        {
            let mut entry = entry.map_err(|e| crate::image::ImageError::Config(e.to_string()))?;
            let path = entry
                .path()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            if !(path.ends_with(".tar") || path.starts_with("blobs/")) {
                continue;
            }
            let mut layer = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut layer)
                .map_err(|e| crate::image::ImageError::Config(e.to_string()))?;
            if let Ok(found) = find_values_in_layer(&layer, &bytes_needles, limits, &mut seen) {
                hits.extend(found.into_iter().map(|p| format!("layer:{p}")));
            }
        }
        hits.sort();
        hits.dedup();
        Ok(hits)
    })
}
