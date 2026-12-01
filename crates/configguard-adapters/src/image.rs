//! Image collectors: OCI registries (L1/L4) and the local Docker engine (L0/L4).
//! Both produce `ImageEvidence` for the pure inference engine.

use std::collections::BTreeMap;

use configguard_domain::{
    Capability, CapabilityError, CapabilityGate, EvidenceRef, EvidenceSource, ImageIdentity,
    ImageProvenance, SecretValue,
};
use configguard_intelligence::evidence::{EnvEvidence, FileOrigin, ImageFile};
use configguard_intelligence::{ImageEvidence, ImageRef};
use serde_json::Value;
use thiserror::Error;

use crate::layers::{LayerError, LayerFiles, LayerLimits, apply_layer, script_selector};
use crate::net::{NetError, check_registry_host};

#[derive(Debug, Error)]
pub enum ImageError {
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    #[error(transparent)]
    Network(#[from] NetError),
    #[error(transparent)]
    Layer(#[from] LayerError),
    #[error("invalid image reference: {0}")]
    Reference(String),
    #[error("registry error: {0}")]
    Registry(String),
    #[error("docker engine error: {0}")]
    Docker(String),
    #[error("image config is malformed: {0}")]
    Config(String),
    #[error("layer of {0} bytes exceeds the download limit")]
    LayerTooLarge(i64),
}

#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Download layers and read the image filesystem (L4).
    pub deep: bool,
    pub allow_private_registry: bool,
    pub limits: LayerLimits,
    /// Max compressed size of a single downloaded layer.
    pub max_layer_download: i64,
}

impl Default for CollectOptions {
    fn default() -> Self {
        CollectOptions {
            deep: false,
            allow_private_registry: false,
            limits: LayerLimits::default(),
            max_layer_download: 512 * 1024 * 1024,
        }
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Build evidence from an OCI/Docker image config JSON (`{"config": {...}}` or the inner object).
pub fn evidence_from_config(
    identity: ImageIdentity,
    config_json: &str,
) -> Result<ImageEvidence, ImageError> {
    let root: Value =
        serde_json::from_str(config_json).map_err(|e| ImageError::Config(e.to_string()))?;
    let cfg = root
        .get("config")
        .or_else(|| root.get("Config"))
        .unwrap_or(&root);
    let mut env = vec![];
    for kv in strings(cfg.get("Env").unwrap_or(&Value::Null)) {
        if let Some((k, v)) = kv.split_once('=') {
            env.push(EnvEvidence {
                name: k.to_string(),
                value: SecretValue::new(v),
                origin: EvidenceRef {
                    source: EvidenceSource::ImageConfig {
                        image: identity.reference.clone(),
                        digest: identity.digest.clone(),
                        field: format!("Env.{k}"),
                    },
                    description: format!("image config sets `{k}`"),
                },
            });
        }
    }
    // L2: OCI source/revision labels.
    let label = |k: &str| {
        cfg.get("Labels")
            .and_then(|l| l.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let source = label("org.opencontainers.image.source");
    let revision = label("org.opencontainers.image.revision");
    let provenance = (source.is_some() || revision.is_some()).then(|| ImageProvenance {
        evidence: vec![EvidenceRef {
            source: EvidenceSource::Provenance {
                image: identity.reference.clone(),
                digest: identity.digest.clone(),
            },
            description: "OCI source/revision labels".into(),
        }],
        source,
        revision,
        attested: false,
    });
    let mut levels = vec!["L1".to_string()];
    if provenance.is_some() {
        levels.push("L2".into());
    }
    Ok(ImageEvidence {
        identity,
        env,
        entrypoint: strings(cfg.get("Entrypoint").unwrap_or(&Value::Null)),
        cmd: strings(cfg.get("Cmd").unwrap_or(&Value::Null)),
        workdir: cfg
            .get("WorkingDir")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        files: BTreeMap::new(),
        levels,
        provenance,
    })
}

/// L2: whether an image index publishes a provenance attestation for `digest`
/// (BuildKit `attestation-manifest` entries referencing the image manifest).
pub fn index_attests(index: &oci_client::manifest::OciImageIndex, digest: &str) -> bool {
    index.manifests.iter().any(|m| {
        m.annotations.as_ref().is_some_and(|a| {
            a.get("vnd.docker.reference.type").map(String::as_str) == Some("attestation-manifest")
                && a.get("vnd.docker.reference.digest").map(String::as_str) == Some(digest)
        })
    })
}

fn wanted_paths(ev: &ImageEvidence) -> Vec<String> {
    ev.entrypoint
        .iter()
        .chain(ev.cmd.iter())
        .filter(|p| p.starts_with('/'))
        .cloned()
        .collect()
}

fn attach_files(ev: &mut ImageEvidence, files: LayerFiles) {
    let wanted = wanted_paths(ev);
    for (path, content) in &files.files {
        ev.files.insert(
            path.clone(),
            ImageFile {
                content: content.clone(),
                origin: FileOrigin::Layer,
            },
        );
    }
    // Make symlinked entrypoints resolvable by their declared path.
    for w in wanted {
        if !ev.files.contains_key(&w)
            && let Some(real) = files.resolve(&w)
            && let Some(content) = files.files.get(&real)
        {
            ev.files.insert(
                w,
                ImageFile {
                    content: content.clone(),
                    origin: FileOrigin::Layer,
                },
            );
        }
    }
    ev.levels.push("L4".into());
}

fn runtime() -> Result<tokio::runtime::Runtime, ImageError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ImageError::Registry(e.to_string()))
}

/// L1 (+L4 with `deep`): collect evidence from an OCI registry, anonymously.
pub fn collect_from_registry(
    gate: &CapabilityGate,
    image: &str,
    opts: &CollectOptions,
) -> Result<ImageEvidence, ImageError> {
    gate.require(Capability::ReadImageMetadata)?;
    if opts.deep {
        gate.require(Capability::DownloadImageLayers)?;
    }
    let r = ImageRef::parse(image).map_err(|e| ImageError::Reference(e.to_string()))?;
    check_registry_host(&r.registry, opts.allow_private_registry)?;
    let reference: oci_client::Reference = r
        .to_string()
        .parse()
        .map_err(|e: oci_client::ParseError| ImageError::Reference(e.to_string()))?;
    let client = oci_client::Client::new(oci_client::client::ClientConfig {
        protocol: oci_client::client::ClientProtocol::Https,
        platform_resolver: Some(Box::new(oci_client::client::linux_amd64_resolver)),
        ..Default::default()
    });
    let auth = oci_client::secrets::RegistryAuth::Anonymous;
    let rt = runtime()?;
    rt.block_on(async {
        let (manifest, digest, config) = client
            .pull_manifest_and_config(&reference, &auth)
            .await
            .map_err(|e| ImageError::Registry(e.to_string()))?;
        let identity = ImageIdentity {
            reference: r.to_string(),
            digest: Some(digest),
            platform: Some("linux/amd64".into()),
        };
        let mut ev = evidence_from_config(identity, &config)?;
        // L2: attestation manifests live in the (multi-platform) image index.
        if let Ok((oci_client::manifest::OciManifest::ImageIndex(index), _)) =
            client.pull_manifest(&reference, &auth).await
            && let Some(d) = ev.identity.digest.clone()
            && index_attests(&index, &d)
        {
            let p = ev.provenance.get_or_insert_with(ImageProvenance::default);
            p.attested = true;
            p.evidence.push(EvidenceRef {
                source: EvidenceSource::Provenance {
                    image: r.to_string(),
                    digest: Some(d),
                },
                description: "image index publishes a provenance attestation manifest".into(),
            });
            if !ev.levels.iter().any(|l| l == "L2") {
                ev.levels.push("L2".into());
            }
        }
        if opts.deep {
            let mut files = LayerFiles::default();
            let select = script_selector(wanted_paths(&ev));
            for layer in &manifest.layers {
                if layer.size > opts.max_layer_download {
                    return Err(ImageError::LayerTooLarge(layer.size));
                }
                let mut buf: Vec<u8> = Vec::with_capacity(layer.size.max(0) as usize);
                client
                    .pull_blob(&reference, layer, &mut buf)
                    .await
                    .map_err(|e| ImageError::Registry(e.to_string()))?;
                apply_layer(&buf, &mut files, &opts.limits, &select)?;
            }
            attach_files(&mut ev, files);
        }
        Ok(ev)
    })
}

/// L1/L4 from the local Docker engine (`docker image inspect` / `docker save` via the API).
pub fn collect_from_docker(
    gate: &CapabilityGate,
    image: &str,
    opts: &CollectOptions,
) -> Result<ImageEvidence, ImageError> {
    gate.require(Capability::ReadImageMetadata)?;
    if opts.deep {
        gate.require(Capability::DownloadImageLayers)?;
    }
    let rt = runtime()?;
    rt.block_on(async {
        use futures_util::StreamExt;
        let docker = bollard::Docker::connect_with_local_defaults()
            .map_err(|e| ImageError::Docker(e.to_string()))?;
        let inspect = docker
            .inspect_image(
                image,
                None::<bollard::query_parameters::InspectImageOptions>,
            )
            .await
            .map_err(|e| ImageError::Docker(e.to_string()))?;
        let config = serde_json::to_string(&serde_json::json!({ "config": inspect.config }))
            .map_err(|e| ImageError::Config(e.to_string()))?;
        let identity = ImageIdentity {
            reference: image.to_string(),
            digest: inspect.id.clone(),
            platform: inspect.architecture.clone(),
        };
        let mut ev = evidence_from_config(identity, &config)?;
        if opts.deep {
            // `docker save` stream: an outer tar containing layer tars.
            let mut stream =
                docker.export_image(image, None::<bollard::query_parameters::ExportImageOptions>);
            let mut outer = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| ImageError::Docker(e.to_string()))?;
                if outer.len() as u64 + chunk.len() as u64 > opts.limits.max_total_bytes {
                    return Err(ImageError::Layer(LayerError::TooLarge(
                        opts.limits.max_total_bytes,
                    )));
                }
                outer.extend_from_slice(&chunk);
            }
            let files = layers_from_saved_image(&outer, &opts.limits, &wanted_paths(&ev))?;
            attach_files(&mut ev, files);
        }
        Ok(ev)
    })
}

/// Read layers from a `docker save` archive in manifest order.
pub fn layers_from_saved_image(
    outer: &[u8],
    limits: &LayerLimits,
    wanted: &[String],
) -> Result<LayerFiles, ImageError> {
    use std::io::Read;
    let mut members: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut archive = tar::Archive::new(outer);
    for entry in archive
        .entries()
        .map_err(|e| ImageError::Config(e.to_string()))?
    {
        let mut entry = entry.map_err(|e| ImageError::Config(e.to_string()))?;
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        if path == "manifest.json" || path.ends_with(".tar") || path.starts_with("blobs/") {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| ImageError::Config(e.to_string()))?;
            members.insert(path, buf);
        }
    }
    let manifest: Value = members
        .get("manifest.json")
        .and_then(|m| serde_json::from_slice(m).ok())
        .ok_or_else(|| ImageError::Config("saved image has no manifest.json".into()))?;
    let layer_paths = strings(
        manifest
            .get(0)
            .and_then(|m| m.get("Layers"))
            .unwrap_or(&Value::Null),
    );
    let mut files = LayerFiles::default();
    let select = script_selector(wanted.to_vec());
    for lp in layer_paths {
        if let Some(bytes) = members.get(&lp) {
            apply_layer(bytes, &mut files, limits, &select)?;
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use configguard_domain::Profile;

    #[test]
    fn parses_image_config() {
        let cfg = r#"{"config":{"Env":["PATH=/usr/bin","APP_PASSWORD=changeme"],"Entrypoint":["/entry.sh"],"Cmd":["serve"],"WorkingDir":"/app"}}"#;
        let ev = evidence_from_config(
            ImageIdentity {
                reference: "x".into(),
                digest: None,
                platform: None,
            },
            cfg,
        )
        .unwrap();
        assert_eq!(ev.env.len(), 2);
        assert_eq!(ev.entrypoint, vec!["/entry.sh"]);
        assert_eq!(ev.workdir.as_deref(), Some("/app"));
        assert!(!format!("{ev:?}").contains("changeme"));
    }

    #[test]
    fn provenance_from_labels_and_index() {
        let cfg = r#"{"config":{"Labels":{"org.opencontainers.image.source":"https://github.com/x/y","org.opencontainers.image.revision":"abc123"}}}"#;
        let ev = evidence_from_config(
            ImageIdentity {
                reference: "x".into(),
                digest: Some("sha256:img".into()),
                platform: None,
            },
            cfg,
        )
        .unwrap();
        let p = ev.provenance.unwrap();
        assert_eq!(p.source.as_deref(), Some("https://github.com/x/y"));
        assert!(ev.levels.contains(&"L2".to_string()));
        let index: oci_client::manifest::OciImageIndex = serde_json::from_str(
            r#"{"schemaVersion":2,"manifests":[
              {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:img","size":1},
              {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:att","size":1,
               "annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"sha256:img"}}]}"#,
        )
        .unwrap();
        assert!(index_attests(&index, "sha256:img"));
        assert!(!index_attests(&index, "sha256:other"));
    }

    #[test]
    fn registry_requires_capability_and_policy() {
        let gate = CapabilityGate::for_profile(Profile::CliScan);
        assert!(matches!(
            collect_from_registry(&gate, "redis", &CollectOptions::default()),
            Err(ImageError::Capability(_))
        ));
        let mut gate = CapabilityGate::for_profile(Profile::CliScan);
        gate.grant(Capability::ReadImageMetadata).set_offline(true);
        assert!(matches!(
            collect_from_registry(&gate, "redis", &CollectOptions::default()),
            Err(ImageError::Capability(_))
        ));
        let mut gate = CapabilityGate::for_profile(Profile::CliScan);
        gate.grant(Capability::ReadImageMetadata);
        assert!(matches!(
            collect_from_registry(&gate, "localhost:5000/app", &CollectOptions::default()),
            Err(ImageError::Network(_))
        ));
    }
}
