//! Public image dataset (opt-in: CONFIGGUARD_NETWORK_TESTS=1). Checks claims
//! that were verified manually against the images' published entrypoints.
#![allow(clippy::unwrap_used)]

use configguard_core::Capability;
use configguard_core::intelligence::{IntelligenceMode, IntelligenceOptions, contract_for_image};
use configguard_core::logging::SharedRedactor;
use configguard_core::{Profile, RunContext};

#[test]
fn postgres_entrypoint_consumes_password() {
    if std::env::var("CONFIGGUARD_NETWORK_TESTS").is_err() {
        eprintln!("skipping: set CONFIGGUARD_NETWORK_TESTS=1");
        return;
    }
    let mut ctx = RunContext::new(Profile::CliScan, SharedRedactor::new());
    ctx.gate
        .grant(Capability::ReadImageMetadata)
        .grant(Capability::DownloadImageLayers);
    let opts = IntelligenceOptions {
        mode: IntelligenceMode::Auto,
        deep: true,
        allow_private_registry: false,
    };
    let (c, _) =
        contract_for_image(&ctx.gate, "docker.io/library/postgres:17-alpine", &opts).unwrap();
    assert!(c.subject.digest.is_some(), "digest-bound identity");
    assert_eq!(c.consumes("POSTGRES_PASSWORD"), Some(true));
    // Redis ships no credential variables in its entrypoint.
    let (r, _) = contract_for_image(&ctx.gate, "docker.io/library/redis:7-alpine", &opts).unwrap();
    assert!(
        r.credentials
            .iter()
            .all(|b| b.id != "REDIS_PASSWORD" || r.consumes(&b.id) != Some(true))
    );
}
