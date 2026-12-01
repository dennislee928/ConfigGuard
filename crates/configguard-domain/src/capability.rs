//! Capability-based execution model (THREAT_MODEL.md §Capabilities).
//!
//! Every adapter performing I/O must call [`CapabilityGate::require`] at the I/O
//! boundary. UI toggles are not a substitute.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadWorkspace,
    WriteWorkspace,
    ReadImageMetadata,
    FetchExternalSource,
    DownloadImageLayers,
    ExecuteLocalProcess,
    ExecuteSandbox,
    ReadSecretStore,
    WriteSecretStore,
    RevealSecret,
    WriteRemoteSecrets,
    RotateLiveCredential,
}

impl Capability {
    /// Capabilities that touch the network.
    pub fn is_network(self) -> bool {
        matches!(
            self,
            Capability::ReadImageMetadata
                | Capability::FetchExternalSource
                | Capability::DownloadImageLayers
                | Capability::WriteRemoteSecrets
        )
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Capability::ReadWorkspace => "read_workspace",
            Capability::WriteWorkspace => "write_workspace",
            Capability::ReadImageMetadata => "read_image_metadata",
            Capability::FetchExternalSource => "fetch_external_source",
            Capability::DownloadImageLayers => "download_image_layers",
            Capability::ExecuteLocalProcess => "execute_local_process",
            Capability::ExecuteSandbox => "execute_sandbox",
            Capability::ReadSecretStore => "read_secret_store",
            Capability::WriteSecretStore => "write_secret_store",
            Capability::RevealSecret => "reveal_secret",
            Capability::WriteRemoteSecrets => "write_remote_secrets",
            Capability::RotateLiveCredential => "rotate_live_credential",
        };
        f.write_str(s)
    }
}

/// Execution entry point profiles with their default grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// IDE background analysis: read-only, never side effects.
    IdeBackground,
    /// IDE in an untrusted (restricted) workspace.
    IdeRestricted,
    /// `configguard scan` and other read-only commands.
    CliScan,
    /// Applying an approved remediation plan.
    ApprovedApply,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapabilityError {
    #[error("capability `{0}` is not granted in this context")]
    Denied(Capability),
    #[error("capability `{0}` is disabled by --offline")]
    Offline(Capability),
}

/// Holds the granted capabilities for one run.
#[derive(Debug, Clone)]
pub struct CapabilityGate {
    granted: BTreeSet<Capability>,
    offline: bool,
}

impl CapabilityGate {
    pub fn for_profile(profile: Profile) -> Self {
        use Capability::*;
        let granted: BTreeSet<Capability> = match profile {
            Profile::IdeRestricted => [ReadWorkspace].into(),
            Profile::IdeBackground => [ReadWorkspace].into(),
            Profile::CliScan => [ReadWorkspace].into(),
            Profile::ApprovedApply => [ReadWorkspace, WriteWorkspace].into(),
        };
        CapabilityGate {
            granted,
            offline: false,
        }
    }

    /// Explicitly grant an additional capability (e.g. from a CLI flag or approval).
    /// `RotateLiveCredential` is never granted implicitly by any profile.
    pub fn grant(&mut self, cap: Capability) -> &mut Self {
        self.granted.insert(cap);
        self
    }

    pub fn revoke(&mut self, cap: Capability) -> &mut Self {
        self.granted.remove(&cap);
        self
    }

    /// `--offline` overrides every network capability, even if granted.
    pub fn set_offline(&mut self, offline: bool) -> &mut Self {
        self.offline = offline;
        self
    }

    pub fn is_offline(&self) -> bool {
        self.offline
    }

    pub fn allows(&self, cap: Capability) -> bool {
        self.require(cap).is_ok()
    }

    pub fn require(&self, cap: Capability) -> Result<(), CapabilityError> {
        if self.offline && cap.is_network() {
            return Err(CapabilityError::Offline(cap));
        }
        if self.granted.contains(&cap) {
            Ok(())
        } else {
            Err(CapabilityError::Denied(cap))
        }
    }

    pub fn granted(&self) -> impl Iterator<Item = Capability> + '_ {
        self.granted.iter().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ide_background_is_read_only() {
        let g = CapabilityGate::for_profile(Profile::IdeBackground);
        assert!(g.allows(Capability::ReadWorkspace));
        assert_eq!(
            g.require(Capability::WriteWorkspace),
            Err(CapabilityError::Denied(Capability::WriteWorkspace))
        );
        assert!(!g.allows(Capability::RevealSecret));
        assert!(!g.allows(Capability::WriteRemoteSecrets));
    }

    #[test]
    fn offline_beats_grants() {
        let mut g = CapabilityGate::for_profile(Profile::CliScan);
        g.grant(Capability::ReadImageMetadata).set_offline(true);
        assert_eq!(
            g.require(Capability::ReadImageMetadata),
            Err(CapabilityError::Offline(Capability::ReadImageMetadata))
        );
        assert!(g.allows(Capability::ReadWorkspace));
    }

    #[test]
    fn rotate_never_implicit() {
        for p in [
            Profile::IdeBackground,
            Profile::IdeRestricted,
            Profile::CliScan,
            Profile::ApprovedApply,
        ] {
            assert!(!CapabilityGate::for_profile(p).allows(Capability::RotateLiveCredential));
        }
    }

    #[test]
    fn display_is_snake_case() {
        assert_eq!(
            Capability::WriteRemoteSecrets.to_string(),
            "write_remote_secrets"
        );
    }
}
