//! Network policy for outbound requests (THREAT_MODEL: registry metadata SSRF).
//!
//! Registry hosts are resolved before any request and refused when they point
//! at loopback, private, link-local, CGNAT, unique-local or unspecified
//! addresses, unless private registries are explicitly allowed. Only HTTPS is
//! used. Residual risk: DNS rebinding between this check and the HTTP client's
//! own resolution (documented in THREAT_MODEL.md).

use std::net::{IpAddr, ToSocketAddrs};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetError {
    #[error("registry host `{0}` could not be resolved")]
    Unresolvable(String),
    #[error(
        "registry host `{host}` resolves to a non-public address ({addr}); use --allow-private-registry to permit it"
    )]
    NonPublic { host: String, addr: IpAddr },
    #[error("invalid registry host `{0}`")]
    Invalid(String),
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Check a registry `host[:port]` against the network policy.
pub fn check_registry_host(host: &str, allow_private: bool) -> Result<(), NetError> {
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.contains(char::is_whitespace)
    {
        return Err(NetError::Invalid(host.to_string()));
    }
    let target = if host.contains(':') && !host.starts_with('[') {
        host.to_string()
    } else {
        format!("{host}:443")
    };
    let addrs: Vec<IpAddr> = target
        .to_socket_addrs()
        .map_err(|_| NetError::Unresolvable(host.to_string()))?
        .map(|a| a.ip())
        .collect();
    if addrs.is_empty() {
        return Err(NetError::Unresolvable(host.to_string()));
    }
    if !allow_private && let Some(bad) = addrs.into_iter().find(|ip| !is_public(*ip)) {
        return Err(NetError::NonPublic {
            host: host.to_string(),
            addr: bad,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_addresses() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "140.82.112.3", "2606:4700::1111"] {
            assert!(is_public(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn refuses_loopback_registry() {
        assert!(matches!(
            check_registry_host("localhost:5000", false),
            Err(NetError::NonPublic { .. })
        ));
        assert!(check_registry_host("localhost:5000", true).is_ok());
        assert!(matches!(
            check_registry_host("evil.com/x", false),
            Err(NetError::Invalid(_))
        ));
    }
}
