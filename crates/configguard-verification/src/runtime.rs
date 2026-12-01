//! Runtime authentication verification logic (positive and negative tests).
//! I/O is abstracted behind [`Prober`] so the decision logic is testable.

use std::net::SocketAddr;

use configguard_domain::SecretValue;

use crate::protocols::{AuthOutcome, Protocol};
use crate::report::{Check, CheckStatus, Level};

pub trait Prober {
    fn sniff(&self, addr: SocketAddr) -> Option<Protocol>;
    fn auth(
        &self,
        protocol: Protocol,
        addr: SocketAddr,
        user: &str,
        password: Option<&SecretValue>,
    ) -> AuthOutcome;
}

/// The real network prober (loopback sandbox endpoints only).
#[derive(Debug, Default, Clone, Copy)]
pub struct NetProber;

impl Prober for NetProber {
    fn sniff(&self, addr: SocketAddr) -> Option<Protocol> {
        crate::protocols::sniff(addr)
    }

    fn auth(
        &self,
        protocol: Protocol,
        addr: SocketAddr,
        user: &str,
        password: Option<&SecretValue>,
    ) -> AuthOutcome {
        match protocol {
            Protocol::Redis => crate::protocols::redis_auth(addr, None, password),
            Protocol::Postgres => crate::protocols::postgres_auth(addr, user, password),
            Protocol::Http => crate::protocols::http_basic(addr, "/", user, password),
        }
    }
}

/// A published endpoint of a sandboxed service.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub service: String,
    pub addr: SocketAddr,
}

/// The credential a service is expected to require after remediation.
#[derive(Debug, Clone)]
pub struct Expected {
    pub service: String,
    pub variable: String,
    pub user: String,
    pub password: SecretValue,
    /// Values that must now be rejected (empty, defaults, the pre-remediation value).
    pub must_reject: Vec<SecretValue>,
}

pub fn runtime_checks(
    prober: &dyn Prober,
    endpoints: &[Endpoint],
    expected: &[Expected],
) -> Vec<Check> {
    let mut out = vec![];
    for exp in expected {
        let eps: Vec<&Endpoint> = endpoints
            .iter()
            .filter(|e| e.service == exp.service)
            .collect();
        let id = format!("runtime:{}:{}", exp.service, exp.variable);
        let Some((ep, proto)) = eps
            .iter()
            .find_map(|e| prober.sniff(e.addr).map(|p| (*e, p)))
        else {
            out.push(Check::new(
                &id,
                Level::Runtime,
                format!("`{}` authenticates with `{}`", exp.service, exp.variable),
                CheckStatus::Unknown,
                "no published endpoint with a supported protocol (redis, postgresql, http); container running alone is not accepted as proof",
            ));
            continue;
        };
        // Positive: the new credential works.
        let positive = prober.auth(proto, ep.addr, &exp.user, Some(&exp.password));
        let (status, detail) = match &positive {
            AuthOutcome::Accepted => (
                CheckStatus::Pass,
                format!("{proto:?} accepted the new credential"),
            ),
            AuthOutcome::Rejected => (
                CheckStatus::Fail,
                format!("{proto:?} rejected the new credential"),
            ),
            AuthOutcome::NoAuthRequired => (
                CheckStatus::Fail,
                format!("{proto:?} does not require authentication"),
            ),
            AuthOutcome::Unknown(e) => (CheckStatus::Unknown, format!("{proto:?}: {e}")),
        };
        out.push(Check::new(
            &format!("{id}:positive"),
            Level::Runtime,
            format!("`{}` accepts the new `{}`", exp.service, exp.variable),
            status,
            detail,
        ));
        // Negative: unauthenticated access and old/default credentials are refused.
        let anon = prober.auth(proto, ep.addr, &exp.user, None);
        let mut neg_fail: Vec<String> = vec![];
        let mut neg_unknown = false;
        match anon {
            AuthOutcome::Rejected => {}
            AuthOutcome::NoAuthRequired | AuthOutcome::Accepted => {
                neg_fail.push("unauthenticated access".into())
            }
            AuthOutcome::Unknown(_) => neg_unknown = true,
        }
        for (i, bad) in exp.must_reject.iter().enumerate() {
            if bad.ct_eq(&exp.password) {
                continue;
            }
            match prober.auth(proto, ep.addr, &exp.user, Some(bad)) {
                AuthOutcome::Rejected => {}
                AuthOutcome::Accepted | AuthOutcome::NoAuthRequired => {
                    neg_fail.push(format!("rejected-credential candidate #{}", i + 1))
                }
                AuthOutcome::Unknown(_) => neg_unknown = true,
            }
        }
        let (status, detail) = if !neg_fail.is_empty() {
            (
                CheckStatus::Fail,
                format!("still accepted: {}", neg_fail.join(", ")),
            )
        } else if neg_unknown {
            (
                CheckStatus::Unknown,
                "some negative probes were inconclusive".to_string(),
            )
        } else {
            (
                CheckStatus::Pass,
                format!(
                    "unauthenticated access and {} old/default credential(s) rejected",
                    exp.must_reject.len()
                ),
            )
        };
        out.push(Check::new(
            &format!("{id}:negative"),
            Level::Runtime,
            format!(
                "`{}` rejects old, default and missing credentials",
                exp.service
            ),
            status,
            detail,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        proto: Option<Protocol>,
        accept: &'static str,
        anon: AuthOutcome,
    }

    impl Prober for Fake {
        fn sniff(&self, _: SocketAddr) -> Option<Protocol> {
            self.proto
        }
        fn auth(
            &self,
            _: Protocol,
            _: SocketAddr,
            _: &str,
            p: Option<&SecretValue>,
        ) -> AuthOutcome {
            match p {
                None => self.anon.clone(),
                Some(v) if v.expose() == self.accept => AuthOutcome::Accepted,
                Some(_) => AuthOutcome::Rejected,
            }
        }
    }

    fn expected() -> Expected {
        Expected {
            service: "db".into(),
            variable: "DB_PASSWORD".into(),
            user: "postgres".into(),
            password: SecretValue::new("new-strong"),
            must_reject: vec![SecretValue::new("admin123"), SecretValue::new("postgres")],
        }
    }

    fn ep() -> Vec<Endpoint> {
        vec![Endpoint {
            service: "db".into(),
            addr: "127.0.0.1:5432".parse().unwrap(),
        }]
    }

    #[test]
    fn verified_when_new_accepted_and_old_rejected() {
        let f = Fake {
            proto: Some(Protocol::Postgres),
            accept: "new-strong",
            anon: AuthOutcome::Rejected,
        };
        let c = runtime_checks(&f, &ep(), &[expected()]);
        assert!(c.iter().all(|c| c.status == CheckStatus::Pass), "{c:?}");
    }

    #[test]
    fn old_password_still_working_fails() {
        let f = Fake {
            proto: Some(Protocol::Postgres),
            accept: "admin123",
            anon: AuthOutcome::Rejected,
        };
        let c = runtime_checks(&f, &ep(), &[expected()]);
        assert!(c.iter().any(|c| c.status == CheckStatus::Fail));
    }

    #[test]
    fn running_container_without_protocol_is_unknown() {
        let f = Fake {
            proto: None,
            accept: "",
            anon: AuthOutcome::Rejected,
        };
        let c = runtime_checks(&f, &ep(), &[expected()]);
        assert_eq!(c[0].status, CheckStatus::Unknown);
    }

    #[test]
    fn no_auth_is_failure() {
        let f = Fake {
            proto: Some(Protocol::Redis),
            accept: "new-strong",
            anon: AuthOutcome::NoAuthRequired,
        };
        let c = runtime_checks(&f, &ep(), &[expected()]);
        assert!(
            c.iter()
                .any(|c| c.id.ends_with(":negative") && c.status == CheckStatus::Fail)
        );
    }
}
