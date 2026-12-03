//! Detection engine (CG-013): hardcoded, weak, default, unsafe fallback, reuse,
//! connection strings, provider tokens, empty/disabled authentication, build
//! and process-argument exposure, CI secrets and ineffective secrets.
//!
//! Findings never contain secret values: messages describe *why* a value is a
//! problem using redacted reasons only.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use configguard_domain::{
    CredentialContract, CredentialRole, DefaultCredentialState, DefaultStrength, EvidenceRef,
    EvidenceStatus, Finding, FindingId, FingerprintKey, RemediationEligibility, SecretValue,
    SecurityPredicate, Severity, SourceSpan,
};
use configguard_parser::project::ResolvedProject;
use configguard_parser::{
    ConfigEntry, EntryContext, FileKind, ParsedFile, Segment, SourceFile, VarOp, is_example_file,
};

use crate::classifier::{
    CredentialKind, classify_key, disables_auth, is_placeholder, is_reference,
};
use crate::connection::embedded_credential;
use crate::graph::{Node, SecretGraph};
use crate::rules::{self, RuleMeta, match_token};
use crate::strength::{analyze, is_default_credential};

/// Everything the detectors need. All pure data.
#[derive(Debug, Clone, Copy)]
pub struct AnalysisInput<'a> {
    pub files: &'a [SourceFile],
    pub parsed: &'a [ParsedFile],
    pub projects: &'a [ResolvedProject],
    pub graph: &'a SecretGraph,
    pub key: &'a FingerprintKey,
    /// Credential contracts of service images (from image intelligence).
    pub contracts: &'a [ServiceContract],
}

/// A credential contract attached to a Compose service.
#[derive(Debug, Clone)]
pub struct ServiceContract {
    /// `ProjectSpec::id()` of the project.
    pub project: String,
    pub service: String,
    pub contract: CredentialContract,
    /// Human-readable source (e.g. `build context ./api`, `registry`, `local docker`).
    pub source: String,
}

struct FileInfo {
    kind: Option<FileKind>,
    ignored_by_vcs: bool,
    tracked_by_vcs: Option<bool>,
    example: bool,
}

struct Ctx<'a> {
    input: AnalysisInput<'a>,
    files: HashMap<&'a str, FileInfo>,
    /// service name → published ports bound to all interfaces.
    public_ports: HashMap<String, Vec<String>>,
    /// Dockerfile path → final stage label.
    final_stage: HashMap<&'a str, String>,
    findings: Vec<Finding>,
}

/// Run every detector and return de-duplicated findings sorted by location.
pub fn detect(input: AnalysisInput<'_>) -> Vec<Finding> {
    let mut ctx = Ctx {
        input,
        files: input
            .files
            .iter()
            .map(|f| {
                (
                    f.path.as_str(),
                    FileInfo {
                        kind: Some(f.kind),
                        ignored_by_vcs: f.ignored_by_vcs,
                        tracked_by_vcs: f.tracked_by_vcs,
                        example: is_example_file(&f.path),
                    },
                )
            })
            .collect(),
        public_ports: HashMap::new(),
        final_stage: input
            .parsed
            .iter()
            .filter_map(|p| {
                Some((
                    p.file.as_str(),
                    p.dockerfile.as_ref()?.final_stage()?.label(),
                ))
            })
            .collect(),
        findings: vec![],
    };
    for p in input.projects {
        for s in p.effective.services.values() {
            let public: Vec<String> = s
                .ports
                .iter()
                .filter(|p| is_public_port(p))
                .cloned()
                .collect();
            if !public.is_empty() {
                ctx.public_ports
                    .entry(s.name.clone())
                    .or_default()
                    .extend(public);
            }
        }
    }
    for parsed in input.parsed {
        for e in &parsed.entries {
            ctx.check_entry(e);
        }
    }
    ctx.check_reuse();
    ctx.check_ineffective();
    ctx.check_contracts();
    ctx.finish()
}

/// `"5432:5432"` → public; `"127.0.0.1:5432:5432"` → local only; `"5432"` → ephemeral host port (public).
fn is_public_port(spec: &str) -> bool {
    let s = spec.trim();
    !(s.starts_with("127.")
        || s.starts_with("localhost:")
        || s.starts_with("[::1]")
        || s.starts_with("::1:"))
}

impl Ctx<'_> {
    fn info(&self, file: &str) -> (bool, bool, Option<FileKind>) {
        self.files
            .get(file)
            .map(|f| (f.ignored_by_vcs, f.example, f.kind))
            .unwrap_or((false, false, None))
    }

    /// How a file that is not git-ignored relates to git, for messages.
    fn vcs_location(&self, file: &str) -> &'static str {
        match self.files.get(file).and_then(|f| f.tracked_by_vcs) {
            Some(true) => "a file committed to git",
            Some(false) => "a file git does not ignore (`git add` would commit it)",
            None => "a file that is not git-ignored",
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        rule: &RuleMeta,
        span: &SourceSpan,
        subject: &str,
        severity: Severity,
        confidence: EvidenceStatus,
        message: String,
        mut evidence: Vec<EvidenceRef>,
        services: Vec<String>,
        remediation: RemediationEligibility,
    ) {
        let (_, example, _) = self.info(&span.file);
        let (severity, remediation) = if example {
            evidence.push(EvidenceRef::rule(
                rule.id,
                "file looks like an example/template; severity lowered",
            ));
            (Severity::Info, RemediationEligibility::NotApplicable)
        } else {
            (severity, remediation)
        };
        // Auto-fix only with verified evidence (DP-06).
        let remediation =
            if remediation == RemediationEligibility::AutoFix && !confidence.permits_auto_fix() {
                RemediationEligibility::Assisted
            } else {
                remediation
            };
        let rule_id = rule.rule_id();
        self.findings.push(Finding {
            id: FindingId::derive(&rule_id, span, subject),
            rule_id,
            title: rule.title.to_string(),
            message,
            severity,
            confidence,
            span: span.clone(),
            subject: subject.to_string(),
            evidence,
            affected_services: services,
            remediation,
            recommendation: rule.recommendation.to_string(),
        });
    }

    fn location_evidence(e: &ConfigEntry, what: &str) -> EvidenceRef {
        EvidenceRef::workspace(
            e.span().clone(),
            format!("{what} `{}` at {}", e.key, e.span()),
        )
    }

    fn check_entry(&mut self, e: &ConfigEntry) {
        let kind = classify_key(&e.key);
        let services = self.input.graph.services_for_entry(e);
        let (ignored_by_vcs, _, file_kind) = self.info(&e.file);
        let is_ci = matches!(
            e.context,
            EntryContext::CiVariable { .. } | EntryContext::CiInput { .. }
        );
        let ci_test_service = is_ci && e.path.contains(".services.");

        // Authentication explicitly disabled (key semantics).
        if let Some(v) = e.literal()
            && let Some(reason) = disables_auth(&e.key, v.expose())
        {
            self.push(
                &rules::AUTH_DISABLED,
                e.span(),
                &e.key,
                Severity::High,
                EvidenceStatus::Inferred,
                format!(
                    "`{}` indicates {reason}; whether the image enforces it is not yet verified.",
                    e.key
                ),
                vec![Self::location_evidence(e, "setting")],
                services.clone(),
                RemediationEligibility::ManualReview,
            );
        }

        // Exposure through build configuration / process arguments (independent of value quality).
        if let Some(k) = kind {
            self.check_exposure(e, k, &services);
        }

        match &e.template {
            Some(t) if !t.is_literal() => {
                if let Some(k) =
                    kind.or_else(|| t.variables().iter().find_map(|v| classify_key(&v.name)))
                {
                    self.check_fallbacks(e, t, k, &services);
                }
                return;
            }
            _ => {}
        }
        let Some(value) = e.literal() else { return };

        // Provider tokens, regardless of key name. A git-ignored file is the
        // intended home for local secrets, so it is not reported as exposure.
        if let Some(tok) = match_token(value.expose()) {
            if ignored_by_vcs {
                return;
            }
            let where_ = self.vcs_location(&e.file);
            self.push(
                &rules::PROVIDER_TOKEN,
                e.span(),
                &e.key,
                Severity::Critical,
                EvidenceStatus::StaticVerified,
                format!(
                    "`{}` in {where_} contains a {} (format match: {}).",
                    e.key, tok.description, tok.id
                ),
                vec![
                    Self::location_evidence(e, "value of"),
                    EvidenceRef::rule(&tok.id, &tok.description),
                ],
                services,
                RemediationEligibility::ManualReview,
            );
            return;
        }

        // Credentials embedded in connection strings.
        if let Some(c) = embedded_credential(value.expose()) {
            let pw = &value.expose()[c.password.clone()];
            if !pw.contains('$') && !is_placeholder(pw) {
                let strength = analyze(&SecretValue::new(pw), CredentialKind::Password, &[&c.user]);
                let mut msg = format!(
                    "`{}` embeds a literal password in a {} connection URL.",
                    e.key, c.scheme
                );
                if strength.is_weak() {
                    msg.push_str(&format!(
                        " The password is weak: {}.",
                        strength.reasons.join("; ")
                    ));
                }
                self.push(
                    &rules::CONNECTION_STRING,
                    e.span(),
                    &e.key,
                    Severity::High,
                    EvidenceStatus::StaticVerified,
                    msg,
                    vec![Self::location_evidence(e, "connection string")],
                    services.clone(),
                    RemediationEligibility::AutoFix,
                );
            }
        }

        let Some(kind) = kind else { return };
        if is_reference(value.expose()) || is_placeholder(value.expose()) {
            return;
        }
        if value.is_empty() {
            if kind.is_password_like() && !is_ci {
                self.push(
                    &rules::EMPTY_CREDENTIAL,
                    e.span(),
                    &e.key,
                    Severity::High,
                    EvidenceStatus::Inferred,
                    format!(
                        "`{}` is set to an empty {}; the service may run without authentication.",
                        e.key,
                        kind.as_str()
                    ),
                    vec![Self::location_evidence(e, "empty credential")],
                    services,
                    RemediationEligibility::AutoFix,
                );
            }
            return;
        }

        // Credential quality.
        let user_inputs = [e.key.as_str()];
        let strength = analyze(&value, kind, &user_inputs);
        let is_default = is_default_credential(value.expose());
        let generatable = matches!(
            kind,
            CredentialKind::Password | CredentialKind::GenericSecret | CredentialKind::SigningKey
        );
        let fix = if generatable {
            RemediationEligibility::AutoFix
        } else {
            RemediationEligibility::ManualReview
        };
        let local_dotenv = ignored_by_vcs && file_kind == Some(FileKind::DotEnv);
        let generic_config = matches!(e.context, EntryContext::Generic);
        let confidence = if generic_config {
            EvidenceStatus::Inferred
        } else {
            EvidenceStatus::StaticVerified
        };
        let base_sev = if local_dotenv || ci_test_service {
            Severity::Medium
        } else {
            Severity::High
        };
        let base_sev = if ci_test_service {
            Severity::Low
        } else {
            base_sev
        };

        if is_default {
            self.push(
                &rules::DEFAULT_CREDENTIAL,
                e.span(),
                &e.key,
                base_sev,
                confidence,
                format!("`{}` uses a well-known default {}.", e.key, kind.as_str()),
                vec![
                    Self::location_evidence(e, "default credential"),
                    EvidenceRef::rule(
                        rules::DEFAULT_CREDENTIAL.id,
                        "matches default-credential dictionary",
                    ),
                ],
                services,
                fix,
            );
        } else if strength.is_weak() {
            self.push(
                &rules::WEAK,
                e.span(),
                &e.key,
                base_sev,
                confidence,
                format!(
                    "`{}` is a weak {}: {}.",
                    e.key,
                    kind.as_str(),
                    strength.reasons.join("; ")
                ),
                vec![
                    Self::location_evidence(e, "weak credential"),
                    EvidenceRef::rule(
                        rules::WEAK.id,
                        format!(
                            "zxcvbn score {}/4, {:.1} bits/char",
                            strength.score, strength.entropy_bits_per_char
                        ),
                    ),
                ],
                services,
                fix,
            );
        } else if !ignored_by_vcs
            && !matches!(
                e.context,
                EntryContext::DockerfileArg { .. } | EntryContext::DockerfileEnv { .. }
            )
        {
            // Strong but hardcoded in a tracked file.
            let rule = if is_ci {
                &rules::CI_HARDCODED
            } else {
                &rules::HARDCODED
            };
            let where_ = self.vcs_location(&e.file);
            self.push(
                rule,
                e.span(),
                &e.key,
                if ci_test_service {
                    Severity::Low
                } else {
                    Severity::High
                },
                confidence,
                format!("`{}` ({}) is hardcoded in {where_}.", e.key, kind.as_str()),
                vec![Self::location_evidence(e, "literal credential")],
                services,
                if generatable {
                    RemediationEligibility::Assisted
                } else {
                    RemediationEligibility::ManualReview
                },
            );
        }
    }

    fn check_exposure(&mut self, e: &ConfigEntry, kind: CredentialKind, services: &[String]) {
        let has_value = e.raw.as_ref().is_some_and(|v| !v.is_empty());
        match &e.context {
            EntryContext::DockerfileEnv { stage } | EntryContext::DockerfileArg { stage } => {
                let is_env = matches!(e.context, EntryContext::DockerfileEnv { .. });
                if !is_env && !has_value {
                    // `ARG TOKEN` without default: value comes from --build-arg and lands in history.
                    // Still exposure, but lower severity.
                }
                let is_final = self
                    .final_stage
                    .get(e.file.as_str())
                    .is_some_and(|f| f == stage);
                let (sev, how) = if is_env && is_final {
                    (
                        Severity::High,
                        "persists in the final image configuration (`docker inspect`)",
                    )
                } else if is_env {
                    (Severity::Medium, "persists in an intermediate build stage")
                } else {
                    (Severity::Medium, "is recorded in the image build history")
                };
                let kw = if is_env { "ENV" } else { "ARG" };
                self.push(
                    &rules::BUILD_EXPOSURE,
                    &e.key_span,
                    &e.key,
                    sev,
                    EvidenceStatus::StaticVerified,
                    format!("{} {kw} `{}` {how}.", kind.as_str(), e.key),
                    vec![Self::location_evidence(e, kw)],
                    services.to_vec(),
                    RemediationEligibility::Assisted,
                );
            }
            EntryContext::ComposeBuildArg { .. } if has_value => {
                self.push(
                    &rules::BUILD_EXPOSURE,
                    &e.key_span,
                    &e.key,
                    Severity::Medium,
                    EvidenceStatus::StaticVerified,
                    format!(
                        "{} build arg `{}` is recorded in the image build history.",
                        kind.as_str(),
                        e.key
                    ),
                    vec![Self::location_evidence(e, "build arg")],
                    services.to_vec(),
                    RemediationEligibility::Assisted,
                );
            }
            EntryContext::ComposeCommandArg { .. } | EntryContext::DockerfileCommandArg { .. }
                if has_value =>
            {
                let literal = e.template.as_ref().is_none_or(|t| t.is_literal());
                self.push(
                    &rules::PROCESS_ARGS,
                    e.span(),
                    &e.key,
                    if literal {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    EvidenceStatus::StaticVerified,
                    format!(
                        "{} is passed as command-line argument `{}`, visible in process listings.",
                        kind.as_str(),
                        e.key
                    ),
                    vec![Self::location_evidence(e, "argument")],
                    services.to_vec(),
                    RemediationEligibility::Assisted,
                );
            }
            _ => {}
        }
    }

    fn check_fallbacks(
        &mut self,
        e: &ConfigEntry,
        t: &configguard_parser::Template,
        kind: CredentialKind,
        services: &[String],
    ) {
        for seg in &t.segments {
            let Segment::Var(r) = seg else { continue };
            if !matches!(r.op, VarOp::Default { .. }) {
                continue;
            }
            let Some(default) = r.arg.as_ref().and_then(|a| a.literal()) else {
                continue;
            };
            if default.is_empty() || is_placeholder(default.expose()) {
                continue;
            }
            let kind = classify_key(&r.name).unwrap_or(kind);
            let strength = analyze(&default, kind, &[&r.name]);
            let weak = strength.is_weak() || is_default_credential(default.expose());
            let mut msg = format!(
                "`{}` falls back to a literal default when `{}` is unset",
                e.key, r.name
            );
            if weak {
                msg.push_str(" and the default is weak or well-known");
            }
            msg.push('.');
            self.push(
                &rules::UNSAFE_FALLBACK,
                e.span(),
                &r.name,
                if weak {
                    Severity::High
                } else {
                    Severity::Medium
                },
                EvidenceStatus::StaticVerified,
                msg,
                vec![Self::location_evidence(e, "fallback")],
                services.to_vec(),
                RemediationEligibility::AutoFix,
            );
        }
    }

    fn check_reuse(&mut self) {
        let graph = self.input.graph;
        for targets in graph.reused_values().values() {
            let vars: Vec<(String, Vec<SourceSpan>)> = targets
                .iter()
                .filter_map(|t| match &graph.graph[*t] {
                    Node::Variable { name, .. }
                        if classify_key(name).is_some()
                            || name.contains("URL")
                            || name.contains("DSN") =>
                    {
                        Some((
                            name.clone(),
                            graph.locations.get(t).cloned().unwrap_or_default(),
                        ))
                    }
                    _ => None,
                })
                .collect();
            let names: BTreeSet<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
            if names.len() < 2 {
                continue;
            }
            let list = names
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(", ");
            // Report on every location after the first so each occurrence is actionable.
            let mut all: Vec<(String, SourceSpan)> = vars
                .iter()
                .flat_map(|(n, spans)| spans.iter().map(move |s| (n.clone(), s.clone())))
                .collect();
            all.sort_by(|a, b| (&a.1.file, a.1.line).cmp(&(&b.1.file, b.1.line)));
            all.dedup_by(|a, b| a.1 == b.1);
            // Copies inside git-ignored files are local secrets, not exposure.
            all.retain(|(_, span)| !self.info(&span.file).0);
            for (name, span) in all.into_iter().skip(1) {
                self.push(
                    &rules::REUSED,
                    &span,
                    &name,
                    Severity::Medium,
                    EvidenceStatus::StaticVerified,
                    format!("The same credential value is used by {list}."),
                    vec![EvidenceRef::workspace(
                        span.clone(),
                        "identical value fingerprint",
                    )],
                    graph
                        .impact_of_variable(&name)
                        .into_iter()
                        .filter_map(|n| match n {
                            Node::Service { name, .. } => Some(name),
                            _ => None,
                        })
                        .collect(),
                    RemediationEligibility::Assisted,
                );
            }
        }
    }

    fn check_ineffective(&mut self) {
        let project_dotenvs: BTreeSet<&str> = self
            .input
            .projects
            .iter()
            .filter_map(|p| p.spec.dotenv.as_deref())
            .collect();
        let mut out = vec![];
        for parsed in self.input.parsed {
            if !project_dotenvs.contains(parsed.file.as_str()) {
                continue;
            }
            for e in &parsed.entries {
                let Some(kind) = classify_key(&e.key) else {
                    continue;
                };
                if e.raw.as_ref().is_none_or(|v| v.is_empty())
                    || self.input.graph.is_referenced(&e.key, &e.file)
                {
                    continue;
                }
                out.push((e.clone(), kind));
            }
        }
        for (e, kind) in out {
            self.push(
                &rules::INEFFECTIVE,
                &e.key_span,
                &e.key,
                Severity::Low,
                EvidenceStatus::Inferred,
                format!(
                    "{} `{}` is defined in the project .env but no Compose service references it.",
                    kind.as_str(),
                    e.key
                ),
                vec![Self::location_evidence(&e, "definition")],
                vec![],
                RemediationEligibility::ManualReview,
            );
        }
    }

    fn check_contracts(&mut self) {
        let input = self.input;
        for sc in input.contracts {
            let Some(svc) = input
                .projects
                .iter()
                .filter(|p| p.spec.id() == sc.project)
                .find_map(|p| p.effective.services.get(&sc.service))
            else {
                continue;
            };
            let Some(svc_span) = svc.definitions.first().cloned() else {
                continue;
            };
            let c = &sc.contract;
            let image = c.subject.reference.clone();
            let sets = |v: &str| {
                svc.environment.contains_key(v)
                    || svc.environment.contains_key(&format!("{v}_FILE"))
            };
            // Secrets the service sets that the analyzed entrypoint never mentions.
            let entry_analyzed = c.claims.iter().any(|cl| {
                cl.predicate == SecurityPredicate::ConsumesEnvironmentVariable
                    && cl.status == EvidenceStatus::StaticVerified
            });
            if entry_analyzed {
                for (name, ev) in &svc.environment {
                    if classify_key(name).is_none() || c.binding(name).is_some() {
                        continue;
                    }
                    let consumed: Vec<String> = c
                        .credentials
                        .iter()
                        .filter(|b| {
                            matches!(
                                b.role,
                                CredentialRole::Password
                                    | CredentialRole::Token
                                    | CredentialRole::Key
                            )
                        })
                        .map(|b| format!("`{}`", b.id))
                        .collect();
                    let hint = if consumed.is_empty() {
                        String::new()
                    } else {
                        format!(" It reads {} instead.", consumed.join(", "))
                    };
                    self.push(
                        &rules::INEFFECTIVE_FOR_IMAGE,
                        &ev.key_span,
                        name,
                        Severity::Medium,
                        EvidenceStatus::Inferred,
                        format!(
                            "Service `{}` sets `{name}`, but the entrypoint of `{image}` never references it (the final binary was not analyzed).{hint}",
                            svc.name
                        ),
                        vec![EvidenceRef::rule(rules::INEFFECTIVE_FOR_IMAGE.id, format!("contract of {image} ({})", sc.source))],
                        vec![svc.name.clone()],
                        RemediationEligibility::ManualReview,
                    );
                }
            }
            for b in &c.credentials {
                let v = b.id.as_str();
                match b.role {
                    CredentialRole::Username | CredentialRole::Unknown => continue,
                    CredentialRole::AuthToggle => {
                        if let Some(cl) = c.claim(SecurityPredicate::AllowsAnonymousAccess, Some(v))
                            && cl.holds
                            && cl.status.is_confirmed()
                            && !sets(v)
                        {
                            let mut evidence = cl.evidence.clone();
                            evidence.push(EvidenceRef::rule(
                                rules::AUTH_DISABLED.id,
                                format!("{} ({})", image, sc.source),
                            ));
                            self.push(
                                &rules::AUTH_DISABLED,
                                &svc_span,
                                v,
                                Severity::High,
                                cl.status,
                                format!("Service `{}` does not set `{v}`; image `{image}` then starts without authentication.", svc.name),
                                evidence,
                                vec![svc.name.clone()],
                                RemediationEligibility::Assisted,
                            );
                        }
                        continue;
                    }
                    _ => {}
                }
                let consumes = c.claim(SecurityPredicate::ConsumesEnvironmentVariable, Some(v));
                let not_consumed =
                    consumes.is_some_and(|cl| !cl.holds && cl.status != EvidenceStatus::Unknown);
                let file_hint = if c
                    .claim(SecurityPredicate::SupportsFileBasedSecret, Some(v))
                    .is_some_and(|cl| cl.holds)
                {
                    format!(" The image supports `{v}_FILE`, so a Compose secret can be used.")
                } else {
                    String::new()
                };
                if !sets(v) {
                    let DefaultCredentialState::Present {
                        strength, origin, ..
                    } = &b.default
                    else {
                        continue;
                    };
                    if *strength == DefaultStrength::Empty || not_consumed {
                        continue;
                    }
                    let Some(cl) = c
                        .claim(SecurityPredicate::HasDefaultCredential, Some(v))
                        .filter(|cl| cl.holds)
                    else {
                        continue;
                    };
                    let (sev, label) = match strength {
                        DefaultStrength::WellKnown => (Severity::High, "well-known"),
                        DefaultStrength::Weak => (Severity::High, "weak"),
                        _ => (Severity::Medium, "image-baked"),
                    };
                    let mut evidence = cl.evidence.clone();
                    evidence.push(EvidenceRef::rule(
                        rules::IMAGE_DEFAULT.id,
                        format!("contract of {image} ({})", sc.source),
                    ));
                    self.push(
                        &rules::IMAGE_DEFAULT,
                        &svc_span,
                        v,
                        sev,
                        cl.status,
                        format!(
                            "Service `{}` does not set `{v}`; image `{image}` falls back to a {label} default ({origin}).{file_hint}",
                            svc.name
                        ),
                        evidence,
                        vec![svc.name.clone()],
                        RemediationEligibility::AutoFix,
                    );
                    continue;
                }
                let Some(ev) = svc.environment.get(v) else {
                    continue;
                };
                if not_consumed && let Some(cl) = consumes {
                    let mut evidence = cl.evidence.clone();
                    evidence.push(EvidenceRef::rule(
                        rules::INEFFECTIVE_FOR_IMAGE.id,
                        format!("entrypoint of {image} never reads `{v}`"),
                    ));
                    self.push(
                        &rules::INEFFECTIVE_FOR_IMAGE,
                        &ev.key_span,
                        v,
                        Severity::Medium,
                        cl.status,
                        format!("Service `{}` sets `{v}`, but the entrypoint of `{image}` never reads it.", svc.name),
                        evidence,
                        vec![svc.name.clone()],
                        RemediationEligibility::ManualReview,
                    );
                }
                if let Some(cl) = c
                    .claim(SecurityPredicate::LeaksCredentialToProcessArgs, Some(v))
                    .filter(|cl| cl.holds)
                {
                    self.push(
                        &rules::PROCESS_ARGS,
                        &ev.key_span,
                        v,
                        Severity::Medium,
                        cl.status,
                        format!("Image `{image}` passes `{v}` to its server as a command-line argument.{file_hint}"),
                        cl.evidence.clone(),
                        vec![svc.name.clone()],
                        RemediationEligibility::ManualReview,
                    );
                }
            }
        }
    }

    fn finish(mut self) -> Vec<Finding> {
        // Escalate credential-quality / auth findings for services published on all interfaces.
        for f in &mut self.findings {
            let escalate = matches!(
                f.rule_id.as_str(),
                "CG-CRED-002"
                    | "CG-CRED-003"
                    | "CG-AUTH-001"
                    | "CG-AUTH-002"
                    | "CG-CRED-004"
                    | "CG-IMG-001"
            );
            if !escalate || f.severity < Severity::High {
                continue;
            }
            let exposed: Vec<String> = f
                .affected_services
                .iter()
                .filter_map(|s| {
                    self.public_ports
                        .get(s)
                        .map(|p| format!("`{s}` publishes {}", p.join(", ")))
                })
                .collect();
            if !exposed.is_empty() {
                f.severity = Severity::Critical;
                f.evidence.push(EvidenceRef::rule(
                    f.rule_id.as_str(),
                    format!("network exposure: {}", exposed.join("; ")),
                ));
            }
        }
        // De-duplicate by (rule, location, subject).
        let mut seen: BTreeMap<(String, String, usize, usize, String), usize> = BTreeMap::new();
        let mut out: Vec<Finding> = vec![];
        for f in self.findings {
            let key = (
                f.rule_id.to_string(),
                f.span.file.clone(),
                f.span.byte_range.start,
                f.span.byte_range.end,
                f.subject.clone(),
            );
            match seen.get(&key) {
                Some(&i) => {
                    for s in f.affected_services {
                        if !out[i].affected_services.contains(&s) {
                            out[i].affected_services.push(s);
                        }
                    }
                }
                None => {
                    seen.insert(key, out.len());
                    out.push(f);
                }
            }
        }
        out.sort_by(|a, b| {
            (&a.span.file, a.span.line, a.span.column, &a.rule_id).cmp(&(
                &b.span.file,
                b.span.line,
                b.span.column,
                &b.rule_id,
            ))
        });
        out
    }
}
