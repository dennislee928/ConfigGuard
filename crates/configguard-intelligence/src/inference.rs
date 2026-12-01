//! Credential contract inference (CG-011): evidence → `CredentialContract`.
//!
//! Rules are generic over variable names and script structure; there are no
//! image-specific rules. Every claim carries its own evidence status:
//! - `StaticVerified`: directly observed in configuration or script text.
//! - `Inferred`: concluded from absence of evidence in analyzed code (e.g. the
//!   entrypoint never reads a variable, but the final binary was not analyzed).
//! - `Unknown`: the relevant code was not available.

use std::collections::{BTreeMap, BTreeSet};

use configguard_analysis::classifier::{CredentialKind, classify_key, words};
use configguard_analysis::strength::{analyze, is_default_credential};
use configguard_domain::{
    CredentialBinding, CredentialContract, CredentialRole, CredentialSource,
    DefaultCredentialState, DefaultStrength, EvidenceRef, EvidenceStatus, LifecycleStrategy,
    SecretValue, SecurityClaim, SecurityPredicate,
};
use sha2::{Digest, Sha256};

use crate::evidence::ImageEvidence;
use crate::shell::{ShellFacts, analyze_script, is_shell_script};

pub const ANALYSIS_VERSION: &str = "2";

fn role_of(name: &str) -> Option<CredentialRole> {
    match classify_key(name)? {
        CredentialKind::Password | CredentialKind::GenericSecret => Some(CredentialRole::Password),
        CredentialKind::Token | CredentialKind::ApiKey | CredentialKind::ClientSecret => {
            Some(CredentialRole::Token)
        }
        CredentialKind::PrivateKey | CredentialKind::SigningKey | CredentialKind::EncryptionKey => {
            Some(CredentialRole::Key)
        }
    }
}

fn is_username(name: &str) -> bool {
    words(name)
        .last()
        .is_some_and(|w| matches!(w.as_str(), "user" | "username" | "login" | "usr"))
}

fn public_fingerprint(v: &SecretValue) -> String {
    let d = Sha256::digest(
        [
            b"configguard-image-default\0".as_slice(),
            v.expose().as_bytes(),
        ]
        .concat(),
    );
    format!(
        "sha256:{}",
        d.iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn strength_of(v: &SecretValue, role: CredentialRole) -> DefaultStrength {
    if v.is_empty() {
        DefaultStrength::Empty
    } else if is_default_credential(v.expose()) {
        DefaultStrength::WellKnown
    } else {
        let kind = if role == CredentialRole::Password {
            CredentialKind::Password
        } else {
            CredentialKind::Token
        };
        if analyze(v, kind, &[]).is_weak() {
            DefaultStrength::Weak
        } else {
            DefaultStrength::Strong
        }
    }
}

/// Scripts reachable from the entrypoint/cmd, analyzed and merged.
struct Analysis {
    facts: ShellFacts,
    /// Paths of analyzed scripts.
    scripts: Vec<String>,
    /// Whether the entry program could be analyzed at all.
    entry_analyzed: bool,
    /// fact line → script path, for evidence (first script containing it)
    reference_origin: BTreeMap<String, (String, u32)>,
}

fn resolve_path(ev: &ImageEvidence, from_dir: &str, p: &str) -> Option<String> {
    let p = p.trim_matches(['"', '\'']);
    if ev.files.contains_key(p) {
        return Some(p.to_string());
    }
    let candidates = [
        format!(
            "{}/{}",
            from_dir.trim_end_matches('/'),
            p.trim_start_matches("./")
        ),
        format!(
            "{}/{}",
            ev.workdir.as_deref().unwrap_or("").trim_end_matches('/'),
            p.trim_start_matches("./")
        ),
        format!("/usr/local/bin/{p}"),
        format!("/{}", p.trim_start_matches("./")),
    ];
    candidates.into_iter().find(|c| ev.files.contains_key(c))
}

fn analyze_entry(ev: &ImageEvidence) -> Analysis {
    let mut a = Analysis {
        facts: ShellFacts::default(),
        scripts: vec![],
        entry_analyzed: false,
        reference_origin: BTreeMap::new(),
    };
    let mut queue: Vec<String> = vec![];
    let mut inline: Option<String> = None;
    let program: Vec<String> = if ev.entrypoint.is_empty() {
        ev.cmd.clone()
    } else {
        ev.entrypoint.clone()
    };
    match program.as_slice() {
        [sh, flag, script, ..] if (sh.ends_with("sh") || sh.ends_with("bash")) && flag == "-c" => {
            inline = Some(script.clone())
        }
        [first, ..] => queue.push(first.clone()),
        [] => {}
    }
    // `ENTRYPOINT ["entrypoint.sh"]` + `CMD ["server.sh"]` → the entrypoint may exec "$@".
    if !ev.entrypoint.is_empty()
        && let Some(c) = ev.cmd.first()
    {
        queue.push(c.clone());
    }
    if let Some(script) = inline {
        a.facts.merge(analyze_script(&script));
        a.entry_analyzed = true;
    }
    let mut seen = BTreeSet::new();
    while let Some(p) = queue.pop() {
        if seen.len() > 16 {
            break;
        }
        let Some(path) = resolve_path(ev, "/", &p) else {
            continue;
        };
        if !seen.insert(path.clone()) {
            continue;
        }
        let content = &ev.files[&path].content;
        if !is_shell_script(&path, content) {
            continue;
        }
        let facts = analyze_script(content);
        let dir = path
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        for s in &facts.sourced {
            if let Some(r) = resolve_path(ev, &dir, s) {
                queue.push(r);
            }
        }
        for (var, line) in &facts.references {
            a.reference_origin
                .entry(var.clone())
                .or_insert((path.clone(), *line));
        }
        if seen.len() == 1 {
            a.entry_analyzed = true;
        }
        a.scripts.push(path);
        a.facts.merge(facts);
    }
    a
}

fn claim(
    predicate: SecurityPredicate,
    variable: &str,
    holds: bool,
    status: EvidenceStatus,
    evidence: Vec<EvidenceRef>,
) -> SecurityClaim {
    SecurityClaim {
        predicate,
        variable: Some(variable.to_string()),
        holds,
        status,
        evidence,
    }
}

/// Infer a credential contract from collected evidence.
pub fn infer_contract(ev: &ImageEvidence) -> CredentialContract {
    let a = analyze_entry(ev);
    let f = &a.facts;
    let script_ref = |var: &str, what: &str| -> Vec<EvidenceRef> {
        match a.reference_origin.get(var) {
            Some((path, line)) => vec![ev.file_ref(path, *line, what.to_string())],
            None => vec![],
        }
    };
    let first_script = a.scripts.first().cloned().unwrap_or_default();

    // Candidate credential variables (inputs, not script locals).
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for e in &ev.env {
        candidates.insert(e.name.clone());
    }
    for v in f
        .references
        .keys()
        .chain(f.fallbacks.iter().map(|x| &x.var))
    {
        if !f.locals.contains(v) {
            candidates.insert(v.clone());
        }
    }
    let toggle_vars: BTreeSet<&str> = f.toggles.iter().map(|t| t.var.as_str()).collect();

    let mut credentials = vec![];
    let mut claims = vec![];
    // Program text in shell form references variables too.
    let program_text = ev
        .entrypoint
        .iter()
        .chain(ev.cmd.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");

    for var in &candidates {
        let is_user = is_username(var);
        let Some(role) = role_of(var).or(is_user.then_some(CredentialRole::Username)) else {
            continue;
        };
        if toggle_vars.contains(var.as_str()) {
            continue;
        }
        let image_env = ev.env.iter().find(|e| &e.name == var);
        let fallback = f
            .fallbacks
            .iter()
            .find(|x| &x.var == var && !x.default.is_empty());
        let referenced = f.references.contains_key(var)
            || f.exports.contains(var)
            || program_text.contains(&format!("${var}"))
            || program_text.contains(&format!("${{{var}"));

        let mut sources = vec![CredentialSource::EnvironmentVariable { name: var.clone() }];
        if let Some(file_var) = f.file_reads.get(var) {
            sources.push(CredentialSource::FileVariable {
                name: file_var.clone(),
            });
        }
        if let Some((flag, _)) = f.arg_leaks.get(var) {
            sources.push(CredentialSource::ProcessArgument { flag: flag.clone() });
        }
        let default = match (image_env, fallback) {
            (Some(e), _) => DefaultCredentialState::Present {
                strength: strength_of(&e.value, role),
                fingerprint: public_fingerprint(&e.value),
                origin: "image ENV".into(),
            },
            (None, Some(fb)) => DefaultCredentialState::Present {
                strength: strength_of(&fb.default, role),
                fingerprint: public_fingerprint(&fb.default),
                origin: format!("{first_script}:{}", fb.line),
            },
            (None, None) if f.required.contains(var) => DefaultCredentialState::None,
            (None, None) if a.entry_analyzed => DefaultCredentialState::None,
            _ => DefaultCredentialState::Unknown,
        };
        let lifecycle = if f.init_only.contains(var) {
            LifecycleStrategy::InitOnly
        } else if referenced {
            LifecycleStrategy::EveryStart
        } else {
            LifecycleStrategy::Unknown
        };
        let mut binding_evidence = script_ref(var, &format!("`{var}` referenced by entrypoint"));
        if let Some(e) = image_env {
            binding_evidence.push(e.origin.clone());
        }
        credentials.push(CredentialBinding {
            id: var.clone(),
            role,
            sources,
            default: default.clone(),
            lifecycle: lifecycle.clone(),
            evidence: binding_evidence,
        });

        if is_user {
            continue; // claims are about secrets
        }
        // Consumption.
        if referenced {
            claims.push(claim(
                SecurityPredicate::ConsumesEnvironmentVariable,
                var,
                true,
                EvidenceStatus::StaticVerified,
                script_ref(var, &format!("entrypoint reads `{var}`")),
            ));
        } else if a.entry_analyzed {
            let mut evd = vec![];
            if let Some(e) = image_env {
                evd.push(e.origin.clone());
            }
            claims.push(claim(
                SecurityPredicate::ConsumesEnvironmentVariable,
                var,
                false,
                EvidenceStatus::Inferred,
                evd,
            ));
        } else {
            claims.push(claim(
                SecurityPredicate::ConsumesEnvironmentVariable,
                var,
                true,
                EvidenceStatus::Unknown,
                vec![],
            ));
        }
        // Defaults.
        if let DefaultCredentialState::Present { strength, .. } = &default
            && *strength != DefaultStrength::Empty
        {
            let evd = match image_env {
                Some(e) => vec![e.origin.clone()],
                None => fallback
                    .map(|fb| {
                        vec![ev.file_ref(
                            &first_script,
                            fb.line,
                            format!("fallback default for `{var}`"),
                        )]
                    })
                    .unwrap_or_default(),
            };
            claims.push(claim(
                SecurityPredicate::HasDefaultCredential,
                var,
                true,
                EvidenceStatus::StaticVerified,
                evd.clone(),
            ));
            if image_env.is_none() && fallback.is_some() {
                claims.push(claim(
                    SecurityPredicate::HasUnsafeFallback,
                    var,
                    true,
                    EvidenceStatus::StaticVerified,
                    evd,
                ));
            }
        }
        if f.required.contains(var) {
            claims.push(claim(
                SecurityPredicate::RequiresCredential,
                var,
                true,
                EvidenceStatus::StaticVerified,
                script_ref(var, "required (`:?`)"),
            ));
        }
        if f.file_reads.contains_key(var) {
            claims.push(claim(
                SecurityPredicate::SupportsFileBasedSecret,
                var,
                true,
                EvidenceStatus::StaticVerified,
                script_ref(var, &format!("`{var}` can be read from a file")),
            ));
        }
        if let Some((flag, line)) = f.arg_leaks.get(var) {
            let path = a
                .reference_origin
                .get(var)
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| first_script.clone());
            claims.push(claim(
                SecurityPredicate::LeaksCredentialToProcessArgs,
                var,
                true,
                EvidenceStatus::StaticVerified,
                vec![ev.file_ref(&path, *line, format!("`{var}` passed as `{flag}` argument"))],
            ));
        }
        if f.init_only.contains(var) {
            claims.push(claim(
                SecurityPredicate::RequiresInitialization,
                var,
                true,
                EvidenceStatus::StaticVerified,
                script_ref(var, "only used during first initialization"),
            ));
        }
    }

    // Authentication toggles.
    for t in &f.toggles {
        let effective = ev
            .env
            .iter()
            .find(|e| e.name == t.var)
            .map(|e| e.value.expose().to_string())
            .or_else(|| t.default.clone())
            .unwrap_or_default();
        let anonymous_by_default = effective.eq_ignore_ascii_case(&t.disabled_when);
        credentials.push(CredentialBinding {
            id: t.var.clone(),
            role: CredentialRole::AuthToggle,
            sources: vec![CredentialSource::EnvironmentVariable {
                name: t.var.clone(),
            }],
            default: DefaultCredentialState::Unknown,
            lifecycle: LifecycleStrategy::EveryStart,
            evidence: vec![],
        });
        let path = a.scripts.first().cloned().unwrap_or_default();
        claims.push(claim(
            SecurityPredicate::AllowsAnonymousAccess,
            &t.var,
            anonymous_by_default,
            EvidenceStatus::StaticVerified,
            vec![ev.file_ref(
                &path,
                t.line,
                format!(
                    "`{}` = `{}` starts the service with `{}`",
                    t.var, t.disabled_when, t.flag
                ),
            )],
        ));
    }

    let mut levels = ev.levels.clone();
    levels.sort();
    levels.dedup();
    CredentialContract {
        subject: ev.identity.clone(),
        provenance: ev.provenance.clone(),
        credentials,
        claims,
        evidence_levels: levels,
        analysis_version: ANALYSIS_VERSION.into(),
    }
}
