//! Remediation planner (CG-015): findings → `Plan`. Pure: reads parsed
//! workspace data, never writes files, never contains plaintext.

use std::collections::{BTreeMap, BTreeSet};

use configguard_analysis::ServiceContract;
use configguard_analysis::classifier::classify_key;
use configguard_analysis::connection::embedded_credential;
use configguard_domain::{Finding, LifecycleStrategy, SecretValue};
use configguard_parser::project::ResolvedProject;
use configguard_parser::resolver::join_relative;
use configguard_parser::{ConfigEntry, EntryContext, FileKind, ParsedFile, Segment, SourceFile};

use crate::lifecycle::{Strategy, classify};
use crate::plan::{
    Action, ActionKind, Approval, Charset, FileFingerprint, Fragment, PLAN_VERSION, Plan,
    PlannedEdit, Provider, Target, sha256_hex,
};

pub const SECRET_LENGTH: usize = 32;

/// Everything the planner reads.
#[derive(Debug, Clone, Copy)]
pub struct PlanInput<'a> {
    pub files: &'a [SourceFile],
    pub parsed: &'a [ParsedFile],
    pub projects: &'a [ResolvedProject],
    pub contracts: &'a [ServiceContract],
    pub findings: &'a [Finding],
}

struct Builder<'a> {
    input: PlanInput<'a>,
    target: Target,
    actions: Vec<Action>,
    edits: BTreeMap<String, Vec<(PlannedEdit, Vec<String>)>>,
    /// (dotenv path, var name) → (secret_ref, fingerprint of original value if any)
    allocated: BTreeMap<(String, String), (String, Option<String>)>,
    /// dotenv path → var → secret_ref
    dotenv_sets: BTreeMap<String, BTreeMap<String, (String, Vec<String>)>>,
    generated: BTreeSet<String>,
    unsupported: Vec<(String, String)>,
    /// file → id of the `EnsureGitignore` action already planned for it.
    gitignored: BTreeMap<String, String>,
    counter: usize,
}

fn text_fp(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

fn required_ref(name: &str) -> String {
    format!("${{{name}:?{name} must be set}}")
}

impl<'a> Builder<'a> {
    fn file(&self, path: &str) -> Option<&'a SourceFile> {
        self.input.files.iter().find(|f| f.path == path)
    }

    fn entry_for(&self, f: &Finding) -> Option<&'a ConfigEntry> {
        self.input
            .parsed
            .iter()
            .filter(|p| p.file == f.span.file)
            .flat_map(|p| p.entries.iter())
            .find(|e| e.span() == &f.span || (e.key_span == f.span))
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.counter += 1;
        format!("{prefix}-{:03}", self.counter)
    }

    /// Whether git tracks `file`: `Some(true)` committed, `Some(false)`
    /// untracked, `None` unknown.
    fn tracked(&self, file: &str) -> Option<bool> {
        self.file(file).and_then(|f| f.tracked_by_vcs)
    }

    /// A file whose job is to hold secrets, so keeping it out of git is the
    /// fix: any dotenv file, or plain config (INI, TOML, properties, YAML,
    /// JSON) that git does not track yet. Tracked application config and
    /// Compose, Dockerfile or CI files are never dropped from git automatically.
    fn is_secret_file(&self, file: &str) -> bool {
        let Some(src) = self.file(file) else {
            return false;
        };
        if src.ignored_by_vcs {
            return false;
        }
        match src.kind {
            FileKind::DotEnv => true,
            FileKind::Ini
            | FileKind::Toml
            | FileKind::Properties
            | FileKind::Yaml
            | FileKind::Json => src.tracked_by_vcs == Some(false),
            _ => false,
        }
    }

    /// Plan "add `file` to .gitignore" (automatic) for finding `f`, plus a
    /// manual untrack step when git already tracks the file.
    fn ensure_ignored(&mut self, f: Option<&Finding>, file: &str) {
        if let Some(id) = self.gitignored.get(file).cloned() {
            if let Some(f) = f
                && let Some(a) = self.actions.iter_mut().find(|a| a.id == id)
                && !a.findings.contains(&f.id.0)
            {
                a.findings.push(f.id.0.clone());
            }
            return;
        }
        let id = self.next_id("gitignore");
        self.gitignored.insert(file.to_string(), id.clone());
        self.actions.push(Action {
            id,
            kind: ActionKind::EnsureGitignore {
                file: ".gitignore".into(),
                entry: format!("/{file}"),
            },
            depends_on: vec![],
            findings: f.map(|f| vec![f.id.0.clone()]).unwrap_or_default(),
            summary: format!("ignore `{file}` in git"),
        });
        let exists = self.file(file).is_some();
        let untrack = match self.tracked(file) {
            _ if !exists => None,
            Some(true) => Some(format!(
                "`{file}` is committed to git: run `git rm --cached {file}` and treat its old values as exposed."
            )),
            Some(false) => None,
            None => Some(format!(
                "If `{file}` was ever committed, run `git rm --cached {file}` and treat its old values as exposed."
            )),
        };
        if let Some(description) = untrack {
            let id = self.next_id("manual");
            self.actions.push(Action {
                id,
                kind: ActionKind::ManualStep { description },
                depends_on: vec![],
                findings: vec![],
                summary: format!("untrack `{file}` if it was committed"),
            });
        }
    }

    fn manual(&mut self, f: &Finding, description: String) {
        // Say where: several findings can share a subject (`APP_PASS` in two
        // Dockerfiles), and the step is useless without its location.
        let description = format!("{}:{}: {description}", f.span.file, f.span.line);
        let id = self.next_id("manual");
        self.actions.push(Action {
            id,
            kind: ActionKind::ManualStep {
                description: description.clone(),
            },
            depends_on: vec![],
            findings: vec![f.id.0.clone()],
            summary: description,
        });
    }

    fn edit(
        &mut self,
        f: &Finding,
        file: &str,
        start: usize,
        end: usize,
        replacement: Vec<Fragment>,
    ) -> bool {
        let Some(src) = self.file(file) else {
            return false;
        };
        let Some(original) = src.text.get(start..end) else {
            return false;
        };
        let e = PlannedEdit {
            start,
            end,
            expected_sha256: text_fp(original),
            replacement,
        };
        let list = self.edits.entry(file.to_string()).or_default();
        if let Some((existing, ids)) = list
            .iter_mut()
            .find(|(x, _)| x.start == e.start && x.end == e.end)
        {
            if existing.replacement == e.replacement {
                ids.push(f.id.0.clone());
                return true;
            }
            // Two insertions at the same point (e.g. two variables added to one
            // service's environment): concatenate them.
            if e.start == e.end {
                existing.replacement.extend(e.replacement);
                ids.push(f.id.0.clone());
                return true;
            }
            return false;
        }
        if list.iter().any(|(x, _)| x.start < e.end && e.start < x.end) {
            return false;
        }
        list.push((e, vec![f.id.0.clone()]));
        true
    }

    /// Project `.env` path for a compose (or other) file.
    fn dotenv_for(&self, file: &str) -> String {
        if let Some(p) = self
            .input
            .projects
            .iter()
            .find(|p| p.spec.compose_files.iter().any(|c| c == file))
            && let Some(d) = &p.spec.dotenv
        {
            return d.clone();
        }
        join_relative(file, ".env")
    }

    /// Allocate (or reuse) a secret held in `dotenv` under `name`.
    fn secret(
        &mut self,
        f: &Finding,
        dotenv: &str,
        name: &str,
        original: Option<&SecretValue>,
        generate: bool,
    ) -> String {
        let fp = original.map(|v| text_fp(v.expose()));
        let mut var = name.to_string();
        if let Some((_, existing_fp)) = self.allocated.get(&(dotenv.to_string(), var.clone()))
            && existing_fp.is_some()
            && fp.is_some()
            && *existing_fp != fp
        {
            // Same name, different original value: keep them distinct.
            let svc = f
                .affected_services
                .first()
                .cloned()
                .unwrap_or_else(|| "SVC".into());
            var = format!(
                "{}_{}",
                svc.to_ascii_uppercase().replace(['-', '.'], "_"),
                name
            );
        }
        let key = (dotenv.to_string(), var.clone());
        let secret_ref = match self.allocated.get(&key) {
            Some((r, _)) => r.clone(),
            None => {
                let r = format!("{dotenv}#{var}");
                self.allocated.insert(key, (r.clone(), fp));
                r
            }
        };
        if generate && self.generated.insert(secret_ref.clone()) {
            let id = self.next_id("generate");
            self.actions.push(Action {
                id,
                kind: ActionKind::GenerateSecret {
                    secret_ref: secret_ref.clone(),
                    length: SECRET_LENGTH,
                    charset: Charset::Alphanumeric,
                },
                depends_on: vec![],
                findings: vec![f.id.0.clone()],
                summary: format!("generate a {SECRET_LENGTH}-character random value for `{var}`"),
            });
        }
        let entry = self
            .dotenv_sets
            .entry(dotenv.to_string())
            .or_default()
            .entry(var.clone())
            .or_insert((secret_ref.clone(), vec![]));
        entry.1.push(f.id.0.clone());
        var
    }

    fn dotenv_has_value(&self, dotenv: &str, name: &str) -> bool {
        self.input
            .parsed
            .iter()
            .find(|p| p.file == dotenv)
            .and_then(|p| p.dotenv.as_ref())
            .and_then(|d| d.get(name))
            .and_then(|a| a.raw.as_ref())
            .is_some_and(|v| !v.is_empty())
    }

    fn plan_finding(&mut self, f: &Finding) {
        let strategy = classify(f);
        let entry = self.entry_for(f);
        let kind = self.file(&f.span.file).map(|s| s.kind);
        match strategy {
            Strategy::Generate | Strategy::Relocate => {}
            Strategy::Reissue => {
                let file = f.span.file.clone();
                if self.is_secret_file(&file) {
                    self.ensure_ignored(Some(f), &file);
                }
                let text = match self.tracked(&file) {
                    Some(true) => format!(
                        "Revoke `{}` at its provider, issue a new credential and store it outside the repository; purge it from git history.",
                        f.subject
                    ),
                    Some(false) => format!(
                        "`{}` was never committed to git. Rotate it at its provider only if the file was shared some other way.",
                        f.subject
                    ),
                    None => format!(
                        "Revoke `{}` at its provider and issue a new credential if the file was ever committed or shared; if it was committed, purge it from git history.",
                        f.subject
                    ),
                };
                return self.manual(f, text);
            }
            Strategy::Rekey => {
                return self.manual(f, format!("`{}` is an encryption key: generate a new key, re-encrypt existing data, then retire the old key.", f.subject));
            }
            Strategy::BuildSecret => {
                return self.manual(
                    f,
                    format!(
                        "Move build secret `{s}` to a BuildKit secret: remove the ARG/ENV, use `RUN --mount=type=secret,id={id},env={s} ...` and pass it with `docker build --secret id={id},env={s}` (Compose: `build.secrets`).",
                        s = f.subject,
                        id = f.subject.to_ascii_lowercase()
                    ),
                );
            }
            Strategy::CiSecret => return self.plan_ci(f, entry),
            Strategy::MigrateToOidc => {
                self.manual(
                    f,
                    format!(
                        "`{}` is a long-lived cloud credential: configure OIDC federation for this workflow (e.g. `aws-actions/configure-aws-credentials` with `role-to-assume` and `permissions: id-token: write`), then delete the static key at the provider.",
                        f.subject
                    ),
                );
                return self.plan_ci(f, entry);
            }
            Strategy::ManualReview => {
                self.unsupported
                    .push((f.id.0.clone(), "lifecycle requires manual review".into()));
                return self.manual(
                    f,
                    format!(
                        "Review `{}` ({}): {}",
                        f.subject, f.rule_id, f.recommendation
                    ),
                );
            }
        }
        if kind == Some(FileKind::Dockerfile) {
            return self.manual(f, format!("Remove the default for `{}` from the Dockerfile and inject it at runtime from a secret.", f.subject));
        }
        if f.rule_id.as_str() == "CG-IMG-001" {
            return self.plan_image_default(f);
        }
        let Some(entry) = entry else {
            self.unsupported.push((
                f.id.0.clone(),
                "finding location is not an editable value".into(),
            ));
            return;
        };
        let generate = strategy == Strategy::Generate;
        match (&entry.context, f.rule_id.as_str()) {
            (EntryContext::DotEnv, _) => self.plan_dotenv_value(f, entry, generate),
            (EntryContext::ComposeEnvironment { .. }, "CG-CRED-004") => {
                self.plan_fallback(f, entry)
            }
            (EntryContext::ComposeEnvironment { .. }, "CG-CRED-006") => {
                self.plan_connection_string(f, entry)
            }
            (EntryContext::ComposeEnvironment { .. }, _) => {
                self.plan_compose_literal(f, entry, generate, &entry.key.clone())
            }
            (EntryContext::ComposeCommandArg { service, .. }, _) if generate => {
                // A literal passed as `--flag value`: replace it with a generated
                // secret. The argument exposure itself needs an image-specific fix.
                let name = format!("{service}_{}", entry.key.trim_start_matches('-'))
                    .to_ascii_uppercase()
                    .replace(['-', '.'], "_");
                self.plan_compose_literal(f, entry, true, &name);
                self.manual(
                    f,
                    format!(
                        "`{name}` is still passed on the command line of `{service}`; prefer a file-based secret supported by the image."
                    ),
                );
            }
            _ if self.is_secret_file(&entry.file) => {
                let file = entry.file.clone();
                self.ensure_ignored(Some(f), &file);
            }
            _ => {
                self.unsupported.push((
                    f.id.0.clone(),
                    "no automatic remediation for this location".into(),
                ));
                self.manual(
                    f,
                    format!(
                        "Move `{}` out of {} into a secret store.",
                        f.subject, f.span.file
                    ),
                );
            }
        }
        self.lifecycle_notes(f);
    }

    fn plan_dotenv_value(&mut self, f: &Finding, entry: &ConfigEntry, generate: bool) {
        if generate {
            self.secret(f, &entry.file, &entry.key, entry.raw.as_ref(), true);
        } else if self.is_secret_file(&entry.file) {
            // The value already lives where it belongs; keep the file out of git.
            let file = entry.file.clone();
            self.ensure_ignored(Some(f), &file);
        } else {
            self.unsupported.push((
                f.id.0.clone(),
                "value already lives in a dotenv file; ensure it is not committed".into(),
            ));
        }
    }

    fn plan_compose_literal(
        &mut self,
        f: &Finding,
        entry: &ConfigEntry,
        generate: bool,
        name: &str,
    ) {
        let Some(vs) = &entry.value_span else { return };
        let dotenv = self.dotenv_for(&entry.file);
        let var = if generate {
            self.secret(f, &dotenv, name, entry.raw.as_ref(), true)
        } else {
            let var = self.secret(f, &dotenv, name, entry.raw.as_ref(), false);
            let secret_ref = format!("{dotenv}#{var}");
            let id = self.next_id("capture");
            let original = self
                .file(&entry.file)
                .and_then(|s| s.text.get(vs.byte_range.clone()))
                .unwrap_or_default()
                .to_string();
            self.actions.push(Action {
                id,
                kind: ActionKind::CaptureSecret {
                    secret_ref,
                    file: entry.file.clone(),
                    start: vs.byte_range.start,
                    end: vs.byte_range.end,
                    expected_sha256: text_fp(&original),
                },
                depends_on: vec![],
                findings: vec![f.id.0.clone()],
                summary: format!("move the existing value of `{}` into {dotenv}", entry.key),
            });
            self.manual(f, format!("`{}` was committed to version control: rotate/reissue it, since the old value remains in git history.", entry.key));
            var
        };
        if !self.edit(
            f,
            &entry.file,
            vs.byte_range.start,
            vs.byte_range.end,
            vec![Fragment::Text {
                text: required_ref(&var),
            }],
        ) {
            self.unsupported.push((
                f.id.0.clone(),
                "conflicting edit at the same location".into(),
            ));
        }
    }

    fn plan_fallback(&mut self, f: &Finding, entry: &ConfigEntry) {
        let (Some(t), Some(vs), Some(src)) =
            (&entry.template, &entry.value_span, self.file(&entry.file))
        else {
            return;
        };
        let raw = src.text.get(vs.byte_range.clone()).unwrap_or_default();
        for seg in &t.segments {
            let Segment::Var(v) = seg else { continue };
            if v.name != f.subject {
                continue;
            }
            let expr_text = raw.get(v.range.clone()).unwrap_or_default();
            if !expr_text.starts_with("${") {
                self.unsupported.push((
                    f.id.0.clone(),
                    "fallback is quoted/escaped in a way that cannot be patched safely".into(),
                ));
                return;
            }
            let dotenv = self.dotenv_for(&entry.file);
            let generate = !self.dotenv_has_value(&dotenv, &v.name);
            let var = self.secret(f, &dotenv, &v.name, None, generate);
            let start = vs.byte_range.start + v.range.start;
            let end = vs.byte_range.start + v.range.end;
            if !self.edit(
                f,
                &entry.file,
                start,
                end,
                vec![Fragment::Text {
                    text: required_ref(&var),
                }],
            ) {
                self.unsupported.push((
                    f.id.0.clone(),
                    "conflicting edit at the same location".into(),
                ));
            }
            return;
        }
    }

    fn plan_connection_string(&mut self, f: &Finding, entry: &ConfigEntry) {
        let (Some(vs), Some(raw)) = (&entry.value_span, &entry.raw) else {
            return;
        };
        let Some(c) = embedded_credential(raw.expose()) else {
            return;
        };
        let Some(src) = self.file(&entry.file) else {
            return;
        };
        if src.text.get(vs.byte_range.clone()) != Some(raw.expose()) {
            self.unsupported.push((
                f.id.0.clone(),
                "connection string is quoted/escaped; patch manually".into(),
            ));
            return;
        }
        let password = SecretValue::new(&raw.expose()[c.password.clone()]);
        // Reuse a sensitive variable holding the same password in the same file.
        let same = self
            .input
            .parsed
            .iter()
            .filter(|p| p.file == entry.file)
            .flat_map(|p| p.entries.iter())
            .find(|e| {
                e.key != entry.key
                    && classify_key(&e.key).is_some()
                    && e.literal().is_some_and(|v| v.ct_eq(&password))
            })
            .map(|e| e.key.clone());
        let dotenv = self.dotenv_for(&entry.file);
        let name = same.unwrap_or_else(|| {
            format!(
                "{}_PASSWORD",
                entry.key.trim_end_matches("_URL").trim_end_matches("_DSN")
            )
        });
        let generate = !self.allocated.contains_key(&(dotenv.clone(), name.clone()));
        let var = self.secret(f, &dotenv, &name, Some(&password), generate);
        let start = vs.byte_range.start + c.password.start;
        let end = vs.byte_range.start + c.password.end;
        if !self.edit(
            f,
            &entry.file,
            start,
            end,
            vec![Fragment::Text {
                text: required_ref(&var),
            }],
        ) {
            self.unsupported.push((
                f.id.0.clone(),
                "conflicting edit at the same location".into(),
            ));
        }
    }

    fn plan_image_default(&mut self, f: &Finding) {
        let file = f.span.file.clone();
        let Some(src) = self.file(&file) else { return };
        let Some(service) = f.affected_services.first().cloned() else {
            return;
        };
        let Some(model) = self
            .input
            .parsed
            .iter()
            .find(|p| p.file == file)
            .and_then(|p| p.compose.as_ref())
        else {
            return;
        };
        let Some(svc) = model.service(&service) else {
            return;
        };
        let text = &src.text;
        let line_start = |pos: usize| text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let line_end = |pos: usize| {
            text[pos..]
                .find('\n')
                .map(|i| pos + i)
                .unwrap_or(text.len())
        };
        let var = f.subject.clone();
        let (pos, insertion) = match svc.environment.last() {
            Some(last) => {
                let ks = last.key_span.byte_range.start;
                let ls = line_start(ks);
                let prefix = &text[ls..ks];
                let end = line_end(
                    last.value_span
                        .as_ref()
                        .map(|v| v.byte_range.end)
                        .unwrap_or(last.key_span.byte_range.end),
                );
                if prefix.trim_start().starts_with('-') {
                    let indent: String = prefix.chars().take_while(|c| *c == ' ').collect();
                    (end, format!("\n{indent}- {var}={}", required_ref(&var)))
                } else if prefix.trim().is_empty() {
                    (end, format!("\n{prefix}{var}: {}", required_ref(&var)))
                } else {
                    self.unsupported.push((
                        f.id.0.clone(),
                        "flow-style environment; add the variable manually".into(),
                    ));
                    return;
                }
            }
            None => {
                let ns = svc.name_span.byte_range.start;
                let indent = " ".repeat(ns - line_start(ns));
                let end = line_end(svc.name_span.byte_range.end);
                (
                    end,
                    format!(
                        "\n{indent}  environment:\n{indent}    {var}: {}",
                        required_ref(&var)
                    ),
                )
            }
        };
        let dotenv = self.dotenv_for(&file);
        let generate = !self.dotenv_has_value(&dotenv, &var);
        let var2 = self.secret(f, &dotenv, &var, None, generate);
        debug_assert_eq!(var, var2);
        if !self.edit(f, &file, pos, pos, vec![Fragment::Text { text: insertion }]) {
            self.unsupported
                .push((f.id.0.clone(), "conflicting insertion".into()));
        }
        self.lifecycle_notes(f);
    }

    fn plan_ci(&mut self, f: &Finding, entry: Option<&ConfigEntry>) {
        let Some(entry) = entry else { return };
        let Some(vs) = &entry.value_span else { return };
        let name = entry.key.to_ascii_uppercase().replace(['-', '.'], "_");
        let kind = self.file(&entry.file).map(|s| s.kind);
        let reference = match kind {
            Some(FileKind::GithubWorkflow) => format!("${{{{ secrets.{name} }}}}"),
            _ => format!("${name}"),
        };
        let provider = match kind {
            Some(FileKind::GithubWorkflow) => Provider::Github,
            _ => Provider::Gitlab,
        };
        let secret_ref = format!("ci#{name}");
        let src_text = self
            .file(&entry.file)
            .and_then(|s| s.text.get(vs.byte_range.clone()))
            .unwrap_or_default()
            .to_string();
        let capture = self.next_id("capture");
        self.actions.push(Action {
            id: capture.clone(),
            kind: ActionKind::CaptureSecret {
                secret_ref: secret_ref.clone(),
                file: entry.file.clone(),
                start: vs.byte_range.start,
                end: vs.byte_range.end,
                expected_sha256: text_fp(&src_text),
            },
            depends_on: vec![],
            findings: vec![f.id.0.clone()],
            summary: format!(
                "capture the current value of `{}` for provisioning",
                entry.key
            ),
        });
        let provision = self.next_id("provision");
        self.actions.push(Action {
            id: provision,
            kind: ActionKind::ProvisionSecret {
                secret_ref,
                provider,
                name: name.clone(),
            },
            depends_on: vec![capture],
            findings: vec![f.id.0.clone()],
            summary: format!(
                "store `{name}` in the {provider:?} secret store (`configguard secrets sync`)"
            ),
        });
        if !self.edit(
            f,
            &entry.file,
            vs.byte_range.start,
            vs.byte_range.end,
            vec![Fragment::Text { text: reference }],
        ) {
            self.unsupported.push((
                f.id.0.clone(),
                "conflicting edit at the same location".into(),
            ));
        }
    }

    /// Notes from image contracts (e.g. init-only credentials).
    fn lifecycle_notes(&mut self, f: &Finding) {
        for sc in self.input.contracts {
            if !f.affected_services.contains(&sc.service) {
                continue;
            }
            if let Some(b) = sc.contract.binding(&f.subject)
                && b.lifecycle == LifecycleStrategy::InitOnly
            {
                let d = format!(
                    "`{}` is only read when `{}` initializes its data: if a volume already exists, change the credential inside the service before deploying the new value.",
                    f.subject, sc.service
                );
                self.manual(f, d);
            }
        }
    }

    fn finish(mut self) -> Plan {
        // Dotenv updates (one edit per variable).
        let dotenvs = std::mem::take(&mut self.dotenv_sets);
        for (dotenv, vars) in &dotenvs {
            let existing = self
                .input
                .parsed
                .iter()
                .find(|p| &p.file == dotenv)
                .and_then(|p| p.dotenv.as_ref());
            let text = self
                .file(dotenv)
                .map(|f| f.text.clone())
                .unwrap_or_default();
            let mut appended = String::new();
            let mut ids_append = vec![];
            for (var, (secret_ref, ids)) in vars {
                let secret = Fragment::Secret {
                    secret_ref: secret_ref.clone(),
                };
                match existing.and_then(|d| d.get(var)) {
                    Some(a) if a.value_span.is_some() => {
                        let r = a
                            .value_span
                            .as_ref()
                            .map(|v| v.byte_range.clone())
                            .unwrap_or_default();
                        let original = text.get(r.clone()).unwrap_or_default();
                        // Only replace when the value is unquoted and non-empty, or empty.
                        let e = PlannedEdit {
                            start: r.start,
                            end: r.end,
                            expected_sha256: text_fp(original),
                            replacement: vec![secret],
                        };
                        self.edits
                            .entry(dotenv.clone())
                            .or_default()
                            .push((e, ids.clone()));
                    }
                    Some(a) => {
                        let at = a.key_span.byte_range.end;
                        let e = PlannedEdit {
                            start: at,
                            end: at,
                            expected_sha256: text_fp(""),
                            replacement: vec![Fragment::Text { text: "=".into() }, secret],
                        };
                        self.edits
                            .entry(dotenv.clone())
                            .or_default()
                            .push((e, ids.clone()));
                    }
                    None => {
                        appended.push_str(&format!("{var}=\u{0}{secret_ref}\u{0}\n"));
                        ids_append.extend(ids.clone());
                    }
                }
            }
            if !appended.is_empty() {
                let mut fragments = vec![];
                if !text.is_empty() && !text.ends_with('\n') {
                    fragments.push(Fragment::Text { text: "\n".into() });
                }
                if text.is_empty() {
                    fragments.push(Fragment::Text {
                        text: "# Managed by configguard: local secrets, never commit this file.\n"
                            .into(),
                    });
                }
                for (i, part) in appended.split('\u{0}').enumerate() {
                    if part.is_empty() {
                        continue;
                    }
                    fragments.push(if i % 2 == 1 {
                        Fragment::Secret {
                            secret_ref: part.to_string(),
                        }
                    } else {
                        Fragment::Text {
                            text: part.to_string(),
                        }
                    });
                }
                let e = PlannedEdit {
                    start: text.len(),
                    end: text.len(),
                    expected_sha256: text_fp(""),
                    replacement: fragments,
                };
                self.edits
                    .entry(dotenv.clone())
                    .or_default()
                    .push((e, ids_append));
            }
            // Keep the dotenv file out of version control.
            if self.file(dotenv).is_none_or(|f| !f.ignored_by_vcs) {
                self.ensure_ignored(None, dotenv);
            }
        }

        // One PatchFile action per file, depending on the secrets it embeds.
        let generate_ids: BTreeMap<String, String> = self
            .actions
            .iter()
            .filter_map(|a| match &a.kind {
                ActionKind::GenerateSecret { secret_ref, .. }
                | ActionKind::CaptureSecret { secret_ref, .. } => {
                    Some((secret_ref.clone(), a.id.clone()))
                }
                _ => None,
            })
            .collect();
        let capture_ids: Vec<String> = self
            .actions
            .iter()
            .filter(|a| matches!(a.kind, ActionKind::CaptureSecret { .. }))
            .map(|a| a.id.clone())
            .collect();
        let mut files: BTreeSet<String> = self.edits.keys().cloned().collect();
        let edits = std::mem::take(&mut self.edits);
        for (file, mut list) in edits {
            list.sort_by_key(|(e, _)| (e.start, e.end));
            let mut deps: BTreeSet<String> = BTreeSet::new();
            let mut findings: BTreeSet<String> = BTreeSet::new();
            for (e, ids) in &list {
                findings.extend(ids.iter().cloned());
                for fr in &e.replacement {
                    if let Fragment::Secret { secret_ref } = fr
                        && let Some(id) = generate_ids.get(secret_ref)
                    {
                        deps.insert(id.clone());
                    }
                }
            }
            // Captures read original files: patches must run after every capture.
            deps.extend(capture_ids.iter().cloned());
            let id = self.next_id("patch");
            let n = list.len();
            self.actions.push(Action {
                id,
                kind: ActionKind::PatchFile {
                    file: file.clone(),
                    edits: list.into_iter().map(|(e, _)| e).collect(),
                },
                depends_on: deps.into_iter().collect(),
                findings: findings.into_iter().collect(),
                summary: format!("apply {n} edit(s) to `{file}`"),
            });
        }
        for a in &self.actions {
            if let ActionKind::CaptureSecret { file, .. } = &a.kind {
                files.insert(file.clone());
            }
        }
        let fingerprints: Vec<FileFingerprint> = files
            .into_iter()
            .map(|p| FileFingerprint {
                sha256: self.file(&p).map(|f| text_fp(&f.text)),
                path: p,
            })
            .collect();
        let ws_fp = text_fp(&serde_json::to_string(&fingerprints).unwrap_or_default());
        let ids: Vec<&str> = self
            .input
            .findings
            .iter()
            .map(|f| f.id.0.as_str())
            .collect();
        let plan_id = format!(
            "plan-{}",
            &text_fp(&format!("{ws_fp}{}", ids.join(",")))[..12]
        );
        let mut plan = Plan {
            version: PLAN_VERSION.into(),
            plan_id,
            workspace_fingerprint: ws_fp,
            files: fingerprints,
            target: self.target,
            actions: self.actions,
            verification: vec!["static".into()],
            approval: Approval { required: true },
            contains_plaintext: false,
            unsupported: self.unsupported,
            integrity: String::new(),
        };
        plan.seal();
        plan
    }
}

/// Build a remediation plan for the given findings.
pub fn build_plan(input: PlanInput<'_>, target: Target) -> Plan {
    let mut b = Builder {
        input,
        target,
        actions: vec![],
        edits: BTreeMap::new(),
        allocated: BTreeMap::new(),
        dotenv_sets: BTreeMap::new(),
        generated: BTreeSet::new(),
        unsupported: vec![],
        gitignored: BTreeMap::new(),
        counter: 0,
    };
    // Deterministic order: fallbacks and literals before connection strings so URLs can reuse names.
    let mut findings: Vec<&Finding> = input.findings.iter().collect();
    findings.sort_by_key(|f| {
        (
            f.rule_id.as_str() == "CG-CRED-006",
            f.span.file.clone(),
            f.span.byte_range.start,
        )
    });
    for f in findings {
        b.plan_finding(f);
    }
    b.finish()
}
