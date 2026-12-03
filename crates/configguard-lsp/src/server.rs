//! The ConfigGuard language server.
//!
//! - Each workspace folder is analyzed independently (multi-root isolation).
//! - Analysis is debounced and cancellable: a newer edit supersedes running work.
//! - Unsaved buffers are analyzed via in-memory overlays.
//! - Untrusted workspaces get diagnostics only; fixes require trust.
//! - No secret value is ever sent to the client: diagnostics, hovers and
//!   previews are built from value-free findings and redacted diffs.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use configguard_core::apply::{ApplyOutcome, apply};
use configguard_core::intelligence::{IntelligenceMode, IntelligenceOptions};
use configguard_core::logging::SharedRedactor;
use configguard_core::remediate::{ActionKind, Plan, Provider, Target, diff, plan as build_plan};
use configguard_core::{
    Capability, Finding, LoadOptions, Profile, RemediationEligibility, RunContext, ScanReport, scan,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower_lsp_server::jsonrpc::{Error as RpcError, Result};
use tower_lsp_server::ls_types::*;
use tower_lsp_server::{Client, LanguageServer};

use crate::convert;

const DEBOUNCE: Duration = Duration::from_millis(250);

pub const CMD_EXPLAIN: &str = "configguard.lsp.explain";
pub const CMD_PREVIEW_FIX: &str = "configguard.lsp.previewFix";
pub const CMD_APPLY_FIX: &str = "configguard.lsp.applyFix";
pub const CMD_RESCAN: &str = "configguard.lsp.rescan";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    /// Whether the editor workspace is trusted (VS Code Workspace Trust).
    #[serde(default)]
    pub trusted: bool,
    /// `local` (default) or `auto` image intelligence.
    #[serde(default)]
    pub intelligence: Option<String>,
    /// Glob patterns (workspace-relative) to leave out of analysis, like
    /// `configguard scan --exclude`.
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Default)]
struct FolderState {
    report: Option<ScanReport>,
    /// Text of analyzed files (relative path → content), after overlays.
    texts: BTreeMap<String, String>,
    contracts: Vec<Value>,
    /// URIs that currently have diagnostics.
    published: Vec<Uri>,
    plans: HashMap<String, Plan>,
}

#[derive(Default)]
struct State {
    folders: BTreeMap<PathBuf, FolderState>,
    /// Open documents: absolute path → text.
    open: HashMap<PathBuf, String>,
    settings: Settings,
}

pub struct Backend {
    client: Client,
    state: Arc<RwLock<State>>,
    generations: Arc<std::sync::Mutex<HashMap<PathBuf, u64>>>,
    counter: Arc<AtomicU64>,
    redactor: SharedRedactor,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend").finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderFindings {
    pub folder: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewResult {
    pub plan_id: String,
    pub summary: Vec<String>,
    pub manual_steps: Vec<String>,
    /// Redacted unified diff with `<generated:NAME>` placeholders.
    pub diff: String,
}

fn uri_path(uri: &Uri) -> Option<PathBuf> {
    uri.to_file_path().map(|p| p.into_owned())
}

fn rpc_err(msg: impl Into<String>) -> RpcError {
    let mut e = RpcError::invalid_params(msg.into());
    e.message = e.message.clone();
    e
}

impl Backend {
    pub fn new(client: Client) -> Backend {
        Backend {
            client,
            state: Arc::new(RwLock::new(State::default())),
            generations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            counter: Arc::new(AtomicU64::new(0)),
            redactor: SharedRedactor::new(),
        }
    }

    async fn folder_for(&self, path: &Path) -> Option<PathBuf> {
        let st = self.state.read().await;
        st.folders
            .keys()
            .filter(|f| path.starts_with(f))
            .max_by_key(|f| f.as_os_str().len())
            .cloned()
    }

    fn context(&self, trusted: bool, intelligence_auto: bool) -> RunContext {
        let profile = if trusted {
            Profile::IdeBackground
        } else {
            Profile::IdeRestricted
        };
        let mut ctx = RunContext::new(profile, self.redactor.clone());
        if trusted && intelligence_auto {
            ctx.gate.grant(Capability::ReadImageMetadata);
        }
        ctx
    }

    /// Schedule a debounced analysis of `folder`; superseded runs are dropped.
    fn schedule(&self, folder: PathBuf) {
        let ticket = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut g) = self.generations.lock() {
            g.insert(folder.clone(), ticket);
        }
        let generations = self.generations.clone();
        let state = self.state.clone();
        let client = self.client.clone();
        let this_ctx = {
            let redactor = self.redactor.clone();
            move |trusted: bool, auto: bool| {
                let profile = if trusted {
                    Profile::IdeBackground
                } else {
                    Profile::IdeRestricted
                };
                let mut ctx = RunContext::new(profile, redactor.clone());
                if trusted && auto {
                    ctx.gate.grant(Capability::ReadImageMetadata);
                }
                ctx
            }
        };
        tokio::spawn(async move {
            tokio::time::sleep(DEBOUNCE).await;
            let current = |g: &Arc<std::sync::Mutex<HashMap<PathBuf, u64>>>| {
                g.lock().ok().and_then(|m| m.get(&folder).copied())
            };
            if current(&generations) != Some(ticket) {
                return; // superseded
            }
            let (overlays, settings) = {
                let st = state.read().await;
                let overlays: BTreeMap<String, String> = st
                    .open
                    .iter()
                    .filter_map(|(p, t)| {
                        let rel = p.strip_prefix(&folder).ok()?;
                        Some((
                            rel.components()
                                .map(|c| c.as_os_str().to_string_lossy().to_string())
                                .collect::<Vec<_>>()
                                .join("/"),
                            t.clone(),
                        ))
                    })
                    .collect();
                (overlays, st.settings.clone())
            };
            let auto = settings.intelligence.as_deref() == Some("auto");
            let ctx = this_ctx(settings.trusted, auto);
            let opts = LoadOptions {
                overlays,
                intelligence: IntelligenceOptions {
                    mode: if auto && settings.trusted {
                        IntelligenceMode::Auto
                    } else {
                        IntelligenceMode::Local
                    },
                    ..Default::default()
                },
                exclude: settings.exclude.clone(),
                ..Default::default()
            };
            let folder2 = folder.clone();
            let result = tokio::task::spawn_blocking(move || scan(&ctx, &folder2, &opts)).await;
            if current(&generations) != Some(ticket) {
                return; // a newer edit arrived while scanning: discard (cancellation)
            }
            let Ok(Ok((ws, report))) = result else {
                client
                    .log_message(MessageType::WARNING, "ConfigGuard: analysis failed")
                    .await;
                return;
            };
            let texts: BTreeMap<String, String> = ws
                .files
                .iter()
                .map(|f| (f.path.clone(), f.text.clone()))
                .collect();
            let contracts: Vec<Value> = ws
                .contracts
                .iter()
                .map(|c| json!({ "service": c.service, "project": c.project, "source": c.source, "contract": c.contract }))
                .collect();
            // Group diagnostics per file.
            let mut by_file: BTreeMap<String, Vec<Diagnostic>> = BTreeMap::new();
            for f in &report.findings {
                if let Some(text) = texts.get(&f.span.file) {
                    by_file
                        .entry(f.span.file.clone())
                        .or_default()
                        .push(convert::diagnostic(text, f));
                }
            }
            let mut st = state.write().await;
            let fs = st.folders.entry(folder.clone()).or_default();
            let previous = std::mem::take(&mut fs.published);
            let mut published = vec![];
            for (file, diags) in by_file {
                if let Some(uri) = Uri::from_file_path(folder.join(&file)) {
                    published.push(uri.clone());
                    client.publish_diagnostics(uri, diags, None).await;
                }
            }
            for uri in previous {
                if !published.contains(&uri) {
                    client.publish_diagnostics(uri, vec![], None).await;
                }
            }
            fs.published = published;
            fs.report = Some(report);
            fs.texts = texts;
            fs.contracts = contracts;
            let _ = client
                .send_notification::<FindingsChanged>(FindingsChangedParams {
                    folder: folder.display().to_string(),
                })
                .await;
        });
    }

    async fn finding(&self, folder: &Path, id: &str) -> Option<(Finding, String)> {
        let st = self.state.read().await;
        let fs = st.folders.get(folder)?;
        let f = fs
            .report
            .as_ref()?
            .findings
            .iter()
            .find(|f| f.id.0 == id)?
            .clone();
        let text = fs.texts.get(&f.span.file).cloned().unwrap_or_default();
        Some((f, text))
    }

    fn explain_markdown(f: &Finding) -> String {
        let mut md = format!(
            "### {} — {}\n\n`{}` · **{}** · {}\n\n{}\n\n",
            f.rule_id, f.title, f.subject, f.severity, f.confidence, f.message
        );
        md.push_str("**Evidence**\n\n");
        for e in &f.evidence {
            md.push_str(&format!("- {}\n", e.description));
        }
        if !f.affected_services.is_empty() {
            md.push_str(&format!(
                "\n**Services:** {}\n",
                f.affected_services.join(", ")
            ));
        }
        md.push_str(&format!("\n**Remediation:** {}\n", f.recommendation));
        md
    }

    async fn preview(&self, folder: PathBuf, ids: Option<Vec<String>>) -> Result<PreviewResult> {
        let (trusted, exclude) = {
            let st = self.state.read().await;
            (st.settings.trusted, st.settings.exclude.clone())
        };
        if !trusted {
            return Err(rpc_err("remediation is disabled in untrusted workspaces"));
        }
        let ctx = self.context(true, false);
        let f2 = folder.clone();
        let opts = LoadOptions {
            exclude,
            ..Default::default()
        };
        let (ws, report) = tokio::task::spawn_blocking(move || scan(&ctx, &f2, &opts))
            .await
            .map_err(|e| rpc_err(e.to_string()))?
            .map_err(|e| rpc_err(e.to_string()))?;
        let selected: Vec<Finding> = report
            .findings
            .iter()
            .filter(|f| match &ids {
                Some(ids) => ids.contains(&f.id.0),
                None => f.remediation != RemediationEligibility::NotApplicable,
            })
            .cloned()
            .collect();
        if selected.is_empty() {
            return Err(rpc_err("no matching findings"));
        }
        let p = build_plan(
            &ws,
            &selected,
            Target {
                provider: Provider::Local,
                repository: None,
                environment: None,
            },
        );
        let d = diff(&ws, &p, &self.redactor).map_err(|e| rpc_err(e.to_string()))?;
        let result = PreviewResult {
            plan_id: p.plan_id.clone(),
            summary: p
                .execution_order()
                .unwrap_or_default()
                .iter()
                .filter(|a| !matches!(a.kind, ActionKind::ManualStep { .. }))
                .map(|a| a.summary.clone())
                .collect(),
            manual_steps: p
                .actions
                .iter()
                .filter_map(|a| {
                    if let ActionKind::ManualStep { description } = &a.kind {
                        Some(description.clone())
                    } else {
                        None
                    }
                })
                .collect(),
            diff: d,
        };
        let mut st = self.state.write().await;
        st.folders
            .entry(folder)
            .or_default()
            .plans
            .insert(p.plan_id.clone(), p);
        Ok(result)
    }

    async fn apply_plan(&self, folder: PathBuf, plan_id: String) -> Result<Value> {
        let (trusted, plan) = {
            let st = self.state.read().await;
            (
                st.settings.trusted,
                st.folders
                    .get(&folder)
                    .and_then(|f| f.plans.get(&plan_id))
                    .cloned(),
            )
        };
        if !trusted {
            return Err(rpc_err("remediation is disabled in untrusted workspaces"));
        }
        let Some(plan) = plan else {
            return Err(rpc_err("unknown plan; preview it first"));
        };
        if plan
            .actions
            .iter()
            .all(|a| matches!(a.kind, ActionKind::ManualStep { .. }))
        {
            return Err(rpc_err(
                "nothing to apply: the plan only contains manual steps",
            ));
        }
        let ctx = RunContext::new(Profile::ApprovedApply, self.redactor.clone());
        let f2 = folder.clone();
        // The client only calls this after the user approved the previewed diff.
        let outcome = tokio::task::spawn_blocking(move || apply(&ctx, &f2, &plan, true))
            .await
            .map_err(|e| rpc_err(e.to_string()))?
            .map_err(|e| rpc_err(self.redactor.redact(&e.to_string())))?;
        let j = match outcome {
            ApplyOutcome::Applied(j) | ApplyOutcome::AlreadyApplied(j) => j,
        };
        self.schedule(folder);
        Ok(
            json!({ "transaction": j.tx_id, "changed": j.changes.iter().map(|c| c.path.clone()).collect::<Vec<_>>(), "manualSteps": j.manual_steps }),
        )
    }

    /// `configguard/findings`: all findings per folder (value-free).
    pub async fn findings(&self, _params: Option<Value>) -> Result<Vec<FolderFindings>> {
        let st = self.state.read().await;
        Ok(st
            .folders
            .iter()
            .map(|(p, f)| FolderFindings {
                folder: p.display().to_string(),
                findings: f
                    .report
                    .as_ref()
                    .map(|r| r.findings.clone())
                    .unwrap_or_default(),
            })
            .collect())
    }

    /// `configguard/contracts`: credential contracts per folder (value-free).
    pub async fn contracts(&self, _params: Option<Value>) -> Result<Vec<Value>> {
        let st = self.state.read().await;
        Ok(st
            .folders
            .iter()
            .map(|(p, f)| json!({ "folder": p.display().to_string(), "contracts": f.contracts }))
            .collect())
    }
}

/// Server → client notification after a folder was re-analyzed.
#[derive(Debug, Serialize, Deserialize)]
pub struct FindingsChangedParams {
    pub folder: String,
}

#[derive(Debug)]
pub enum FindingsChanged {}

impl tower_lsp_server::ls_types::notification::Notification for FindingsChanged {
    type Params = FindingsChangedParams;
    const METHOD: &'static str = "configguard/findingsChanged";
}

impl LanguageServer for Backend {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        let settings: Settings = params
            .initialization_options
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let mut st = self.state.write().await;
        st.settings = settings;
        for wf in params.workspace_folders.unwrap_or_default() {
            if let Some(p) = uri_path(&wf.uri) {
                st.folders.insert(p, FolderState::default());
            }
        }
        Ok(InitializeResult {
            server_info: Some(ServerInfo {
                name: "configguard".into(),
                version: Some(env!("CARGO_PKG_VERSION").into()),
            }),
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Options(
                    TextDocumentSyncOptions {
                        open_close: Some(true),
                        change: Some(TextDocumentSyncKind::FULL),
                        save: Some(TextDocumentSyncSaveOptions::Supported(true)),
                        ..Default::default()
                    },
                )),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                code_action_provider: Some(CodeActionProviderCapability::Options(
                    CodeActionOptions {
                        code_action_kinds: Some(vec![CodeActionKind::QUICKFIX]),
                        ..Default::default()
                    },
                )),
                execute_command_provider: Some(ExecuteCommandOptions {
                    commands: vec![
                        CMD_EXPLAIN.into(),
                        CMD_PREVIEW_FIX.into(),
                        CMD_APPLY_FIX.into(),
                        CMD_RESCAN.into(),
                    ],
                    ..Default::default()
                }),
                workspace: Some(WorkspaceServerCapabilities {
                    workspace_folders: Some(WorkspaceFoldersServerCapabilities {
                        supported: Some(true),
                        change_notifications: Some(OneOf::Left(true)),
                    }),
                    file_operations: None,
                }),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        let folders: Vec<PathBuf> = self.state.read().await.folders.keys().cloned().collect();
        for f in folders {
            self.schedule(f);
        }
    }

    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }

    async fn did_change_workspace_folders(&self, params: DidChangeWorkspaceFoldersParams) {
        let mut added = vec![];
        {
            let mut st = self.state.write().await;
            for r in params.event.removed {
                if let Some(p) = uri_path(&r.uri)
                    && let Some(fs) = st.folders.remove(&p)
                {
                    for uri in fs.published {
                        self.client.publish_diagnostics(uri, vec![], None).await;
                    }
                }
            }
            for a in params.event.added {
                if let Some(p) = uri_path(&a.uri) {
                    st.folders.insert(p.clone(), FolderState::default());
                    added.push(p);
                }
            }
        }
        for p in added {
            self.schedule(p);
        }
    }

    async fn did_change_configuration(&self, params: DidChangeConfigurationParams) {
        let v = params
            .settings
            .get("configguard")
            .cloned()
            .unwrap_or(params.settings);
        if let Ok(s) = serde_json::from_value::<Settings>(v) {
            self.state.write().await.settings = s;
            let folders: Vec<PathBuf> = self.state.read().await.folders.keys().cloned().collect();
            for f in folders {
                self.schedule(f);
            }
        }
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        if let Some(p) = uri_path(&params.text_document.uri) {
            self.state
                .write()
                .await
                .open
                .insert(p.clone(), params.text_document.text);
            if let Some(f) = self.folder_for(&p).await {
                self.schedule(f);
            }
        }
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        if let (Some(p), Some(change)) = (
            uri_path(&params.text_document.uri),
            params.content_changes.into_iter().last(),
        ) {
            self.state.write().await.open.insert(p.clone(), change.text);
            if let Some(f) = self.folder_for(&p).await {
                self.schedule(f);
            }
        }
    }

    async fn did_save(&self, params: DidSaveTextDocumentParams) {
        if let Some(p) = uri_path(&params.text_document.uri)
            && let Some(f) = self.folder_for(&p).await
        {
            self.schedule(f);
        }
    }

    async fn did_close(&self, params: DidCloseTextDocumentParams) {
        if let Some(p) = uri_path(&params.text_document.uri) {
            self.state.write().await.open.remove(&p);
            if let Some(f) = self.folder_for(&p).await {
                self.schedule(f);
            }
        }
    }

    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = params.text_document_position_params.text_document.uri;
        let pos = params.text_document_position_params.position;
        let Some(path) = uri_path(&uri) else {
            return Ok(None);
        };
        let Some(folder) = self.folder_for(&path).await else {
            return Ok(None);
        };
        let st = self.state.read().await;
        let Some(fs) = st.folders.get(&folder) else {
            return Ok(None);
        };
        let rel = path
            .strip_prefix(&folder)
            .map(|r| {
                r.components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_default();
        let Some(text) = fs.texts.get(&rel) else {
            return Ok(None);
        };
        let off = convert::offset(text, pos);
        let hits: Vec<&Finding> = fs
            .report
            .as_ref()
            .map(|r| {
                r.findings
                    .iter()
                    .filter(|f| {
                        f.span.file == rel
                            && f.span.byte_range.start <= off
                            && off <= f.span.byte_range.end.max(f.span.byte_range.start + 1)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if hits.is_empty() {
            return Ok(None);
        }
        let md = hits
            .iter()
            .map(|f| Self::explain_markdown(f))
            .collect::<Vec<_>>()
            .join("\n---\n");
        Ok(Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value: self.redactor.redact_report(&md),
            }),
            range: Some(convert::range(text, hits[0])),
        }))
    }

    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let Some(path) = uri_path(&params.text_document.uri) else {
            return Ok(None);
        };
        let Some(folder) = self.folder_for(&path).await else {
            return Ok(None);
        };
        let trusted = self.state.read().await.settings.trusted;
        let folder_s = folder.display().to_string();
        let mut actions = vec![];
        for d in &params.context.diagnostics {
            if d.source.as_deref() != Some("configguard") {
                continue;
            }
            let Some(id) = d
                .data
                .as_ref()
                .and_then(|v| v["finding"].as_str())
                .map(str::to_string)
            else {
                continue;
            };
            let Some((f, _)) = self.finding(&folder, &id).await else {
                continue;
            };
            if trusted
                && f.remediation != RemediationEligibility::NotApplicable
                && f.remediation != RemediationEligibility::ManualReview
            {
                actions.push(CodeActionOrCommand::CodeAction(CodeAction {
                    title: format!("ConfigGuard: fix `{}` (preview changes)…", f.subject),
                    kind: Some(CodeActionKind::QUICKFIX),
                    diagnostics: Some(vec![d.clone()]),
                    command: Some(Command {
                        title: "Preview fix".into(),
                        command: CMD_PREVIEW_FIX.into(),
                        arguments: Some(vec![json!(folder_s), json!([id.clone()])]),
                    }),
                    is_preferred: Some(true),
                    ..Default::default()
                }));
            }
            actions.push(CodeActionOrCommand::CodeAction(CodeAction {
                title: format!("ConfigGuard: explain {}", f.rule_id),
                kind: Some(CodeActionKind::QUICKFIX),
                diagnostics: Some(vec![d.clone()]),
                command: Some(Command {
                    title: "Explain".into(),
                    command: CMD_EXPLAIN.into(),
                    arguments: Some(vec![json!(folder_s), json!(id)]),
                }),
                ..Default::default()
            }));
        }
        Ok(Some(actions))
    }

    async fn execute_command(&self, params: ExecuteCommandParams) -> Result<Option<LSPAny>> {
        let args = params.arguments;
        let folder = args.first().and_then(Value::as_str).map(PathBuf::from);
        match params.command.as_str() {
            CMD_EXPLAIN => {
                let (Some(folder), Some(id)) = (folder, args.get(1).and_then(Value::as_str)) else {
                    return Err(rpc_err("expected [folder, findingId]"));
                };
                let Some((f, _)) = self.finding(&folder, id).await else {
                    return Err(rpc_err("unknown finding"));
                };
                Ok(Some(json!(
                    self.redactor.redact_report(&Self::explain_markdown(&f))
                )))
            }
            CMD_PREVIEW_FIX => {
                let Some(folder) = folder else {
                    return Err(rpc_err("expected [folder, findingIds?]"));
                };
                let ids: Option<Vec<String>> = args
                    .get(1)
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                let r = self.preview(folder, ids).await?;
                Ok(Some(serde_json::to_value(r).unwrap_or_default()))
            }
            CMD_APPLY_FIX => {
                let (Some(folder), Some(plan)) = (folder, args.get(1).and_then(Value::as_str))
                else {
                    return Err(rpc_err("expected [folder, planId]"));
                };
                self.apply_plan(folder, plan.to_string()).await.map(Some)
            }
            CMD_RESCAN => {
                let folders: Vec<PathBuf> = match folder {
                    Some(f) => vec![f],
                    None => self.state.read().await.folders.keys().cloned().collect(),
                };
                for f in folders {
                    self.schedule(f);
                }
                Ok(None)
            }
            other => Err(rpc_err(format!("unknown command {other}"))),
        }
    }
}
