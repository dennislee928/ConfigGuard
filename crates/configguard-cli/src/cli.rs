use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// ConfigGuard — dynamic configuration security intelligence.
///
/// Discover, understand, remediate and verify credentials in container,
/// application and CI/CD configuration. Local-first: nothing leaves your
/// machine unless you explicitly enable it.
#[derive(Debug, Parser)]
#[command(
    name = "configguard",
    version,
    propagate_version = true,
    arg_required_else_help = false
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOpts,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IntelligenceMode {
    /// Never contact registries; analyze local evidence only.
    Off,
    /// Progressively fetch image metadata when needed.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable terminal output.
    Terminal,
    /// Machine-readable JSON (schemas/finding.schema.json).
    Json,
    /// SARIF 2.1.0 for code scanning.
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    Info,
    Low,
    Medium,
    High,
    Critical,
    /// Never fail on findings.
    Never,
}

#[derive(Debug, Args)]
pub struct GlobalOpts {
    /// Do not access the network or download images (overrides other network options).
    #[arg(long, global = true, env = "CONFIGGUARD_OFFLINE", value_parser = clap::builder::FalseyValueParser::new())]
    pub offline: bool,

    /// Image intelligence mode.
    #[arg(long, global = true, value_enum, default_value_t = IntelligenceMode::Off)]
    pub intelligence: IntelligenceMode,

    /// Deep analysis: image layers and source code (slower, downloads layers).
    #[arg(long, global = true)]
    pub deep: bool,

    /// Allow dynamic verification inside an isolated sandbox.
    #[arg(long, global = true)]
    pub sandbox: bool,

    /// Do not modify the workspace or remote state.
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Only apply operations backed by verified evidence and allowed by policy.
    #[arg(long, global = true)]
    pub verified_only: bool,

    /// CI mode: never prompt, never reveal plaintext. Implied when CI=true or stdout is not a TTY.
    #[arg(long, global = true)]
    pub non_interactive: bool,

    /// Exit with code 1 if any finding is at or above this severity.
    #[arg(long, global = true, value_enum, default_value_t = FailOn::High)]
    pub fail_on: FailOn,

    /// Output format.
    #[arg(long, short = 'f', global = true, value_enum)]
    pub format: Option<OutputFormat>,

    /// Write the report to a file instead of stdout.
    #[arg(long, short = 'o', global = true)]
    pub output: Option<PathBuf>,

    /// Disable colors.
    #[arg(long, global = true, env = "NO_COLOR", value_parser = clap::builder::FalseyValueParser::new())]
    pub no_color: bool,

    /// Increase log verbosity (-v, -vv, -vvv). Logs go to stderr and are redacted.
    #[arg(long, short = 'v', global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a project for secret and credential issues.
    Scan(ScanArgs),
    /// Generate a security report (same engine as scan, report-oriented defaults).
    Report(ScanArgs),
    /// Explain a finding and its evidence chain.
    Explain {
        /// Finding id (e.g. CG-CRED-002-1a2b3c4d) or rule id (e.g. CG-CRED-002).
        id: String,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Show the secret dependency graph.
    Graph {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output as Graphviz DOT.
        #[arg(long)]
        dot: bool,
        /// Show which services and build stages are affected by changing this variable.
        #[arg(long, value_name = "VARIABLE")]
        impact: Option<String>,
    },
    /// Image intelligence.
    #[command(subcommand)]
    Image(ImageCommand),
    /// Create a remediation plan (no remote writes).
    Plan(PlanArgs),
    /// Preview a plan's changes as a redacted diff.
    Diff {
        /// Workspace root.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Plan file (default: <path>/.configguard/plan.json).
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Apply an approved remediation plan.
    Apply {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Approve without prompting (still subject to integrity checks and revalidation).
        #[arg(long)]
        yes: bool,
    },
    /// Verify remediation.
    Verify {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = VerifyLevel::Static)]
        level: VerifyLevel,
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Interactive end-to-end remediation: scan → plan → diff → approve → apply → verify.
    Fix {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Step through each finding interactively.
        #[arg(long, short = 'i')]
        interactive: bool,
        /// Apply without prompting (non-interactive mode).
        #[arg(long)]
        yes: bool,
    },
    /// Manage CI/CD and local secret stores.
    #[command(subcommand)]
    Secrets(SecretsCommand),
    /// Rotate an existing credential (high risk; requires separate approval).
    Rotate {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Roll back reversible operations of a transaction.
    Rollback {
        transaction: String,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Inspect remediation transactions.
    #[command(subcommand)]
    Transaction(TransactionCommand),
    /// Check local dependencies (docker, git, gh, glab).
    Doctor,
    /// Interactive findings browser (TUI).
    Ui {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Start the language server on stdio.
    Lsp {
        /// Use stdio transport (the default and only transport; accepted for client compatibility).
        #[arg(long)]
        stdio: bool,
    },
}

#[derive(Debug, Args, Clone)]
pub struct ScanArgs {
    /// Directory or file to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Glob patterns to exclude (in addition to .gitignore and .configguardignore).
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Include files ignored by .gitignore.
    #[arg(long)]
    pub no_ignore: bool,
}

#[derive(Debug, Args)]
pub struct PlanArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Only plan for these finding ids.
    #[arg(long = "finding")]
    pub findings: Vec<String>,
    /// Secret provisioning target.
    #[arg(long, value_enum, default_value_t = PlanTarget::Local)]
    pub target: PlanTarget,
    /// Remote repository (owner/name) for github/gitlab targets.
    #[arg(long)]
    pub repo: Option<String>,
    /// CI environment name.
    #[arg(long)]
    pub environment: Option<String>,
    /// Where to write the plan.
    /// Where to write the plan (relative paths are inside the workspace).
    #[arg(long, default_value = ".configguard/plan.json")]
    pub out: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PlanTarget {
    Local,
    Github,
    Gitlab,
    Keychain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerifyLevel {
    Static,
    Build,
    Runtime,
    Ci,
}

#[derive(Debug, Subcommand)]
pub enum ImageCommand {
    /// Dynamically analyze an image's credential behaviour.
    Analyze {
        /// Image reference (e.g. docker.io/library/redis:7, a local image) or a build-context directory.
        image: String,
        /// Allow registries on private/loopback addresses.
        #[arg(long)]
        allow_private_registry: bool,
    },
    /// Print the inferred credential contract (JSON).
    Contract {
        image: String,
        #[arg(long)]
        allow_private_registry: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SecretsCommand {
    /// Provision secrets from an applied plan to GitHub/GitLab/keychain.
    Sync {
        /// Workspace root.
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Destination (default: the plan's target).
        #[arg(long, value_enum)]
        provider: Option<PlanTarget>,
        /// owner/repo (GitHub) or group/project (GitLab); default: the plan's target.
        #[arg(long)]
        repo: Option<String>,
        /// CI environment; default: the plan's target.
        #[arg(long)]
        environment: Option<String>,
        /// Replace secrets that already exist at the destination.
        #[arg(long)]
        overwrite: bool,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Reveal a generated secret's plaintext (interactive TTY only, time-limited).
    Reveal {
        /// Secret name (e.g. DB_PASSWORD).
        name: String,
        /// Workspace root.
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Seconds before the terminal output is cleared.
        #[arg(long, default_value_t = 20)]
        timeout: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum TransactionCommand {
    /// Show the status of a transaction.
    Status {
        id: String,
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// List transactions.
    List {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}
