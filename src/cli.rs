use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    Terminal,
    Json,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOnArg {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Parser)]
#[command(
    name = "gcpguard",
    version = concat!(env!("CARGO_PKG_VERSION"), " (built ", env!("GCPGUARD_BUILD_TIME"), ")"),
    about = "Fast, zero-dependency, 100% read-only GCP and optional Google Workspace security posture auditor"
)]
pub struct Cli {
    /// Audit a single GCP project (auto-detected from active gcloud config if omitted)
    #[arg(long, conflicts_with_all = ["folder", "org", "all"])]
    pub project: Option<String>,

    /// Audit all projects under a GCP folder ID
    #[arg(long, conflicts_with_all = ["project", "org", "all"])]
    pub folder: Option<String>,

    /// Audit all projects under a GCP organization ID
    #[arg(long, conflicts_with_all = ["project", "folder", "all"])]
    pub org: Option<String>,

    /// Auto-discover and audit all accessible GCP organizations and active projects
    #[arg(long, default_value_t = false, conflicts_with_all = ["project", "folder", "org"])]
    pub all: bool,

    /// Check profile: quick (<30s top-10 checks) or full (all 36 GCP checks)
    #[arg(long, value_enum, default_value_t = ProfileArg::Quick)]
    pub profile: ProfileArg,

    /// Optional JSON or CSV IOC feed (local path or HTTP(S) URL)
    #[arg(long)]
    pub ioc_feed: Option<String>,

    /// Include optional Google Workspace / Cloud Identity checks (OFF by default)
    #[arg(long, default_value_t = false)]
    pub workspace: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = FormatArg::Terminal)]
    pub format: FormatArg,

    /// Write output to file instead of stdout
    #[arg(long)]
    pub output: Option<String>,

    /// Exit with non-zero status if any FAIL finding meets or exceeds this severity
    #[arg(long, value_enum)]
    pub fail_on: Option<FailOnArg>,

    /// Maximum concurrent API requests
    #[arg(long, default_value_t = 16)]
    pub concurrency: usize,

    /// Per-request HTTP timeout in seconds
    #[arg(long, default_value_t = 15)]
    pub timeout_secs: u64,

    /// Comma-separated check IDs to skip (e.g. GCP-07,GCP-15)
    #[arg(long, value_delimiter = ',')]
    pub skip_checks: Vec<String>,

    /// Comma-separated check IDs to run exclusively (e.g. GCP-01,GCP-03)
    #[arg(long, value_delimiter = ',')]
    pub only_checks: Vec<String>,

    /// List all available GCP and Workspace checks and exit
    #[arg(long, default_value_t = false)]
    pub list_checks: bool,

    /// Suppress stderr progress output
    #[arg(short, long, default_value_t = false)]
    pub quiet: bool,

    /// Disable ANSI color output
    #[arg(long, default_value_t = false)]
    pub no_color: bool,

    /// Show all findings in terminal output without per-check truncation
    #[arg(long, default_value_t = false)]
    pub all_findings: bool,

    /// Baseline lookback window in days for behavioral drift checks (GCP-17, GWS-06)
    #[arg(long, default_value_t = 30)]
    pub baseline_days: u32,

    /// Recent lookback window in days for behavioral drift checks (GCP-17, GWS-06)
    #[arg(long, default_value_t = 7)]
    pub recent_days: u32,

    /// Save sanitized posture snapshot (defaults to ~/.gcpguard/baseline-<scope>.json)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub save_baseline: Option<String>,

    /// Diff current posture against a saved baseline snapshot
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub diff_baseline: Option<String>,

    /// Agent preset: forces JSON output, quiet stderr, no color, and structured JSON errors
    #[arg(long, default_value_t = false)]
    pub agent: bool,

    /// Output machine-readable JSON capabilities manifest and exit 0
    #[arg(long, default_value_t = false)]
    pub describe: bool,

    /// Run as a zero-dependency JSON-RPC 2.0 MCP stdio server
    #[arg(long, default_value_t = false)]
    pub mcp: bool,

    /// Omit PASS and SKIPPED checks from output (reduces context size for agents)
    #[arg(long, default_value_t = false)]
    pub only_failed: bool,

    /// Minimum finding severity to include in output
    #[arg(long, value_enum)]
    pub min_severity: Option<FailOnArg>,

    /// Maximum total findings to include in output
    #[arg(long)]
    pub max_findings: Option<usize>,

    /// Capture and seal a Tripwire integrity snapshot of all GCP resources & IAM
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub tripwire_init: Option<String>,

    /// Verify live GCP state against a saved Tripwire snapshot and report all changes
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub tripwire_check: Option<String>,

    /// Diff against a saved Tripwire snapshot, display changes, and update the snapshot
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub tripwire_update: Option<String>,

    /// Optional JSON suppression file for accepted risks (supports check_id, resource, reason, expires)
    #[arg(long)]
    pub ignore_file: Option<String>,

    /// Comma-separated additional trusted corporate domains for GCP-04
    #[arg(long, value_delimiter = ',')]
    pub trusted_domains: Vec<String>,

    /// Comma-separated additional trusted container registry prefixes for GCP-14
    #[arg(long, value_delimiter = ',')]
    pub trusted_registries: Vec<String>,
}
