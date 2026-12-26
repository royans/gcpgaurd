use clap::Parser;
use gcpguard::auth::{detect_gcloud_project, ThreeTierAuth, TokenProvider};
use gcpguard::baseline::resolve_baseline_path;
use gcpguard::checks::{gcp_checks, run_audit, workspace_checks};
use gcpguard::cli::{Cli, FailOnArg, FormatArg, ProfileArg};
use gcpguard::client::{ApiEndpoints, GcpClient};
use gcpguard::context::AuditContext;
use gcpguard::ioc::IocFeed;
use gcpguard::mcp::{capabilities_manifest, run_stdio_server};
use gcpguard::model::{Profile, Scope, Severity};
use gcpguard::output::{render_report, should_fail};
use gcpguard::tripwire::{
    capture_tripwire_snapshot, diff_tripwire, load_tripwire_snapshot, render_tripwire_markdown,
    render_tripwire_terminal, resolve_tripwire_path, save_tripwire_snapshot,
};
use serde_json::json;
use std::io::IsTerminal;
use std::sync::Arc;

fn exit_with_error(agent_mode: bool, code: &str, message: &str, hint: &str) -> ! {
    if agent_mode {
        println!(
            "{}",
            json!({
                "ok": false,
                "error_code": code,
                "message": message,
                "hint": hint,
            })
        );
    } else {
        eprintln!("Error: {message}");
    }
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    if cli.describe {
        println!(
            "{}",
            serde_json::to_string_pretty(&capabilities_manifest()).unwrap_or_default()
        );
        return;
    }

    if cli.mcp {
        if let Err(e) = run_stdio_server().await {
            eprintln!("MCP server error: {e}");
            std::process::exit(2);
        }
        return;
    }

    if cli.list_checks {
        println!("GCP Checks:");
        for c in gcp_checks() {
            let prof = if c.is_quick() { "quick" } else { "full" };
            println!("  {:<7} [{:<5}] {}", c.id(), prof, c.name());
        }
        println!("\nWorkspace Checks (--workspace):");
        for c in workspace_checks() {
            println!("  {:<7} [gws  ] {}", c.id(), c.name());
        }
        return;
    }

    let agent_mode = cli.agent;
    let quiet = cli.quiet || agent_mode;
    let format = if agent_mode {
        FormatArg::Json
    } else {
        cli.format
    };

    let auth: Arc<dyn TokenProvider> = Arc::new(ThreeTierAuth::new());
    if let Err(e) = auth.get_token().await {
        exit_with_error(
            agent_mode,
            "NOT_AUTHENTICATED",
            &e.to_string(),
            "Run: gcloud auth login",
        );
    }

    let scope = if cli.all {
        Scope::All
    } else if let Some(p) = cli.project {
        Scope::Project(p)
    } else if let Some(f) = cli.folder {
        Scope::Folder(f)
    } else if let Some(o) = cli.org {
        Scope::Org(o)
    } else if let Some(p) = detect_gcloud_project().await {
        Scope::Project(p)
    } else {
        if !quiet {
            eprintln!(
                "gcpguard: no default gcloud project set; auto-discovering all accessible projects/orgs..."
            );
        }
        Scope::All
    };

    let user_project = match &scope {
        Scope::Project(p) => Some(p.clone()),
        _ => detect_gcloud_project().await,
    };

    let client = match GcpClient::new(
        auth,
        cli.concurrency,
        cli.timeout_secs,
        ApiEndpoints::default(),
    ) {
        Ok(c) => c.with_user_project(user_project),
        Err(e) => exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), ""),
    };

    let ioc_feed = match cli.ioc_feed.as_deref() {
        Some(src) => match IocFeed::load(src).await {
            Ok(f) => Some(f),
            Err(e) => exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), ""),
        },
        None => None,
    };

    let profile = match cli.profile {
        ProfileArg::Quick => Profile::Quick,
        ProfileArg::Full => Profile::Full,
    };

    let save_baseline = resolve_baseline_path(cli.save_baseline.as_deref(), &scope);
    let diff_baseline = resolve_baseline_path(cli.diff_baseline.as_deref(), &scope);

    if !quiet {
        eprintln!("gcpguard: resolving projects for {scope}...");
    }

    let ctx = AuditContext::new(
        client,
        scope,
        profile,
        cli.baseline_days,
        cli.recent_days,
        ioc_feed,
        save_baseline,
        diff_baseline,
    )
    .await
    .with_trusted_domains(cli.trusted_domains)
    .with_trusted_registries(cli.trusted_registries);

    if ctx.projects.is_empty() {
        exit_with_error(
            agent_mode,
            "ZERO_PROJECTS",
            &format!("0 projects discovered in {}.", ctx.scope),
            "Ensure you have roles/cloudasset.viewer or roles/resourcemanager.projectViewer.",
        );
    }

    let use_color = !cli.no_color
        && !agent_mode
        && std::env::var_os("NO_COLOR").is_none()
        && cli.output.is_none()
        && std::io::stdout().is_terminal();

    // Tripwire integrity snapshot modes (--tripwire-init / --tripwire-check / --tripwire-update)
    if let Some(init_arg) = cli.tripwire_init.as_deref() {
        let path = resolve_tripwire_path(Some(init_arg), &ctx.scope).unwrap();
        let snap = capture_tripwire_snapshot(&ctx.client, &ctx.scope, &ctx.projects).await;
        if let Err(e) = save_tripwire_snapshot(&path, &snap).await {
            exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), "");
        }
        if agent_mode || format == FormatArg::Json {
            println!(
                "{}",
                json!({
                    "ok": true,
                    "action": "tripwire_init",
                    "path": path.display().to_string(),
                    "entry_count": snap.entry_count,
                    "snapshot_sha256": snap.snapshot_sha256,
                })
            );
        } else {
            println!(
                "Tripwire snapshot sealed: {} ({} entries, sha256: {})",
                path.display(),
                snap.entry_count,
                snap.snapshot_sha256
            );
        }
        return;
    }

    if let Some(check_arg) = cli
        .tripwire_check
        .as_deref()
        .or(cli.tripwire_update.as_deref())
    {
        let is_update = cli.tripwire_update.is_some();
        let path = resolve_tripwire_path(Some(check_arg), &ctx.scope).unwrap();
        let (baseline, tamper_warn) = match load_tripwire_snapshot(&path).await {
            Ok(res) => res,
            Err(e) => exit_with_error(
                agent_mode,
                "RUNTIME_ERROR",
                &format!("Failed to load Tripwire snapshot {}: {e}", path.display()),
                "Run `gcpguard --tripwire-init` first to create a baseline snapshot.",
            ),
        };
        let current = capture_tripwire_snapshot(&ctx.client, &ctx.scope, &ctx.projects).await;
        let diff = diff_tripwire(&baseline, &current, tamper_warn);

        let rendered = match format {
            FormatArg::Json | FormatArg::Sarif => {
                serde_json::to_string_pretty(&diff).unwrap_or_default()
            }
            FormatArg::Markdown => render_tripwire_markdown(&diff),
            FormatArg::Terminal => render_tripwire_terminal(&diff, use_color),
        };
        if let Some(out_path) = cli.output {
            if let Err(e) = tokio::fs::write(&out_path, &rendered).await {
                exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), "");
            }
        } else {
            print!("{rendered}");
        }

        if is_update {
            if let Err(e) = save_tripwire_snapshot(&path, &current).await {
                exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), "");
            }
            if !quiet {
                eprintln!(
                    "Tripwire snapshot updated: {} ({} entries, sha256: {})",
                    path.display(),
                    current.entry_count,
                    current.snapshot_sha256
                );
            }
        } else if diff.has_changes && cli.fail_on.is_some() {
            std::process::exit(1);
        }
        return;
    }

    let mut report = run_audit(
        &ctx,
        cli.workspace,
        &cli.skip_checks,
        &cli.only_checks,
        quiet,
    )
    .await;

    if let Some(ignore_path) = cli.ignore_file {
        match gcpguard::ignore::IgnoreList::load(std::path::Path::new(&ignore_path)) {
            Ok(ignore_list) => report.apply_ignore_list(&ignore_list),
            Err(e) => exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), ""),
        }
    }

    let min_sev = cli.min_severity.map(|s| match s {
        FailOnArg::Critical => Severity::Critical,
        FailOnArg::High => Severity::High,
        FailOnArg::Medium => Severity::Medium,
    });
    report.apply_filters(cli.only_failed, min_sev, cli.max_findings);

    let rendered = match render_report(&report, format, use_color, cli.all_findings) {
        Ok(r) => r,
        Err(e) => exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), ""),
    };

    if let Some(path) = cli.output {
        if let Err(e) = tokio::fs::write(&path, &rendered).await {
            exit_with_error(agent_mode, "RUNTIME_ERROR", &e.to_string(), "");
        }
        if !quiet {
            eprintln!(
                "Report written to {path} ({} checks: {} PASS, {} WARN, {} FAIL, {} SKIPPED in {:.2}s)",
                report.summary.total_checks,
                report.summary.passed,
                report.summary.warned,
                report.summary.failed,
                report.summary.skipped,
                report.duration_ms as f64 / 1000.0
            );
        }
    } else {
        print!("{rendered}");
    }

    if should_fail(&report, cli.fail_on) {
        std::process::exit(1);
    }
}
