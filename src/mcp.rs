use crate::auth::{detect_gcloud_project, ThreeTierAuth, TokenProvider};
use crate::baseline::resolve_baseline_path;
use crate::checks::{gcp_checks, run_audit, workspace_checks};
use crate::client::{ApiEndpoints, GcpClient};
use crate::context::AuditContext;
use crate::ioc::IocFeed;
use crate::model::{Profile, Scope, Severity};
use crate::tripwire::{
    capture_tripwire_snapshot, diff_tripwire, load_tripwire_snapshot, resolve_tripwire_path,
    save_tripwire_snapshot,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub fn capabilities_manifest() -> Value {
    let gcp: Vec<Value> = gcp_checks()
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id(),
                "name": c.name(),
                "category": c.category(),
                "profile": if c.is_quick() { "quick" } else { "full" },
                "blast_radius": c.blast_radius().to_string(),
            })
        })
        .collect();
    let workspace: Vec<Value> = workspace_checks()
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id(),
                "name": c.name(),
                "category": c.category(),
                "profile": "workspace",
                "blast_radius": c.blast_radius().to_string(),
            })
        })
        .collect();

    json!({
        "tool": "gcpguard",
        "version": env!("CARGO_PKG_VERSION"),
        "build_time": env!("GCPGUARD_BUILD_TIME"),
        "read_only": true,
        "zero_env_var": true,
        "exit_codes": {
            "0": "Audit completed (below --fail-on threshold)",
            "1": "Findings met or exceeded --fail-on threshold",
            "2": "Authentication, scope, 0-projects, or runtime error"
        },
        "agent_flags": ["--agent", "--describe", "--mcp", "--format json", "--only-checks", "--fail-on"],
        "gcp_checks": gcp,
        "workspace_checks": workspace,
    })
}

pub async fn run_stdio_server() -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_mcp_message(trimmed).await {
            let out = serde_json::to_string(&resp)? + "\n";
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

pub async fn handle_mcp_message(raw: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    // Notifications have no id and expect no response
    id.as_ref()?;
    let id = id.unwrap();

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "gcpguard",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "gcpguard_list_checks",
                        "description": "List all 30 GCP and 6 Google Workspace security posture checks (no auth required).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "gcpguard_capabilities",
                        "description": "Return gcpguard's machine-readable capabilities manifest, exit codes, and check metadata (no auth required).",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "gcpguard_audit",
                        "description": "Run a 100% read-only GCP (and optional Workspace) security posture audit and return structured JSON findings.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "project": { "type": "string", "description": "GCP project ID (auto-detected from gcloud if omitted)" },
                                "folder": { "type": "string", "description": "GCP folder ID" },
                                "org": { "type": "string", "description": "GCP organization ID" },
                                "all": { "type": "boolean", "default": false, "description": "Auto-discover all accessible orgs and active projects" },
                                "profile": { "type": "string", "enum": ["quick", "full"], "default": "quick" },
                                "workspace": { "type": "boolean", "default": false },
                                "only_checks": { "type": "array", "items": { "type": "string" } },
                                "skip_checks": { "type": "array", "items": { "type": "string" } },
                                "ioc_feed": { "type": "string", "description": "Local path or HTTPS URL to JSON/CSV IOC feed" },
                                "baseline_days": { "type": "integer", "default": 30 },
                                "recent_days": { "type": "integer", "default": 7 },
                                "only_failed": { "type": "boolean", "default": false },
                                "min_severity": { "type": "string", "enum": ["critical", "high", "medium"] },
                                "max_findings": { "type": "integer" },
                                "save_baseline": { "type": "string", "description": "Optional path (or empty string for default ~/.gcpguard/baseline-<scope>.json)" },
                                "diff_baseline": { "type": "string", "description": "Optional path (or empty string for default)" }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "gcpguard_tripwire_init",
                        "description": "Capture and seal a Tripwire integrity snapshot of all GCP resources and IAM bindings.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "project": { "type": "string" },
                                "folder": { "type": "string" },
                                "org": { "type": "string" },
                                "path": { "type": "string", "description": "Optional snapshot path" }
                            },
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "gcpguard_tripwire_check",
                        "description": "Compare live GCP state against a saved Tripwire snapshot and return all Added, Removed, and Modified items.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "project": { "type": "string" },
                                "folder": { "type": "string" },
                                "org": { "type": "string" },
                                "path": { "type": "string", "description": "Optional snapshot path" }
                            },
                            "additionalProperties": false
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let result = match name {
                "gcpguard_list_checks" | "gcpguard_capabilities" => {
                    let text =
                        serde_json::to_string_pretty(&capabilities_manifest()).unwrap_or_default();
                    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
                }
                "gcpguard_audit" => match execute_mcp_audit(&args).await {
                    Ok(report_json) => {
                        json!({ "content": [{ "type": "text", "text": report_json }], "isError": false })
                    }
                    Err(e) => {
                        json!({ "content": [{ "type": "text", "text": format!("Error: {e}") }], "isError": true })
                    }
                },
                "gcpguard_tripwire_init" => match execute_mcp_tripwire(&args, true).await {
                    Ok(out) => {
                        json!({ "content": [{ "type": "text", "text": out }], "isError": false })
                    }
                    Err(e) => {
                        json!({ "content": [{ "type": "text", "text": format!("Error: {e}") }], "isError": true })
                    }
                },
                "gcpguard_tripwire_check" => match execute_mcp_tripwire(&args, false).await {
                    Ok(out) => {
                        json!({ "content": [{ "type": "text", "text": out }], "isError": false })
                    }
                    Err(e) => {
                        json!({ "content": [{ "type": "text", "text": format!("Error: {e}") }], "isError": true })
                    }
                },
                _ => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("Unknown tool: {name}") }
                    }));
                }
            };

            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

async fn execute_mcp_audit(args: &Value) -> anyhow::Result<String> {
    let auth: Arc<dyn TokenProvider> = Arc::new(ThreeTierAuth::new());
    auth.get_token().await?;

    let scope = if args.get("all").and_then(|v| v.as_bool()).unwrap_or(false) {
        Scope::All
    } else if let Some(p) = args.get("project").and_then(|v| v.as_str()) {
        Scope::Project(p.to_string())
    } else if let Some(f) = args.get("folder").and_then(|v| v.as_str()) {
        Scope::Folder(f.to_string())
    } else if let Some(o) = args.get("org").and_then(|v| v.as_str()) {
        Scope::Org(o.to_string())
    } else if let Some(p) = detect_gcloud_project().await {
        Scope::Project(p)
    } else {
        Scope::All
    };

    let user_project = match &scope {
        Scope::Project(p) => Some(p.clone()),
        _ => detect_gcloud_project().await,
    };

    let client =
        GcpClient::new(auth, 16, 15, ApiEndpoints::default())?.with_user_project(user_project);

    let profile = match args.get("profile").and_then(|v| v.as_str()) {
        Some("full") => Profile::Full,
        _ => Profile::Quick,
    };
    let workspace = args
        .get("workspace")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let baseline_days = args
        .get("baseline_days")
        .and_then(|v| v.as_u64())
        .unwrap_or(30) as u32;
    let recent_days = args
        .get("recent_days")
        .and_then(|v| v.as_u64())
        .unwrap_or(7) as u32;

    let only_checks: Vec<String> = args
        .get("only_checks")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let skip_checks: Vec<String> = args
        .get("skip_checks")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let ioc_feed = match args.get("ioc_feed").and_then(|v| v.as_str()) {
        Some(src) => Some(IocFeed::load(src).await?),
        None => None,
    };

    let save_baseline =
        resolve_baseline_path(args.get("save_baseline").and_then(|v| v.as_str()), &scope);
    let diff_baseline =
        resolve_baseline_path(args.get("diff_baseline").and_then(|v| v.as_str()), &scope);

    let ctx = AuditContext::new(
        client,
        scope,
        profile,
        baseline_days,
        recent_days,
        ioc_feed,
        save_baseline,
        diff_baseline,
    )
    .await;

    if ctx.projects.is_empty() {
        anyhow::bail!("0 projects discovered in {}", ctx.scope);
    }

    let mut report = run_audit(&ctx, workspace, &skip_checks, &only_checks, true).await;
    let only_failed = args
        .get("only_failed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let min_sev = match args.get("min_severity").and_then(|v| v.as_str()) {
        Some("critical") => Some(Severity::Critical),
        Some("high") => Some(Severity::High),
        Some("medium") => Some(Severity::Medium),
        _ => None,
    };
    let max_findings = args
        .get("max_findings")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);
    report.apply_filters(only_failed, min_sev, max_findings);

    Ok(serde_json::to_string_pretty(&report)?)
}

async fn execute_mcp_tripwire(args: &Value, is_init: bool) -> anyhow::Result<String> {
    let auth: Arc<dyn TokenProvider> = Arc::new(ThreeTierAuth::new());
    auth.get_token().await?;

    let scope = if args.get("all").and_then(|v| v.as_bool()).unwrap_or(false) {
        Scope::All
    } else if let Some(p) = args.get("project").and_then(|v| v.as_str()) {
        Scope::Project(p.to_string())
    } else if let Some(f) = args.get("folder").and_then(|v| v.as_str()) {
        Scope::Folder(f.to_string())
    } else if let Some(o) = args.get("org").and_then(|v| v.as_str()) {
        Scope::Org(o.to_string())
    } else if let Some(p) = detect_gcloud_project().await {
        Scope::Project(p)
    } else {
        Scope::All
    };

    let user_project = match &scope {
        Scope::Project(p) => Some(p.clone()),
        _ => detect_gcloud_project().await,
    };
    let client =
        GcpClient::new(auth, 16, 15, ApiEndpoints::default())?.with_user_project(user_project);
    let ctx = AuditContext::new(
        client,
        scope.clone(),
        Profile::Quick,
        30,
        7,
        None,
        None,
        None,
    )
    .await;
    let path = resolve_tripwire_path(
        Some(args.get("path").and_then(|v| v.as_str()).unwrap_or("")),
        &scope,
    )
    .unwrap();

    if is_init {
        let snap = capture_tripwire_snapshot(&ctx.client, &ctx.scope, &ctx.projects).await;
        save_tripwire_snapshot(&path, &snap).await?;
        Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "action": "tripwire_init",
            "path": path.display().to_string(),
            "entry_count": snap.entry_count,
            "snapshot_sha256": snap.snapshot_sha256,
        }))?)
    } else {
        let (baseline, tamper_warn) = load_tripwire_snapshot(&path).await?;
        let current = capture_tripwire_snapshot(&ctx.client, &ctx.scope, &ctx.projects).await;
        let diff = diff_tripwire(&baseline, &current, tamper_warn);
        Ok(serde_json::to_string_pretty(&diff)?)
    }
}
