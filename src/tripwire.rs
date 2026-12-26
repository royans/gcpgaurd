use crate::client::GcpClient;
use crate::model::Scope;
use crate::output::sanitize_terminal;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TripwireEntry {
    pub key: String,
    pub kind: String,
    pub fingerprint: String,
    pub attributes: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TripwireSnapshot {
    pub tool_version: String,
    pub scope: String,
    pub captured_at: String,
    pub entry_count: usize,
    pub entries: BTreeMap<String, TripwireEntry>,
    pub snapshot_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TripwireModified {
    pub key: String,
    pub kind: String,
    pub before: Value,
    pub after: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TripwireDiffReport {
    pub scope: String,
    pub baseline_captured_at: String,
    pub checked_at: String,
    pub baseline_sha256: String,
    pub current_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tamper_warning: Option<String>,
    pub unchanged_count: usize,
    pub added: Vec<TripwireEntry>,
    pub removed: Vec<TripwireEntry>,
    pub modified: Vec<TripwireModified>,
    pub has_changes: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn make_entry(key: String, kind: &str, attributes: Value) -> TripwireEntry {
    let canonical = serde_json::to_vec(&attributes).unwrap_or_default();
    TripwireEntry {
        key,
        kind: kind.to_string(),
        fingerprint: sha256_hex(&canonical),
        attributes,
    }
}

pub fn default_tripwire_path(scope: &Scope) -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    home.join(".gcpguard")
        .join(format!("tripwire-{}.json", scope.slug()))
}

pub fn resolve_tripwire_path(arg: Option<&str>, scope: &Scope) -> Option<PathBuf> {
    arg.map(|p| {
        if p.trim().is_empty() {
            default_tripwire_path(scope)
        } else {
            PathBuf::from(p)
        }
    })
}

pub async fn capture_tripwire_snapshot(
    client: &GcpClient,
    scope: &Scope,
    projects: &[String],
) -> TripwireSnapshot {
    let mut entries: BTreeMap<String, TripwireEntry> = BTreeMap::new();

    // 1. Broad Cloud Asset Inventory sweep (captures all resource types, even unmonitored ones)
    let cai_res_path = format!("v1/{}:searchAllResources", scope.resource_name());
    let cai_ok = if scope != &Scope::All {
        if let Ok(assets) = client
            .get_paginated(&client.endpoints.cloudasset, &cai_res_path, "results")
            .await
        {
            for a in &assets {
                let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if name.is_empty() {
                    continue;
                }
                let asset_type = a
                    .get("assetType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let attrs = json!({
                    "assetType": asset_type,
                    "displayName": a.get("displayName").cloned().unwrap_or(Value::Null),
                    "location": a.get("location").cloned().unwrap_or(Value::Null),
                    "state": a.get("state").cloned().unwrap_or(Value::Null),
                    "labels": a.get("labels").cloned().unwrap_or(Value::Null),
                    "networkTags": a.get("networkTags").cloned().unwrap_or(Value::Null),
                    "kmsKey": a.get("kmsKey").cloned().unwrap_or(Value::Null),
                });
                let key = format!("asset:{name}");
                entries.insert(key.clone(), make_entry(key, asset_type, attrs));
            }
            !assets.is_empty()
        } else {
            false
        }
    } else {
        false
    };

    if scope != &Scope::All {
        let cai_iam_path = format!("v1/{}:searchAllIamPolicies", scope.resource_name());
        if let Ok(policies) = client
            .get_paginated(&client.endpoints.cloudasset, &cai_iam_path, "results")
            .await
        {
            for p in policies {
                let resource = p
                    .get("resource")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                if let Some(bindings) = p.pointer("/policy/bindings").and_then(|v| v.as_array()) {
                    for b in bindings {
                        let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                        let members = b.get("members").cloned().unwrap_or(Value::Null);
                        let key = format!("iam:{resource}|{role}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "iam_binding",
                                json!({ "role": role, "members": members }),
                            ),
                        );
                    }
                }
            }
        }
    }

    // 2. Direct project-level fallback / enrichment
    if !cai_ok {
        for proj in projects {
            if let Ok(svcs) = client
                .get_paginated(
                    &client.endpoints.serviceusage,
                    &format!("v1/projects/{proj}/services?filter=state:ENABLED"),
                    "services",
                )
                .await
            {
                for s in svcs {
                    let name = s
                        .pointer("/config/name")
                        .and_then(|v| v.as_str())
                        .or_else(|| s.get("name").and_then(|v| v.as_str()))
                        .unwrap_or("");
                    let short = name.rsplit('/').next().unwrap_or(name);
                    if !short.is_empty() {
                        let key = format!("api:{proj}:{short}");
                        entries.insert(
                            key.clone(),
                            make_entry(key, "enabled_api", json!({ "state": "ENABLED" })),
                        );
                    }
                }
            }

            if let Ok(policy) = client
                .post_json(
                    &client.endpoints.cloudresourcemanager,
                    &format!("v3/projects/{proj}:getIamPolicy"),
                    &json!({}),
                )
                .await
            {
                if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                    for b in bindings {
                        let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                        let members = b.get("members").cloned().unwrap_or(Value::Null);
                        let key = format!("iam:projects/{proj}|{role}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "iam_binding",
                                json!({ "role": role, "members": members }),
                            ),
                        );
                    }
                }
            }

            if let Ok(accts) = client
                .get_paginated(
                    &client.endpoints.iam,
                    &format!("v1/projects/{proj}/serviceAccounts"),
                    "accounts",
                )
                .await
            {
                for a in accts {
                    let email = a.get("email").and_then(|v| v.as_str()).unwrap_or("");
                    if !email.is_empty() {
                        let key = format!("sa:{proj}:{email}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "service_account",
                                json!({ "disabled": a.get("disabled").cloned().unwrap_or(Value::Bool(false)) }),
                            ),
                        );
                    }
                }
            }

            if let Ok(buckets) = client
                .get_paginated(
                    &client.endpoints.storage,
                    &format!("storage/v1/b?project={proj}"),
                    "items",
                )
                .await
            {
                for b in buckets {
                    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if !name.is_empty() {
                        let key = format!("bucket:gs://{name}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "gcs_bucket",
                                json!({
                                    "location": b.get("location").cloned().unwrap_or(Value::Null),
                                    "iamConfiguration": b.get("iamConfiguration").cloned().unwrap_or(Value::Null),
                                }),
                            ),
                        );
                    }
                }
            }

            if let Ok(services) = client
                .get_paginated(
                    &client.endpoints.run,
                    &format!("v2/projects/{proj}/locations/-/services"),
                    "services",
                )
                .await
            {
                for svc in services {
                    let name = svc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if !name.is_empty() {
                        let images: Vec<&str> = svc
                            .pointer("/template/containers")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|c| c.get("image").and_then(|v| v.as_str()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let key = format!("run:{name}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "cloud_run_service",
                                json!({
                                    "ingress": svc.get("ingress").cloned().unwrap_or(Value::Null),
                                    "images": images,
                                }),
                            ),
                        );
                    }
                }
            }

            if let Ok(fws) = client
                .get_paginated(
                    &client.endpoints.compute,
                    &format!("compute/v1/projects/{proj}/global/firewalls"),
                    "items",
                )
                .await
            {
                for fw in fws {
                    let name = fw.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if !name.is_empty() {
                        let key = format!("fw:{proj}:{name}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "vpc_firewall",
                                json!({
                                    "direction": fw.get("direction").cloned().unwrap_or(Value::Null),
                                    "disabled": fw.get("disabled").cloned().unwrap_or(Value::Bool(false)),
                                    "sourceRanges": fw.get("sourceRanges").cloned().unwrap_or(Value::Null),
                                    "allowed": fw.get("allowed").cloned().unwrap_or(Value::Null),
                                }),
                            ),
                        );
                    }
                }
            }

            if let Ok(secrets) = client
                .get_paginated(
                    &client.endpoints.secretmanager,
                    &format!("v1/projects/{proj}/secrets"),
                    "secrets",
                )
                .await
            {
                for sec in secrets {
                    let name = sec.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if !name.is_empty() {
                        let key = format!("secret:{name}");
                        entries.insert(
                            key.clone(),
                            make_entry(
                                key,
                                "secret_manager_secret",
                                json!({ "rotation": sec.get("rotation").cloned().unwrap_or(Value::Null) }),
                            ),
                        );
                    }
                }
            }
        }
    }

    let entries_bytes = serde_json::to_vec(&entries).unwrap_or_default();
    TripwireSnapshot {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scope: scope.resource_name(),
        captured_at: Utc::now().to_rfc3339(),
        entry_count: entries.len(),
        entries,
        snapshot_sha256: sha256_hex(&entries_bytes),
    }
}

pub async fn save_tripwire_snapshot(path: &Path, snap: &TripwireSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let json = serde_json::to_string_pretty(snap)?;
    tokio::fs::write(path, json).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub async fn load_tripwire_snapshot(path: &Path) -> Result<(TripwireSnapshot, Option<String>)> {
    let raw = tokio::fs::read_to_string(path).await?;
    let snap: TripwireSnapshot = serde_json::from_str(&raw)?;
    let recomputed = sha256_hex(&serde_json::to_vec(&snap.entries).unwrap_or_default());
    let tamper_warning = if recomputed != snap.snapshot_sha256 {
        Some(format!(
            "Snapshot integrity mismatch! Expected {}, got {recomputed}.",
            snap.snapshot_sha256
        ))
    } else {
        None
    };
    Ok((snap, tamper_warning))
}

pub fn diff_tripwire(
    baseline: &TripwireSnapshot,
    current: &TripwireSnapshot,
    tamper_warning: Option<String>,
) -> TripwireDiffReport {
    let mut unchanged_count = 0usize;
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();

    for (key, curr) in &current.entries {
        match baseline.entries.get(key) {
            None => added.push(curr.clone()),
            Some(prev) if prev.fingerprint != curr.fingerprint => {
                modified.push(TripwireModified {
                    key: key.clone(),
                    kind: curr.kind.clone(),
                    before: prev.attributes.clone(),
                    after: curr.attributes.clone(),
                });
            }
            Some(_) => unchanged_count += 1,
        }
    }

    for (key, prev) in &baseline.entries {
        if !current.entries.contains_key(key) {
            removed.push(prev.clone());
        }
    }

    let has_changes = !added.is_empty()
        || !removed.is_empty()
        || !modified.is_empty()
        || tamper_warning.is_some();

    TripwireDiffReport {
        scope: current.scope.clone(),
        baseline_captured_at: baseline.captured_at.clone(),
        checked_at: current.captured_at.clone(),
        baseline_sha256: baseline.snapshot_sha256.clone(),
        current_sha256: current.snapshot_sha256.clone(),
        tamper_warning,
        unchanged_count,
        added,
        removed,
        modified,
        has_changes,
    }
}

pub fn render_tripwire_terminal(report: &TripwireDiffReport, use_color: bool) -> String {
    let (green, yellow, red, bold, reset) = if use_color {
        ("\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let mut out = String::new();
    out.push_str(&format!(
        "{bold}gcpguard tripwire v{} (built {}){reset} — GCP Config Integrity & Change Detection\n",
        env!("CARGO_PKG_VERSION"),
        env!("GCPGUARD_BUILD_TIME")
    ));
    out.push_str("Repo: https://github.com/royans/gcpgaurd | Docs: https://github.com/royans/gcpgaurd/blob/main/docs/ci-and-tripwire.md\n");
    out.push_str(&format!(
        "Scope: {} | Baseline: {}\n",
        sanitize_terminal(&report.scope),
        sanitize_terminal(&report.baseline_captured_at)
    ));
    out.push_str(&"-".repeat(78));
    out.push('\n');

    if let Some(warn) = &report.tamper_warning {
        out.push_str(&format!(
            "{red}[TAMPER WARNING]{reset} {}\n",
            sanitize_terminal(warn)
        ));
    }
    for e in &report.added {
        out.push_str(&format!(
            "{yellow}+ ADDED   {reset} [{}] {}\n",
            sanitize_terminal(&e.kind),
            sanitize_terminal(&e.key)
        ));
    }
    for e in &report.removed {
        out.push_str(&format!(
            "{red}- REMOVED {reset} [{}] {}\n",
            sanitize_terminal(&e.kind),
            sanitize_terminal(&e.key)
        ));
    }
    for m in &report.modified {
        out.push_str(&format!(
            "{yellow}~ MODIFIED{reset} [{}] {}\n",
            sanitize_terminal(&m.kind),
            sanitize_terminal(&m.key)
        ));
        out.push_str(&format!(
            "           before: {}\n           after : {}\n",
            sanitize_terminal(&m.before.to_string()),
            sanitize_terminal(&m.after.to_string())
        ));
    }

    if !report.has_changes {
        out.push_str(&format!(
            "{green}[OK]{reset} No changes detected ({} entries verified).\n",
            report.unchanged_count
        ));
    }

    out.push_str(&"-".repeat(78));
    out.push('\n');
    out.push_str(&format!(
        "Tripwire Summary: {} unchanged | {} added | {} removed | {} modified\n",
        report.unchanged_count,
        report.added.len(),
        report.removed.len(),
        report.modified.len()
    ));
    out
}

pub fn render_tripwire_markdown(report: &TripwireDiffReport) -> String {
    let mut out = String::new();
    out.push_str("# gcpguard Tripwire Integrity Report\n\n");
    out.push_str(
        "- **Docs:** https://github.com/royans/gcpgaurd/blob/main/docs/ci-and-tripwire.md\n",
    );
    out.push_str(&format!("- **Scope:** `{}`\n", report.scope));
    out.push_str(&format!(
        "- **Baseline:** `{}` (`{}`)\n",
        report.baseline_captured_at, report.baseline_sha256
    ));
    out.push_str(&format!(
        "- **Summary:** {} unchanged, {} added, {} removed, {} modified\n\n",
        report.unchanged_count,
        report.added.len(),
        report.removed.len(),
        report.modified.len()
    ));
    if let Some(w) = &report.tamper_warning {
        out.push_str(&format!("> **TAMPER WARNING:** {w}\n\n"));
    }
    for e in &report.added {
        out.push_str(&format!("- **ADDED** `[{}]` `{}`\n", e.kind, e.key));
    }
    for e in &report.removed {
        out.push_str(&format!("- **REMOVED** `[{}]` `{}`\n", e.kind, e.key));
    }
    for m in &report.modified {
        out.push_str(&format!(
            "- **MODIFIED** `[{}]` `{}`\n  - Before: `{}`\n  - After: `{}`\n",
            m.kind, m.key, m.before, m.after
        ));
    }
    out
}
