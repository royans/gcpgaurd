use crate::baseline::{default_baseline_path, diff_snapshots, load_snapshot, save_snapshot};
use crate::checks::{finalize_findings, skip_on_perm, Check};
use crate::client::ApiError;
use crate::context::AuditContext;
use crate::model::{BlastRadius, CheckResult, Finding, Scope, Severity};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub fn all_checks() -> Vec<Arc<dyn Check>> {
    vec![
        Arc::new(Gcp01SaKeys),
        Arc::new(Gcp02OrgPolicies),
        Arc::new(Gcp03PublicExposure),
        Arc::new(Gcp04ExternalPrincipals),
        Arc::new(Gcp05OverbroadActAs),
        Arc::new(Gcp06AiWithoutBudget),
        Arc::new(Gcp07VertexQuotaCeiling),
        Arc::new(Gcp08CloudBuildGkePivot),
        Arc::new(Gcp09GcsReadiness),
        Arc::new(Gcp10KmsDelayAndSod),
        Arc::new(Gcp11AuditLogImmutability),
        Arc::new(Gcp12SevenDayAbuseTriage),
        Arc::new(Gcp13UnrestrictedApiKeys),
        Arc::new(Gcp14CloudRunImagesAndEgress),
        Arc::new(Gcp15VpcServiceControls),
        Arc::new(Gcp16GcePublicIpDefaultSa),
        Arc::new(Gcp17BehavioralAnomalyDrift),
        Arc::new(Gcp18BaselineSnapshotDiff),
        Arc::new(Gcp19ServerlessPlaintextSecrets),
        Arc::new(Gcp20NotebooksDataprocPublic),
        Arc::new(Gcp21IapCorsAndCloudArmor),
        Arc::new(Gcp22CloudSqlAndBigQuery),
    ]
}

// Shared helpers `skip_on_perm` and `finalize_findings` live in `crate::checks`.

fn has_default_sa_broad_scope(sas: &[Value]) -> bool {
    sas.iter().any(|sa| {
        let email = sa.get("email").and_then(|v| v.as_str()).unwrap_or("");
        let broad = sa
            .get("scopes")
            .and_then(|v| v.as_array())
            .map(|sc| {
                sc.iter()
                    .any(|s| s.as_str().unwrap_or("").contains("cloud-platform"))
            })
            .unwrap_or(false);
        email.ends_with("-compute@developer.gserviceaccount.com") && broad
    })
}

fn check_env_map(
    resource: &str,
    env_map: &serde_json::Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let benign_suffixes = [
        "_URL", "_URI", "_HOST", "_TTL", "_EXPIRY", "_TIMEOUT", "_LENGTH", "_COUNT", "_NAME",
        "_PATH", "_ID", "_ENABLED", "_MODE", "_TYPE", "_HEADER", "_TOKENS",
    ];
    for (var_name, val_v) in env_map {
        let val = val_v.as_str().unwrap_or("");
        let upper = var_name.to_uppercase();
        let is_benign_name =
            upper == "MAX_TOKENS" || benign_suffixes.iter().any(|suf| upper.ends_with(suf));
        let name_suspect = !is_benign_name
            && (upper.ends_with("_API_KEY")
                || upper.ends_with("_SECRET")
                || upper.contains("PASSWORD")
                || upper.contains("TOKEN"));
        let val_is_non_secret_literal = val.eq_ignore_ascii_case("true")
            || val.eq_ignore_ascii_case("false")
            || val.chars().all(|c| c.is_ascii_digit() || c == '.')
            || val.len() < 8;
        let val_suspect = val.starts_with("AIzaSy")
            || val.contains("BEGIN PRIVATE KEY")
            || val.starts_with("ghp_")
            || val.starts_with("github_pat_")
            || val.starts_with("sk-proj-")
            || val.starts_with("sk-ant-")
            || val.starts_with("xoxb-")
            || val.starts_with("AKIA")
            || val.starts_with("ya29.")
            || val.starts_with("1//")
            || ((val.starts_with("postgres://")
                || val.starts_with("mysql://")
                || val.starts_with("mongodb+srv://"))
                && val.contains('@'));
        if (name_suspect && !val.is_empty() && !val_is_non_secret_literal) || val_suspect {
            findings.push(Finding {
                resource: resource.to_string(),
                severity: Severity::Critical,
                title: format!("Plaintext secret env var {var_name} in {resource}"),
                detail: format!(
                    "Env var {var_name} on {resource} appears to contain a plaintext secret instead of Secret Manager."
                ),
                remediation: Some(format!(
                    "Migrate {var_name} on {resource} to Secret Manager (--set-secrets={var_name}=<SECRET>:latest)"
                )),
            });
        }
    }
}

// ============================================================================
// GCP-01: User-Managed SA JSON Keys
// ============================================================================
struct Gcp01SaKeys;

#[async_trait]
impl Check for Gcp01SaKeys {
    fn id(&self) -> &'static str {
        "GCP-01"
    }
    fn name(&self) -> &'static str {
        "User-Managed Service Account JSON Keys"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut sa_emails: Vec<(String, String)> = Vec::new();
        let mut any_ok = false;
        let mut last_perm_err: Option<ApiError> = None;

        if ctx.scope.is_org_or_folder() {
            let path = format!(
                "v1/{}:searchAllResources?assetTypes=iam.googleapis.com/ServiceAccount",
                ctx.scope.resource_name()
            );
            if let Ok(items) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudasset, &path, "results")
                .await
            {
                any_ok = true;
                for item in items {
                    let email = item
                        .get("additionalAttributes")
                        .and_then(|a| a.get("email"))
                        .and_then(|v| v.as_str())
                        .or_else(|| item.get("displayName").and_then(|v| v.as_str()))
                        .unwrap_or_default()
                        .to_string();
                    let project = item
                        .get("project")
                        .and_then(|v| v.as_str())
                        .and_then(|p| p.rsplit('/').next())
                        .unwrap_or("-")
                        .to_string();
                    if !email.is_empty() {
                        sa_emails.push((project, email));
                    }
                }
            }
        }

        if sa_emails.is_empty() {
            let per_proj = stream::iter(ctx.projects.iter().cloned())
                .map(|proj| async move {
                    let path = format!("v1/projects/{proj}/serviceAccounts");
                    (
                        proj.clone(),
                        ctx.client
                            .get_paginated(&ctx.client.endpoints.iam, &path, "accounts")
                            .await,
                    )
                })
                .buffer_unordered(8)
                .collect::<Vec<_>>()
                .await;

            for (proj, res) in per_proj {
                match res {
                    Ok(accts) => {
                        any_ok = true;
                        for a in accts {
                            if let Some(email) = a.get("email").and_then(|v| v.as_str()) {
                                sa_emails.push((proj.clone(), email.to_string()));
                            }
                        }
                    }
                    Err(e) if e.is_permission_or_disabled() => last_perm_err = Some(e),
                    Err(_) => {}
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_perm_err {
                return CheckResult::skipped(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    format!("Missing roles/iam.serviceAccountViewer / iam.googleapis.com: {err}"),
                );
            }
        }

        let mut flagged_keys: Vec<(String, String, String, i64)> = Vec::new();
        let now = Utc::now();
        let results = stream::iter(sa_emails)
            .map(|(proj, email)| {
                let client = ctx.client.clone();
                async move {
                    let path = format!(
                        "v1/projects/{proj}/serviceAccounts/{}/keys?keyTypes=USER_MANAGED",
                        urlencoding::encode(&email)
                    );
                    let res = client.get_json(&client.endpoints.iam, &path).await;
                    (proj, email, res)
                }
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut key_ok = false;
        let mut key_perm_err = None;
        for (proj, email, res) in results {
            let val = match res {
                Ok(v) => {
                    key_ok = true;
                    v
                }
                Err(e) if e.is_permission_or_disabled() => {
                    key_perm_err = Some(e);
                    continue;
                }
                Err(_) => continue,
            };

            if let Some(keys) = val.get("keys").and_then(|v| v.as_array()) {
                for key in keys {
                    if key.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
                        continue;
                    }
                    let key_name = key
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let key_id = key_name.rsplit('/').next().unwrap_or(key_name).to_string();
                    ctx.record_sa_key_id(format!("{email}:{key_id}")).await;

                    let valid_after = key
                        .get("validAfterTime")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.with_timezone(&Utc));
                    let age_days = valid_after.map(|dt| (now - dt).num_days()).unwrap_or(0);
                    flagged_keys.push((proj.clone(), email.clone(), key_id, age_days));
                }
            }
        }

        if !key_ok {
            if let Some(err) = key_perm_err {
                return CheckResult::skipped(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    format!("Missing roles/iam.serviceAccountKeyAdmin or viewer: {err}"),
                );
            }
        }

        // Best-effort enrichment: "When" (Policy Analyzer 90d) and "Where" (Cloud Logging 30d)
        let unique_projects: Vec<String> = flagged_keys
            .iter()
            .map(|(p, _, _, _)| p.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let unique_sas: Vec<(String, String)> = flagged_keys
            .iter()
            .map(|(p, e, _, _)| (p.clone(), e.clone()))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        // 1. Policy Analyzer (per unique project with flagged keys)
        let pa_results = stream::iter(unique_projects)
            .map(|proj| {
                let client = ctx.client.clone();
                async move {
                    let key_path = format!(
                        "v1/projects/{proj}/locations/global/activityTypes/serviceAccountKeyLastAuthentication/activities:query"
                    );
                    let sa_path = format!(
                        "v1/projects/{proj}/locations/global/activityTypes/serviceAccountLastAuthentication/activities:query"
                    );
                    let (key_res, sa_res) = tokio::join!(
                        client.get_paginated(&client.endpoints.policyanalyzer, &key_path, "activities"),
                        client.get_paginated(&client.endpoints.policyanalyzer, &sa_path, "activities")
                    );
                    (proj, key_res, sa_res)
                }
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut pa_key_available: HashMap<String, bool> = HashMap::new();
        let mut key_last_auth: HashMap<(String, String, String), String> = HashMap::new();
        let mut sa_last_auth: HashMap<(String, String), String> = HashMap::new();

        for (proj, key_res, sa_res) in pa_results {
            match key_res {
                Ok(activities) => {
                    pa_key_available.insert(proj.clone(), true);
                    for act in activities {
                        let inner = act.get("activity").unwrap_or(&act);
                        let full_name = inner
                            .get("serviceAccountKey")
                            .and_then(|k| k.get("fullResourceName"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let ts = inner
                            .get("lastAuthenticatedTime")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !full_name.is_empty() && !ts.is_empty() {
                            // //iam.googleapis.com/projects/{p}/serviceAccounts/{email}/keys/{key_id}
                            let parts: Vec<&str> = full_name.split('/').collect();
                            if parts.len() >= 4 && parts[parts.len() - 2] == "keys" {
                                let kid = parts[parts.len() - 1].to_string();
                                let sa_email = parts[parts.len() - 3].to_string();
                                key_last_auth.insert((proj.clone(), sa_email, kid), ts.to_string());
                            }
                        }
                    }
                }
                Err(_) => {
                    pa_key_available.insert(proj.clone(), false);
                }
            }
            if let Ok(activities) = sa_res {
                for act in activities {
                    let inner = act.get("activity").unwrap_or(&act);
                    let full_name = inner
                        .get("serviceAccount")
                        .and_then(|k| k.get("fullResourceName"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let ts = inner
                        .get("lastAuthenticatedTime")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Some(sa_email) = full_name.rsplit('/').next() {
                        if !sa_email.is_empty() && !ts.is_empty() {
                            sa_last_auth
                                .insert((proj.clone(), sa_email.to_string()), ts.to_string());
                        }
                    }
                }
            }
        }

        // 2. Cloud Logging (per unique SA with flagged keys, last 30d)
        let cutoff_30d = (now - Duration::days(30)).to_rfc3339();
        let log_results = stream::iter(unique_sas)
            .map(|(proj, email)| {
                let client = ctx.client.clone();
                let cutoff = cutoff_30d.clone();
                async move {
                    let body = json!({
                        "resourceNames": [format!("projects/{proj}")],
                        "filter": format!(
                            "protoPayload.authenticationInfo.principalEmail=\"{email}\" AND timestamp>=\"{cutoff}\""
                        ),
                        "orderBy": "timestamp desc",
                        "pageSize": 1
                    });
                    let res = client
                        .post_json(&client.endpoints.logging, "v2/entries:list", &body)
                        .await;
                    (proj, email, res)
                }
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut sa_last_log: HashMap<
            (String, String),
            Option<(String, String, String, String, String)>,
        > = HashMap::new();
        for (proj, email, res) in log_results {
            if let Ok(val) = res {
                let entry = val
                    .get("entries")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first());
                if let Some(e) = entry {
                    let ts = e
                        .get("timestamp")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let pp = e.get("protoPayload").unwrap_or(&Value::Null);
                    let rm = pp.get("requestMetadata").unwrap_or(&Value::Null);
                    let ip = rm
                        .get("callerIp")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown-ip")
                        .to_string();
                    let ua_raw = rm
                        .get("callerSuppliedUserAgent")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown-ua");
                    let ua: String = ua_raw.chars().take(40).collect();
                    let method = pp
                        .get("methodName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown-method")
                        .to_string();
                    let key_name = pp
                        .get("authenticationInfo")
                        .and_then(|a| a.get("serviceAccountKeyName"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    sa_last_log.insert((proj, email), Some((ts, ip, ua, method, key_name)));
                } else {
                    sa_last_log.insert((proj, email), None);
                }
            }
        }

        let mut findings = Vec::new();
        for (proj, email, key_id, age_days) in flagged_keys {
            let severity = if age_days > 90 {
                Severity::Critical
            } else {
                Severity::High
            };

            let pa_ok = pa_key_available.get(&proj).copied().unwrap_or(false);
            let key_auth_str = match key_last_auth.get(&(proj.clone(), email.clone(), key_id.clone())) {
                Some(ts) => {
                    let ago = DateTime::parse_from_rfc3339(ts)
                        .ok()
                        .map(|dt| format!(" ({}d ago)", (now - dt.with_timezone(&Utc)).num_days()))
                        .unwrap_or_default();
                    format!("Key last auth: {ts}{ago}")
                }
                None if pa_ok => "Key last auth: Never in last 90d".to_string(),
                None => "Key last auth: unavailable (enable policyanalyzer.googleapis.com or grant roles/policyanalyzer.activityAnalysisViewer)".to_string(),
            };

            let sa_auth_str = sa_last_auth
                .get(&(proj.clone(), email.clone()))
                .map(|ts| format!(" | SA last auth: {ts}"))
                .unwrap_or_default();

            let log_str = match sa_last_log.get(&(proj.clone(), email.clone())) {
                Some(Some((ts, ip, ua, method, key_name))) => {
                    let key_tag =
                        if !key_name.is_empty() && key_name.ends_with(&format!("/{key_id}")) {
                            " [this key]"
                        } else {
                            ""
                        };
                    format!(" | Last log: {ts} from IP {ip} ({ua}) calling {method}{key_tag}")
                }
                Some(None) => {
                    if pa_ok
                        && !key_last_auth.contains_key(&(
                            proj.clone(),
                            email.clone(),
                            key_id.clone(),
                        ))
                    {
                        " | Last log: No audit log activity in last 30d (likely dormant — safer to delete)".to_string()
                    } else {
                        " | Last log: No audit log activity in last 30d".to_string()
                    }
                }
                None => " | Last log: unavailable".to_string(),
            };

            findings.push(Finding {
                resource: format!("projects/{proj}/serviceAccounts/{email}/keys/{key_id}"),
                severity,
                title: format!("Active user-managed SA key ({age_days}d old)"),
                detail: format!("{key_auth_str}{sa_auth_str}{log_str}"),
                remediation: Some(format!(
                    "gcloud iam service-accounts keys disable {key_id} --iam-account={email} --project={proj}"
                )),
            });
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No active user-managed service account JSON keys found",
        )
    }
}

// ============================================================================
// GCP-02: Preventive Org Policies
// ============================================================================
struct Gcp02OrgPolicies;

#[async_trait]
impl Check for Gcp02OrgPolicies {
    fn id(&self) -> &'static str {
        "GCP-02"
    }
    fn name(&self) -> &'static str {
        "Preventive Organization Policies"
    }
    fn category(&self) -> &'static str {
        "Governance & Org Policy"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let constraints = [
            ("iam.disableServiceAccountKeyCreation", Severity::High),
            ("iam.disableServiceAccountKeyUpload", Severity::High),
            ("run.allowedIngress", Severity::Medium),
            ("iam.allowedPolicyMemberDomains", Severity::High),
            ("storage.publicAccessPrevention", Severity::High),
            ("gcp.restrictServiceUsage", Severity::Medium),
        ];

        let parent = match &ctx.scope {
            Scope::All => {
                if let Some(org) = ctx.orgs.first() {
                    format!("organizations/{org}")
                } else if let Some(proj) = ctx.projects.first() {
                    format!("projects/{proj}")
                } else {
                    return CheckResult::skipped(
                        self.id(),
                        self.name(),
                        self.category(),
                        self.blast_radius(),
                        "No organization or project available for Audit Log check",
                    );
                }
            }
            _ => ctx.scope.resource_name(),
        };
        let mut findings = Vec::new();
        let mut any_readable = false;

        for (constraint, sev) in constraints {
            let path = format!("v2/{parent}/policies/{constraint}:getEffectivePolicy");
            match ctx
                .client
                .get_json(&ctx.client.endpoints.orgpolicy, &path)
                .await
            {
                Ok(val) => {
                    any_readable = true;
                    let enforced = val
                        .get("spec")
                        .and_then(|s| s.get("rules"))
                        .and_then(|r| r.as_array())
                        .map(|rules| {
                            rules.iter().any(|rule| {
                                rule.get("enforce").and_then(|v| v.as_bool()) == Some(true)
                                    || rule.get("denyAll").and_then(|v| v.as_bool()) == Some(true)
                                    || rule
                                        .get("values")
                                        .and_then(|v| {
                                            v.get("allowedValues").or_else(|| v.get("deniedValues"))
                                        })
                                        .and_then(|a| a.as_array())
                                        .map(|a| !a.is_empty())
                                        .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false);
                    let dry_run = val.get("dryRunSpec").is_some();

                    if !enforced {
                        let state = if dry_run { "DRY-RUN" } else { "MISSING" };
                        let is_bool = matches!(
                            constraint,
                            "iam.disableServiceAccountKeyCreation"
                                | "iam.disableServiceAccountKeyUpload"
                                | "storage.publicAccessPrevention"
                        );
                        let scope_flag = match &ctx.scope {
                            Scope::Project(id) => format!("--project={id}"),
                            Scope::Folder(id) => format!("--folder={id}"),
                            Scope::Org(id) => format!("--organization={id}"),
                            Scope::All => parent
                                .strip_prefix("organizations/")
                                .map(|id| format!("--organization={id}"))
                                .unwrap_or_else(|| "--project=<PROJECT_ID>".to_string()),
                        };
                        let rem = if is_bool {
                            format!(
                                "Enforce {constraint} on {parent} via Org Policy v2 YAML: gcloud org-policies set-policy <policy.yaml> (rollback: gcloud org-policies reset {constraint} {scope_flag})"
                            )
                        } else {
                            format!(
                                "Configure {constraint} on {parent} via Org Policy v2 YAML: gcloud org-policies set-policy <policy.yaml> (rollback: gcloud org-policies reset {constraint} {scope_flag})"
                            )
                        };
                        findings.push(Finding {
                            resource: format!("{parent}/policies/{constraint}"),
                            severity: sev,
                            title: format!("Org policy {constraint} is {state}"),
                            detail: format!(
                                "Preventive constraint {constraint} is not enforced on {parent} (status: {state})."
                            ),
                            remediation: Some(rem),
                        });
                    }
                }
                Err(ApiError::NotFound(_)) => {
                    any_readable = true;
                    let is_bool = matches!(
                        constraint,
                        "iam.disableServiceAccountKeyCreation"
                            | "iam.disableServiceAccountKeyUpload"
                            | "storage.publicAccessPrevention"
                    );
                    let scope_flag = match &ctx.scope {
                        Scope::Project(id) => format!("--project={id}"),
                        Scope::Folder(id) => format!("--folder={id}"),
                        Scope::Org(id) => format!("--organization={id}"),
                        Scope::All => parent
                            .strip_prefix("organizations/")
                            .map(|id| format!("--organization={id}"))
                            .unwrap_or_else(|| "--project=<PROJECT_ID>".to_string()),
                    };
                    let rem = if is_bool {
                        format!(
                            "Enforce {constraint} on {parent} via Org Policy v2 YAML: gcloud org-policies set-policy <policy.yaml> (rollback: gcloud org-policies reset {constraint} {scope_flag})"
                        )
                    } else {
                        format!(
                            "Configure {constraint} on {parent} via Org Policy v2 YAML: gcloud org-policies set-policy <policy.yaml> (rollback: gcloud org-policies reset {constraint} {scope_flag})"
                        )
                    };
                    findings.push(Finding {
                        resource: format!("{parent}/policies/{constraint}"),
                        severity: sev,
                        title: format!("Org policy {constraint} is MISSING"),
                        detail: format!(
                            "Preventive constraint {constraint} is not configured on {parent}."
                        ),
                        remediation: Some(rem),
                    });
                }
                Err(e) if e.is_permission_or_disabled() => {
                    if !any_readable {
                        return CheckResult::skipped(
                            self.id(),
                            self.name(),
                            self.category(),
                            self.blast_radius(),
                            format!(
                                "Missing roles/orgpolicy.policyViewer or orgpolicy.googleapis.com: {e} (No-Org/project fallback: rely on GCP-01, GCP-03, GCP-09, and GCP-13 for project-level checks)"
                            ),
                        );
                    }
                }
                Err(_) => {}
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All 6 preventive Organization Policies are ENFORCED",
        )
    }
}

// ============================================================================
// GCP-03: Public Exposure (allUsers / allAuthenticatedUsers)
// ============================================================================
struct Gcp03PublicExposure;

#[async_trait]
impl Check for Gcp03PublicExposure {
    fn id(&self) -> &'static str {
        "GCP-03"
    }
    fn name(&self) -> &'static str {
        "Public Exposure (allUsers / allAuthenticatedUsers)"
    }
    fn category(&self) -> &'static str {
        "Public Exposure"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        if ctx.scope != Scope::All {
            let query = urlencoding::encode("policy:allUsers OR policy:allAuthenticatedUsers");
            let path = format!(
                "v1/{}:searchAllIamPolicies?query={query}",
                ctx.scope.resource_name()
            );

            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudasset, &path, "results")
                .await
            {
                Ok(results) => {
                    for item in results {
                        let resource = item
                            .get("resource")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string();
                        ctx.record_public_endpoint(resource.clone()).await;
                        findings.push(Finding {
                            resource: resource.clone(),
                            severity: Severity::Critical,
                            title:
                                "Resource grants public access (allUsers / allAuthenticatedUsers)"
                                    .to_string(),
                            detail: format!("Public IAM binding detected on {resource}."),
                            remediation: Some(format!(
                                "gcloud asset search-all-iam-policies --scope={} --query='resource:{resource}'",
                                ctx.scope.resource_name()
                            )),
                        });
                    }
                    return finalize_findings(
                        self.id(),
                        self.name(),
                        self.category(),
                        self.blast_radius(),
                        findings,
                        "No allUsers or allAuthenticatedUsers IAM bindings detected",
                    );
                }
                Err(e) if !e.is_permission_or_disabled() => {}
                Err(_) => {}
            }
        }

        // Project-level fallback when Cloud Asset Inventory is disabled or 403
        let mut any_ok = false;
        let mut last_err = None;
        for proj in &ctx.projects {
            if let Ok(buckets) = ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.storage,
                    &format!("storage/v1/b?project={proj}"),
                    "items",
                )
                .await
            {
                any_ok = true;
                for b in buckets {
                    let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if let Ok(iam) = ctx
                        .client
                        .get_json(
                            &ctx.client.endpoints.storage,
                            &format!("storage/v1/b/{name}/iam"),
                        )
                        .await
                    {
                        let mut public_roles: Vec<&str> = Vec::new();
                        if let Some(bindings) = iam.get("bindings").and_then(|v| v.as_array()) {
                            for b_item in bindings {
                                let role =
                                    b_item.get("role").and_then(|v| v.as_str()).unwrap_or("");
                                let has_pub = b_item
                                    .get("members")
                                    .and_then(|v| v.as_array())
                                    .map(|ms| {
                                        ms.iter().any(|m| {
                                            matches!(
                                                m.as_str(),
                                                Some("allUsers") | Some("allAuthenticatedUsers")
                                            )
                                        })
                                    })
                                    .unwrap_or(false);
                                if has_pub {
                                    public_roles.push(role);
                                }
                            }
                        } else {
                            let s = iam.to_string();
                            if s.contains("allUsers") || s.contains("allAuthenticatedUsers") {
                                public_roles.push("unknown");
                            }
                        }
                        if !public_roles.is_empty() {
                            let is_static_site = b.get("website").is_some()
                                && public_roles.iter().all(|r| {
                                    *r == "roles/storage.objectViewer"
                                        || *r == "roles/storage.legacyObjectReader"
                                });
                            let res = format!("gs://{name}");
                            ctx.record_public_endpoint(res.clone()).await;
                            findings.push(Finding {
                                resource: res,
                                severity: if is_static_site {
                                    Severity::Medium
                                } else {
                                    Severity::Critical
                                },
                                title: if is_static_site {
                                    "Public static-website GCS bucket (verify no private objects)"
                                        .to_string()
                                } else {
                                    "GCS bucket grants public access".to_string()
                                },
                                detail: format!(
                                    "Bucket gs://{name} grants allUsers/allAuthenticatedUsers (roles: {}).",
                                    public_roles.join(", ")
                                ),
                                remediation: Some(format!(
                                    "gcloud storage buckets update gs://{name} --public-access-prevention"
                                )),
                            });
                        }
                    }
                }
            }
            match ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.run,
                    &format!("v2/projects/{proj}/locations/-/services"),
                    "services",
                )
                .await
            {
                Ok(services) => {
                    any_ok = true;
                    for svc in services {
                        let svc_name = svc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if let Ok(iam) = ctx
                            .client
                            .post_json(
                                &ctx.client.endpoints.run,
                                &format!("v2/{svc_name}:getIamPolicy"),
                                &json!({}),
                            )
                            .await
                        {
                            let mut public_roles: Vec<&str> = Vec::new();
                            if let Some(bindings) = iam.get("bindings").and_then(|v| v.as_array()) {
                                for b_item in bindings {
                                    let role =
                                        b_item.get("role").and_then(|v| v.as_str()).unwrap_or("");
                                    let has_pub = b_item
                                        .get("members")
                                        .and_then(|v| v.as_array())
                                        .map(|ms| {
                                            ms.iter().any(|m| {
                                                matches!(
                                                    m.as_str(),
                                                    Some("allUsers")
                                                        | Some("allAuthenticatedUsers")
                                                )
                                            })
                                        })
                                        .unwrap_or(false);
                                    if has_pub {
                                        public_roles.push(role);
                                    }
                                }
                            } else {
                                let s = iam.to_string();
                                if s.contains("allUsers") || s.contains("allAuthenticatedUsers") {
                                    public_roles.push("unknown");
                                }
                            }
                            if !public_roles.is_empty() {
                                let invoker_only = public_roles.iter().all(|r| {
                                    *r == "roles/run.invoker"
                                        || *r == "roles/cloudfunctions.invoker"
                                });
                                ctx.record_public_endpoint(svc_name.to_string()).await;
                                findings.push(Finding {
                                    resource: svc_name.to_string(),
                                    severity: if invoker_only {
                                        Severity::Medium
                                    } else {
                                        Severity::Critical
                                    },
                                    title: if invoker_only {
                                        "Publicly invokable Cloud Run/Functions endpoint (verify intentional)"
                                            .to_string()
                                    } else {
                                        "Cloud Run service grants public access".to_string()
                                    },
                                    detail: format!(
                                        "Service {svc_name} grants allUsers/allAuthenticatedUsers (roles: {}).",
                                        public_roles.join(", ")
                                    ),
                                    remediation: None,
                                });
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/cloudasset.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No allUsers or allAuthenticatedUsers IAM bindings detected",
        )
    }
}

// ============================================================================
// GCP-04: Personal @gmail.com & External Principals
// ============================================================================
struct Gcp04ExternalPrincipals;

#[async_trait]
impl Check for Gcp04ExternalPrincipals {
    fn id(&self) -> &'static str {
        "GCP-04"
    }
    fn name(&self) -> &'static str {
        "Personal @gmail.com & External Principals"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let privileged_roles = [
            "roles/owner",
            "roles/editor",
            "roles/billing.admin",
            "roles/billing.user",
        ];

        let mut all_bindings: Vec<(String, String, String)> = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        let per_proj = stream::iter(ctx.projects.iter().cloned())
            .map(|proj| async move {
                let path = format!("v3/projects/{proj}:getIamPolicy");
                (
                    proj.clone(),
                    ctx.client
                        .post_json(
                            &ctx.client.endpoints.cloudresourcemanager,
                            &path,
                            &json!({}),
                        )
                        .await,
                )
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        for (proj, res) in per_proj {
            match res {
                Ok(policy) => {
                    any_ok = true;
                    if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                        for b in bindings {
                            let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                            if let Some(members) = b.get("members").and_then(|v| v.as_array()) {
                                for m in members {
                                    let member = m.as_str().unwrap_or("");
                                    ctx.record_iam_binding(format!("{proj}:{role}:{member}"))
                                        .await;
                                    all_bindings.push((
                                        proj.clone(),
                                        role.to_string(),
                                        member.to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/iam.securityReviewer",
                ) {
                    return skip;
                }
            }
        }

        // Infer primary org domain from the most frequent non-gmail user: domain
        let mut domain_counts: HashMap<String, usize> = HashMap::new();
        for (_, _, m) in &all_bindings {
            if let Some(email) = m.strip_prefix("user:") {
                if !email.ends_with("@gmail.com") {
                    if let Some(dom) = email.split('@').nth(1) {
                        *domain_counts.entry(dom.to_string()).or_default() += 1;
                    }
                }
            }
        }
        let primary_domain: Option<String> = domain_counts
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(dom, _)| dom);

        for (proj, role, member) in all_bindings {
            if !privileged_roles.contains(&role.as_str()) {
                continue;
            }
            let is_gmail = member.ends_with("@gmail.com");
            let is_external_user_or_group = match (
                &primary_domain,
                member
                    .strip_prefix("user:")
                    .or_else(|| member.strip_prefix("group:"))
                    .or_else(|| member.strip_prefix("domain:")),
            ) {
                (Some(dom), Some(val)) => val
                    .split('@')
                    .next_back()
                    .map(|d| {
                        let d_low = d.to_lowercase();
                        d_low != *dom && !ctx.trusted_domains.iter().any(|td| td == &d_low)
                    })
                    .unwrap_or(false),
                _ => false,
            };
            let is_cross_project_sa = member
                .strip_prefix("serviceAccount:")
                .and_then(|sa| sa.split_once('@'))
                .map(|(local, host)| {
                    // Exclude Google-managed service agents (e.g. service-<num>@containerregistry.iam.gserviceaccount.com, *@gcp-sa-*.iam.gserviceaccount.com)
                    let is_google_managed = (local.starts_with("service-")
                        && local["service-".len()..]
                            .chars()
                            .all(|c| c.is_ascii_digit()))
                        || host.starts_with("gcp-sa-")
                        || host == "containerregistry.iam.gserviceaccount.com"
                        || host == "compute-system.iam.gserviceaccount.com"
                        || host == "container-engine-robot.iam.gserviceaccount.com";
                    if is_google_managed {
                        return false;
                    }
                    host.strip_suffix(".iam.gserviceaccount.com")
                        .map(|sa_proj| {
                            sa_proj != proj && !ctx.projects.iter().any(|p| p == sa_proj)
                        })
                        .unwrap_or(false)
                })
                .unwrap_or(false);

            if is_gmail || is_external_user_or_group || is_cross_project_sa {
                let lockout_note = if role == "roles/owner" {
                    " WARNING: Verify another active owner/admin exists before removing this binding to avoid project lockout."
                } else {
                    ""
                };
                let is_standalone_gmail_owner = is_gmail
                    && role == "roles/owner"
                    && ctx.orgs.is_empty()
                    && !matches!(ctx.scope, Scope::Org(_));
                let rem = if is_standalone_gmail_owner {
                    format!(
                        "Verify a replacement corporate/Cloud Identity owner exists first, then run: gcloud projects remove-iam-policy-binding {proj} --member='{member}' --role='{role}'"
                    )
                } else {
                    format!(
                        "gcloud projects remove-iam-policy-binding {proj} --member='{member}' --role='{role}'"
                    )
                };
                findings.push(Finding {
                    resource: format!("projects/{proj}"),
                    severity: Severity::Critical,
                    title: if is_gmail {
                        format!("Personal @gmail.com principal holds {role}")
                    } else {
                        format!("External principal holds {role}")
                    },
                    detail: format!(
                        "{member} holds privileged role {role} on project {proj}.{lockout_note}"
                    ),
                    remediation: Some(rem),
                });
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No personal @gmail.com or external principals holding Owner/Editor/Billing roles",
        )
    }
}

// ============================================================================
// GCP-05: Over-Broad actAs & Token Creator
// ============================================================================
struct Gcp05OverbroadActAs;

#[async_trait]
impl Check for Gcp05OverbroadActAs {
    fn id(&self) -> &'static str {
        "GCP-05"
    }
    fn name(&self) -> &'static str {
        "Over-Broad actAs & Token Creator Bindings"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        if ctx.scope != Scope::All {
            let query = urlencoding::encode("policy.role.permissions:iam.serviceAccounts.actAs");
            let path = format!(
                "v1/{}:searchAllIamPolicies?query={query}",
                ctx.scope.resource_name()
            );

            if let Ok(results) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudasset, &path, "results")
                .await
            {
                for item in results {
                    let resource = item
                        .get("resource")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    if let Some(bindings) = item
                        .get("policy")
                        .and_then(|p| p.get("bindings"))
                        .and_then(|b| b.as_array())
                    {
                        for b in bindings {
                            let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                            if role == "roles/iam.serviceAccountUser"
                                || role == "roles/iam.serviceAccountTokenCreator"
                            {
                                findings.push(Finding {
                                    resource: resource.to_string(),
                                    severity: Severity::High,
                                    title: format!("Project/folder-level {role} binding"),
                                    detail: format!(
                                        "{role} is granted at {resource} scope instead of individual service account scope."
                                    ),
                                    remediation: Some(format!(
                                        "Scope {role} to the target service account: gcloud iam service-accounts add-iam-policy-binding <SA_EMAIL> --member=<MEMBER> --role={role}"
                                    )),
                                });
                            }
                        }
                    }
                }
                return finalize_findings(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    findings,
                    "No over-broad project/folder-level actAs or TokenCreator bindings found",
                );
            }
        }

        // Project-level fallback
        let mut any_ok = false;
        let mut last_err = None;
        for proj in &ctx.projects {
            match ctx
                .client
                .post_json(
                    &ctx.client.endpoints.cloudresourcemanager,
                    &format!("v3/projects/{proj}:getIamPolicy"),
                    &json!({}),
                )
                .await
            {
                Ok(policy) => {
                    any_ok = true;
                    if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                        for b in bindings {
                            let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                            if role == "roles/iam.serviceAccountUser"
                                || role == "roles/iam.serviceAccountTokenCreator"
                            {
                                findings.push(Finding {
                                    resource: format!("projects/{proj}"),
                                    severity: Severity::High,
                                    title: format!("Project-level {role} binding"),
                                    detail: format!("{role} granted at projects/{proj} scope."),
                                    remediation: None,
                                });
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/cloudasset.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No over-broad project/folder-level actAs or TokenCreator bindings found",
        )
    }
}

// ============================================================================
// GCP-06: AI APIs Without Billing Budgets
// ============================================================================
struct Gcp06AiWithoutBudget;

#[async_trait]
impl Check for Gcp06AiWithoutBudget {
    fn id(&self) -> &'static str {
        "GCP-06"
    }
    fn name(&self) -> &'static str {
        "Gemini/AI, GPU, Compute & Storage APIs & Billing Guardrails"
    }
    fn category(&self) -> &'static str {
        "AI & Billing Guardrails"
    }
    fn is_quick(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        const AI_APIS: &[&str] = &[
            "generativelanguage.googleapis.com",
            "aiplatform.googleapis.com",
            "cloudaicompanion.googleapis.com",
        ];
        const COMPUTE_APIS: &[&str] = &[
            "compute.googleapis.com",
            "container.googleapis.com",
            "notebooks.googleapis.com",
            "dataproc.googleapis.com",
            "run.googleapis.com",
            "cloudfunctions.googleapis.com",
        ];
        const STORAGE_APIS: &[&str] = &[
            "storage.googleapis.com",
            "storage-component.googleapis.com",
            "bigquery.googleapis.com",
            "sqladmin.googleapis.com",
            "spanner.googleapis.com",
        ];

        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;
        let mut budget_cache: HashMap<String, Result<Vec<Value>, String>> = HashMap::new();

        for proj in &ctx.projects {
            let su_path = format!("v1/projects/{proj}/services?filter=state:ENABLED");
            let services = match ctx
                .client
                .get_paginated(&ctx.client.endpoints.serviceusage, &su_path, "services")
                .await
            {
                Ok(s) => {
                    any_ok = true;
                    s
                }
                Err(e) if e.is_permission_or_disabled() => {
                    last_err = Some(e);
                    continue;
                }
                Err(_) => continue,
            };

            let mut ai_enabled: Vec<String> = Vec::new();
            let mut compute_enabled: Vec<String> = Vec::new();
            let mut storage_enabled: Vec<String> = Vec::new();

            for svc in &services {
                let name = svc
                    .get("config")
                    .and_then(|c| c.get("name"))
                    .and_then(|v| v.as_str())
                    .or_else(|| svc.get("name").and_then(|v| v.as_str()))
                    .unwrap_or("");
                let short = name.rsplit('/').next().unwrap_or(name);
                if !short.is_empty() {
                    ctx.record_enabled_api(format!("{proj}:{short}")).await;
                }
                if AI_APIS.contains(&short) {
                    ai_enabled.push(short.to_string());
                } else if COMPUTE_APIS.contains(&short) {
                    compute_enabled.push(short.to_string());
                } else if STORAGE_APIS.contains(&short) {
                    storage_enabled.push(short.to_string());
                }
            }

            if ai_enabled.is_empty() && compute_enabled.is_empty() && storage_enabled.is_empty() {
                continue;
            }

            let mut cat_parts = Vec::new();
            if !ai_enabled.is_empty() {
                cat_parts.push(format!("Gemini/AI: {}", ai_enabled.join(", ")));
            }
            if !compute_enabled.is_empty() {
                cat_parts.push(format!("Compute/GPU: {}", compute_enabled.join(", ")));
            }
            if !storage_enabled.is_empty() {
                cat_parts.push(format!("Storage/Data: {}", storage_enabled.join(", ")));
            }
            let enabled_summary = cat_parts.join("; ");
            let has_ai = !ai_enabled.is_empty();

            let billing_path = format!("v1/projects/{proj}/billingInfo");
            let billing_info = match ctx
                .client
                .get_json(&ctx.client.endpoints.cloudbilling, &billing_path)
                .await
            {
                Ok(b) => b,
                Err(e) if e.is_permission_or_disabled() => {
                    last_err = Some(e.clone());
                    findings.push(Finding {
                        resource: format!("projects/{proj}"),
                        severity: Severity::Medium,
                        title: "High-spend/Gemini APIs enabled; billing status unverifiable"
                            .to_string(),
                        detail: format!(
                            "Enabled: [{enabled_summary}] | Billing: unverifiable ({e})"
                        ),
                        remediation: Some(
                            "Grant roles/billing.viewer to verify billing budgets and spend caps."
                                .to_string(),
                        ),
                    });
                    continue;
                }
                Err(_) => continue,
            };

            let billing_account = billing_info
                .get("billingAccountName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let billing_enabled = !billing_account.is_empty()
                && billing_info
                    .get("billingEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

            if !billing_enabled {
                if has_ai {
                    findings.push(Finding {
                        resource: format!("projects/{proj}"),
                        severity: Severity::Info,
                        title: "Gemini/AI APIs enabled (billing disabled / free tier)".to_string(),
                        detail: format!(
                            "Enabled: [{enabled_summary}] | Billing: DISABLED (no paid spend possible)"
                        ),
                        remediation: None,
                    });
                }
                continue;
            }

            if !budget_cache.contains_key(billing_account) {
                let budgets_path = format!("v1/{billing_account}/budgets");
                let res = ctx
                    .client
                    .get_paginated(
                        &ctx.client.endpoints.billingbudgets,
                        &budgets_path,
                        "budgets",
                    )
                    .await
                    .map_err(|e| e.to_string());
                budget_cache.insert(billing_account.to_string(), res);
            }

            let budgets = match budget_cache.get(billing_account) {
                Some(Ok(b)) => b,
                Some(Err(err_str)) => {
                    findings.push(Finding {
                        resource: format!("projects/{proj}"),
                        severity: Severity::Medium,
                        title: "Gemini/AI or high-spend APIs enabled; billing budgets unverifiable"
                            .to_string(),
                        detail: format!(
                            "Enabled: [{enabled_summary}] | Billing: {billing_account} (ACTIVE) | Budgets: unverifiable (missing roles/billing.viewer or billingbudgets.googleapis.com: {err_str})"
                        ),
                        remediation: Some(format!(
                            "Grant roles/billing.viewer on {billing_account} to verify budget alerts and kill-switches."
                        )),
                    });
                    continue;
                }
                None => continue,
            };

            let proj_ref = format!("projects/{proj}");
            let proj_num_ref = ctx
                .project_numbers
                .get(proj)
                .map(|n| format!("projects/{n}"));
            let applicable: Vec<&Value> = budgets
                .iter()
                .filter(|b| {
                    let projs = b
                        .get("budgetFilter")
                        .and_then(|f| f.get("projects"))
                        .and_then(|p| p.as_array());
                    match projs {
                        None => true,
                        Some(arr) if arr.is_empty() => true,
                        Some(arr) => arr.iter().any(|v| {
                            v.as_str()
                                .map(|s| {
                                    s == proj_ref
                                        || proj_num_ref
                                            .as_deref()
                                            .map(|nr| s == nr)
                                            .unwrap_or(false)
                                })
                                .unwrap_or(false)
                        }),
                    }
                })
                .collect();

            if applicable.is_empty() {
                let acct_id = billing_account
                    .rsplit('/')
                    .next()
                    .unwrap_or(billing_account);
                findings.push(Finding {
                    resource: format!("projects/{proj}"),
                    severity: Severity::High,
                    title: if has_ai {
                        "Gemini/AI APIs enabled with NO billing budget".to_string()
                    } else {
                        "High-spend APIs (Compute/GPU/Storage) enabled with NO billing budget"
                            .to_string()
                    },
                    detail: format!(
                        "Enabled: [{enabled_summary}] | Billing: {billing_account} (ACTIVE) | Budgets: NONE (0) | Auto-cap/Kill-switch: NONE"
                    ),
                    remediation: Some(format!(
                        "gcloud billing budgets create --billing-account={acct_id} --display-name='GCP Spend Guardrail' --budget-amount=100USD"
                    )),
                });
                continue;
            }

            let mut has_pubsub_killswitch = false;
            let mut budget_summaries = Vec::new();
            for b in &applicable {
                let b_name = b
                    .get("displayName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unnamed-budget");
                let amount_str =
                    if let Some(spec) = b.get("amount").and_then(|a| a.get("specifiedAmount")) {
                        let units = spec.get("units").and_then(|v| v.as_str()).unwrap_or("?");
                        let curr = spec
                            .get("currencyCode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("USD");
                        format!("{units} {curr}")
                    } else if b
                        .get("amount")
                        .and_then(|a| a.get("lastPeriodAmount"))
                        .is_some()
                    {
                        "last-period".to_string()
                    } else {
                        "unknown-amount".to_string()
                    };
                let thresholds: Vec<String> = b
                    .get("thresholdRules")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|r| r.get("thresholdPercent").and_then(|p| p.as_f64()))
                            .map(|p| format!("{}%", (p * 100.0).round() as i64))
                            .collect()
                    })
                    .unwrap_or_default();
                let thresh_str = if thresholds.is_empty() {
                    "no thresholds".to_string()
                } else {
                    thresholds.join("/")
                };
                let pubsub = b
                    .get("notificationsRule")
                    .and_then(|n| n.get("pubsubTopic"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                if pubsub.is_some() {
                    has_pubsub_killswitch = true;
                }
                budget_summaries.push(format!("{b_name} ({amount_str}, {thresh_str})"));
            }
            let budgets_desc = budget_summaries.join("; ");

            if !has_pubsub_killswitch {
                let sev = if has_ai || !compute_enabled.is_empty() {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                findings.push(Finding {
                    resource: format!("projects/{proj}"),
                    severity: sev,
                    title: if has_ai {
                        "Gemini/AI & high-spend APIs have alert-only budget (no auto-cap kill-switch)"
                            .to_string()
                    } else {
                        "High-spend APIs have alert-only budget (no auto-cap kill-switch)"
                            .to_string()
                    },
                    detail: format!(
                        "Enabled: [{enabled_summary}] | Billing: {billing_account} | Budgets: {budgets_desc} | Auto-cap/Kill-switch: NONE (email alerts only; GCP budgets do not stop spend automatically)"
                    ),
                    remediation: Some(
                        "Wire a Pub/Sub kill-switch to your budget and set Service Usage quota ceilings (run --profile full for GCP-07)."
                            .to_string(),
                    ),
                });
            } else if has_ai {
                findings.push(Finding {
                    resource: format!("projects/{proj}"),
                    severity: Severity::Info,
                    title: "Gemini/AI APIs enabled with billing budget + Pub/Sub kill-switch"
                        .to_string(),
                    detail: format!(
                        "Enabled: [{enabled_summary}] | Billing: {billing_account} | Budgets: {budgets_desc} | Auto-cap/Kill-switch: Pub/Sub configured"
                    ),
                    remediation: None,
                });
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/serviceusage.serviceUsageViewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Gemini/AI and high-spend projects have billing budgets and kill-switch protections",
        )
    }
}

// ============================================================================
// GCP-07: Vertex AI Quota Ceiling Audit
// ============================================================================
struct Gcp07VertexQuotaCeiling;

#[async_trait]
impl Check for Gcp07VertexQuotaCeiling {
    fn id(&self) -> &'static str {
        "GCP-07"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Vertex AI Quota Ceiling Audit"
    }
    fn category(&self) -> &'static str {
        "AI & Billing Guardrails"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let targets = [
                (
                    "aiplatform.googleapis.com",
                    "aiplatform.googleapis.com/generate_content_requests_per_minute_per_project_per_base_model",
                    "1/min/{project}/{base_model}",
                    "Vertex AI",
                ),
                (
                    "generativelanguage.googleapis.com",
                    "generativelanguage.googleapis.com/generate_content_requests_per_minute_per_project_per_model",
                    "1/min/{project}/{model}",
                    "Gemini Developer API",
                ),
            ];

            for (svc_name, metric, unit, label) in targets {
                let svc_path = format!("v1/projects/{proj}/services/{svc_name}");
                match ctx
                    .client
                    .get_json(&ctx.client.endpoints.serviceusage, &svc_path)
                    .await
                {
                    Ok(v) => {
                        any_ok = true;
                        if v.get("state").and_then(|s| s.as_str()) != Some("ENABLED") {
                            continue;
                        }
                    }
                    Err(e) if e.is_permission_or_disabled() => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(_) => continue,
                }

                let path = format!(
                    "v1beta1/projects/{proj}/services/{svc_name}/consumerQuotaMetrics/{}/limits/{}/consumerOverrides",
                    urlencoding::encode(metric),
                    urlencoding::encode(unit)
                );
                match ctx
                    .client
                    .get_json(&ctx.client.endpoints.serviceusage, &path)
                    .await
                {
                    Ok(val) => {
                        let has_override = val
                            .get("overrides")
                            .and_then(|v| v.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        if !has_override {
                            findings.push(Finding {
                                resource: format!("projects/{proj}/services/{svc_name}"),
                                severity: Severity::Medium,
                                title: format!("No custom {label} RPM quota ceiling configured"),
                                detail: format!(
                                    "Project {proj} uses default {label} generate_content RPM limits without a consumer quota override."
                                ),
                                remediation: Some(format!(
                                    "gcloud alpha services quota update --service={svc_name} --consumer=projects/{proj} --metric={metric} --unit={unit} --value=60"
                                )),
                            });
                        }
                    }
                    Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                    Err(_) => {}
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/serviceusage.serviceUsageViewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "Vertex AI consumer quota ceilings are configured",
        )
    }
}

// ============================================================================
// GCP-08: Cloud Build -> GKE Pivot Risk
// ============================================================================
struct Gcp08CloudBuildGkePivot;

#[async_trait]
impl Check for Gcp08CloudBuildGkePivot {
    fn id(&self) -> &'static str {
        "GCP-08"
    }
    fn name(&self) -> &'static str {
        "Cloud Build to GKE Pivot Risk"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let risky_roles = ["roles/editor", "roles/owner", "roles/container.developer"];

        let per_proj = stream::iter(ctx.projects.iter().cloned())
            .map(|proj| async move {
                let path = format!("v3/projects/{proj}:getIamPolicy");
                (
                    proj.clone(),
                    ctx.client
                        .post_json(
                            &ctx.client.endpoints.cloudresourcemanager,
                            &path,
                            &json!({}),
                        )
                        .await,
                )
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut any_ok = false;
        let mut last_err = None;
        for (proj, res) in per_proj {
            match res {
                Ok(policy) => {
                    any_ok = true;
                    if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                        for b in bindings {
                            let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                            if !risky_roles.contains(&role) {
                                continue;
                            }
                            if let Some(members) = b.get("members").and_then(|v| v.as_array()) {
                                for m in members {
                                    let member = m.as_str().unwrap_or("");
                                    if member.ends_with("@cloudbuild.gserviceaccount.com") {
                                        findings.push(Finding {
                                            resource: format!("projects/{proj}"),
                                            severity: Severity::High,
                                            title: format!("Default Cloud Build SA holds {role}"),
                                            detail: format!(
                                                "{member} holds {role} in {proj}, enabling CI/CD-to-GKE/project privilege pivot."
                                            ),
                                            remediation: Some(format!(
                                                "gcloud projects remove-iam-policy-binding {proj} --member='{member}' --role='{role}'"
                                            )),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/iam.securityReviewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "Default Cloud Build SA does not hold Editor/Owner/Container Developer roles",
        )
    }
}

// ============================================================================
// GCP-09: GCS Ransomware & Leak Readiness
// ============================================================================
struct Gcp09GcsReadiness;

#[async_trait]
impl Check for Gcp09GcsReadiness {
    fn id(&self) -> &'static str {
        "GCP-09"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "GCS Ransomware & Leak Readiness"
    }
    fn category(&self) -> &'static str {
        "Storage & Encryption"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let per_proj = stream::iter(ctx.projects.iter().cloned())
            .map(|proj| async move {
                let path = format!("storage/v1/b?project={proj}");
                (
                    proj.clone(),
                    ctx.client
                        .get_paginated(&ctx.client.endpoints.storage, &path, "items")
                        .await,
                )
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut any_ok = false;
        let mut last_err = None;
        for (proj, res) in per_proj {
            match res {
                Ok(buckets) => {
                    any_ok = true;
                    for b in buckets {
                        let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                        let iam_cfg = b.get("iamConfiguration");
                        let ubla = iam_cfg
                            .and_then(|c| c.get("uniformBucketLevelAccess"))
                            .and_then(|u| u.get("enabled"))
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let pap = iam_cfg
                            .and_then(|c| c.get("publicAccessPrevention"))
                            .and_then(|v| v.as_str())
                            == Some("enforced");
                        let soft_delete = b
                            .get("softDeletePolicy")
                            .and_then(|s| s.get("retentionDurationSeconds"))
                            .and_then(|v| {
                                v.as_str()
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .or_else(|| v.as_u64())
                            })
                            .unwrap_or(0)
                            > 0;

                        if !ubla || !pap || !soft_delete {
                            let mut missing = Vec::new();
                            if !ubla {
                                missing.push("Uniform Bucket-Level Access");
                            }
                            if !pap {
                                missing.push("Public Access Prevention");
                            }
                            if !soft_delete {
                                missing.push("Soft Delete");
                            }
                            findings.push(Finding {
                                resource: format!("gs://{name}"),
                                severity: Severity::High,
                                title: format!("GCS bucket missing: {}", missing.join(", ")),
                                detail: format!(
                                    "Bucket gs://{name} in {proj} is missing {}.",
                                    missing.join(", ")
                                ),
                                remediation: Some(format!(
                                    "gcloud storage buckets update gs://{name} --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=7d"
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/storage.admin or storage.buckets.list",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All GCS buckets have UBLA, Public Access Prevention, and Soft Delete enabled",
        )
    }
}

// ============================================================================
// GCP-10: KMS Separation of Duties & Delay
// ============================================================================
struct Gcp10KmsDelayAndSod;

#[async_trait]
impl Check for Gcp10KmsDelayAndSod {
    fn id(&self) -> &'static str {
        "GCP-10"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "KMS Separation of Duties & Destruction Delay"
    }
    fn category(&self) -> &'static str {
        "Storage & Encryption"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            // Enumerate KMS locations first (Cloud KMS does not support locations/-)
            let loc_path = format!("v1/projects/{proj}/locations");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudkms, &loc_path, "locations")
                .await
            {
                Ok(locs) => {
                    any_ok = true;
                    for loc in locs {
                        let loc_name = loc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if loc_name.is_empty() {
                            continue;
                        }
                        let rings_path = format!("v1/{loc_name}/keyRings");
                        if let Ok(rings) = ctx
                            .client
                            .get_paginated(&ctx.client.endpoints.cloudkms, &rings_path, "keyRings")
                            .await
                        {
                            for ring in rings {
                                let ring_name =
                                    ring.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let keys_path = format!("v1/{ring_name}/cryptoKeys");
                                if let Ok(keys) = ctx
                                    .client
                                    .get_paginated(
                                        &ctx.client.endpoints.cloudkms,
                                        &keys_path,
                                        "cryptoKeys",
                                    )
                                    .await
                                {
                                    for k in keys {
                                        let kname =
                                            k.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                        let delay_secs = k
                                            .get("destroyScheduledDuration")
                                            .and_then(|v| v.as_str())
                                            .and_then(|s| s.strip_suffix('s'))
                                            .and_then(|s| s.parse::<u64>().ok())
                                            .unwrap_or(0);
                                        if delay_secs < 30 * 86400 {
                                            findings.push(Finding {
                                                resource: kname.to_string(),
                                                severity: Severity::Medium,
                                                title: "KMS key destruction delay < 30 days"
                                                    .to_string(),
                                                detail: format!(
                                                    "KMS key {kname} has destroyScheduledDuration={}s (<30d).",
                                                    delay_secs
                                                ),
                                                remediation: Some(format!(
                                                    "Configure a >=30d destruction delay on new key versions for {kname}"
                                                )),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }

            // Separation of Duties: overlapping roles/storage.admin + roles/cloudkms.admin
            if let Ok(policy) = ctx
                .client
                .post_json(
                    &ctx.client.endpoints.cloudresourcemanager,
                    &format!("v3/projects/{proj}:getIamPolicy"),
                    &json!({}),
                )
                .await
            {
                let mut storage_admins = HashSet::new();
                let mut kms_admins = HashSet::new();
                if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                    for b in bindings {
                        let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(members) = b.get("members").and_then(|v| v.as_array()) {
                            for m in members {
                                if let Some(ms) = m.as_str() {
                                    if role == "roles/storage.admin" {
                                        storage_admins.insert(ms.to_string());
                                    } else if role == "roles/cloudkms.admin" {
                                        kms_admins.insert(ms.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                for overlap in storage_admins.intersection(&kms_admins) {
                    findings.push(Finding {
                        resource: format!("projects/{proj}"),
                        severity: Severity::High,
                        title: format!("KMS/Storage Separation of Duties overlap for {overlap}"),
                        detail: format!(
                            "{overlap} holds both roles/storage.admin and roles/cloudkms.admin on {proj}."
                        ),
                        remediation: Some(format!(
                            "Separate storage and KMS administration duties for {overlap} on {proj}"
                        )),
                    });
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/cloudkms.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "KMS key destruction delays are >= 30 days and Separation of Duties is intact",
        )
    }
}

// ============================================================================
// GCP-11: Audit Log Immutability
// ============================================================================
struct Gcp11AuditLogImmutability;

#[async_trait]
impl Check for Gcp11AuditLogImmutability {
    fn id(&self) -> &'static str {
        "GCP-11"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Audit Log Immutability & Central Sink"
    }
    fn category(&self) -> &'static str {
        "Logging & Detection"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let parent = match &ctx.scope {
            Scope::All => {
                if let Some(org) = ctx.orgs.first() {
                    format!("organizations/{org}")
                } else if let Some(proj) = ctx.projects.first() {
                    format!("projects/{proj}")
                } else {
                    return CheckResult::skipped(
                        self.id(),
                        self.name(),
                        self.category(),
                        self.blast_radius(),
                        "No organization or project available for Audit Log check",
                    );
                }
            }
            _ => ctx.scope.resource_name(),
        };
        let sinks_path = format!("v2/{parent}/sinks");
        let mut findings = Vec::new();

        match ctx
            .client
            .get_paginated(&ctx.client.endpoints.logging, &sinks_path, "sinks")
            .await
        {
            Ok(sinks) => {
                // Ignore built-in _Required and _Default sinks
                let has_central_sink = sinks.iter().any(|s| {
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let dest = s.get("destination").and_then(|v| v.as_str()).unwrap_or("");
                    name != "_Required" && name != "_Default" && !dest.is_empty()
                });
                if !has_central_sink {
                    findings.push(Finding {
                        resource: parent.clone(),
                        severity: Severity::Medium,
                        title: "No centralized Audit Log sink configured".to_string(),
                        detail: format!(
                            "No custom Cloud Logging sink found on {parent} exporting Admin Activity logs to a separate logging project/bucket."
                        ),
                        remediation: Some(
                            "gcloud logging sinks create central-audit-sink logging.googleapis.com/projects/<LOG_PROJECT>/locations/global/buckets/_Default --log-filter='logName:\"cloudaudit.googleapis.com\"'".to_string()
                        ),
                    });
                }
            }
            Err(e) => {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &e,
                    "roles/logging.viewer",
                ) {
                    return skip;
                }
            }
        }

        // Check log bucket retention lock
        let buckets_path = format!("v2/{parent}/locations/-/buckets");
        if let Ok(buckets) = ctx
            .client
            .get_paginated(&ctx.client.endpoints.logging, &buckets_path, "buckets")
            .await
        {
            let any_locked = buckets
                .iter()
                .any(|b| b.get("locked").and_then(|v| v.as_bool()) == Some(true));
            if !buckets.is_empty() && !any_locked {
                findings.push(Finding {
                    resource: parent,
                    severity: Severity::Medium,
                    title: "Audit Log bucket retention is not locked".to_string(),
                    detail: "Cloud Logging buckets do not have locked=true retention enabled."
                        .to_string(),
                    remediation: Some(
                        "gcloud logging buckets update _Default --location=global --locked --retention-days=365".to_string(),
                    ),
                });
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "Centralized audit log sink and locked retention are configured",
        )
    }
}

// ============================================================================
// GCP-12: 7-Day Active Abuse Triage
// ============================================================================
struct Gcp12SevenDayAbuseTriage;

#[async_trait]
impl Check for Gcp12SevenDayAbuseTriage {
    fn id(&self) -> &'static str {
        "GCP-12"
    }
    fn name(&self) -> &'static str {
        "7-Day Active Abuse Triage"
    }
    fn category(&self) -> &'static str {
        "Logging & Detection"
    }
    fn is_quick(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let since = (Utc::now() - Duration::days(7)).to_rfc3339();
        let filter = format!(
            "logName:\"cloudaudit.googleapis.com%2Factivity\" AND timestamp>=\"{since}\" AND protoPayload.methodName:(\"CreateServiceAccountKey\" OR \"UploadServiceAccountKey\" OR \"UpdateProjectBillingInfo\" OR \"EnableService\" OR \"BatchEnableServices\" OR \"DestroyCryptoKeyVersion\" OR \"CreateWorkloadIdentityPoolProvider\" OR \"SetIamPolicy\" OR \"ApiKeys.CreateKey\")"
        );
        let res_names: Vec<String> = if ctx.scope == Scope::All {
            ctx.projects
                .iter()
                .map(|p| format!("projects/{p}"))
                .collect()
        } else {
            vec![ctx.scope.resource_name()]
        };
        let body = json!({
            "resourceNames": res_names,
            "filter": filter,
            "pageSize": 100
        });

        let mut findings = Vec::new();
        match ctx
            .client
            .post_paginated(
                &ctx.client.endpoints.logging,
                "v2/entries:list",
                &body,
                "entries",
            )
            .await
        {
            Ok(entries) => {
                // Deduplicate by (actor, method) -> (count, last_ip, any_ioc_hit)
                let mut grouped: HashMap<(String, String), (usize, String, bool)> = HashMap::new();
                for entry in entries {
                    let method = entry
                        .pointer("/protoPayload/methodName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    // Narrow EnableService / BatchEnableServices to AI APIs
                    if method.contains("EnableService") {
                        let req_str = entry
                            .pointer("/protoPayload/request")
                            .map(|v| v.to_string())
                            .unwrap_or_default();
                        if !req_str.contains("aiplatform")
                            && !req_str.contains("generativelanguage")
                        {
                            continue;
                        }
                    }
                    // Narrow SetIamPolicy to privileged/public additions when delta/bindings are present
                    if method.contains("SetIamPolicy") {
                        let deltas = entry
                            .pointer("/protoPayload/serviceData/policyDelta/bindingDeltas")
                            .and_then(|v| v.as_array());
                        let req_bindings = entry
                            .pointer("/protoPayload/request/policy/bindings")
                            .and_then(|v| v.as_array());
                        let is_risky_iam = if let Some(d_arr) = deltas {
                            d_arr.iter().any(|d| {
                                let action = d.get("action").and_then(|v| v.as_str()).unwrap_or("");
                                let role = d.get("role").and_then(|v| v.as_str()).unwrap_or("");
                                let member = d.get("member").and_then(|v| v.as_str()).unwrap_or("");
                                action == "ADD"
                                    && (member == "allUsers"
                                        || member == "allAuthenticatedUsers"
                                        || member.ends_with("@gmail.com")
                                        || matches!(
                                            role,
                                            "roles/owner"
                                                | "roles/editor"
                                                | "roles/iam.securityAdmin"
                                                | "roles/resourcemanager.organizationAdmin"
                                        ))
                            })
                        } else if let Some(b_arr) = req_bindings {
                            b_arr.iter().any(|b| {
                                let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                                let members = b
                                    .get("members")
                                    .and_then(|v| v.as_array())
                                    .map(|m| {
                                        m.iter().any(|x| {
                                            let ms = x.as_str().unwrap_or("");
                                            ms == "allUsers"
                                                || ms == "allAuthenticatedUsers"
                                                || ms.ends_with("@gmail.com")
                                        })
                                    })
                                    .unwrap_or(false);
                                members
                                    || matches!(
                                        role,
                                        "roles/owner"
                                            | "roles/editor"
                                            | "roles/iam.securityAdmin"
                                            | "roles/resourcemanager.organizationAdmin"
                                    )
                            })
                        } else {
                            true
                        };
                        if !is_risky_iam {
                            continue;
                        }
                    }

                    let actor = entry
                        .pointer("/protoPayload/authenticationInfo/principalEmail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let ip = entry
                        .pointer("/protoPayload/requestMetadata/callerIp")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ioc_hit = ctx
                        .ioc_feed
                        .as_ref()
                        .map(|f| f.match_ip(&ip))
                        .unwrap_or(false);

                    let ent = grouped.entry((actor, method.to_string())).or_insert((
                        0,
                        ip.clone(),
                        false,
                    ));
                    ent.0 += 1;
                    if !ip.is_empty() {
                        ent.1 = ip;
                    }
                    if ioc_hit {
                        ent.2 = true;
                    }
                }

                for ((actor, method), (count, ip, ioc_hit)) in grouped {
                    let sev = if ioc_hit {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let count_note = if count > 1 {
                        format!(" ({count} events in 7d)")
                    } else {
                        String::new()
                    };
                    findings.push(Finding {
                        resource: format!("auditLog:{method}"),
                        severity: sev,
                        title: if ioc_hit {
                            format!("IOC IP {ip} executed {method}{count_note}")
                        } else {
                            format!("High-risk control-plane event: {method}{count_note}")
                        },
                        detail: format!(
                            "Actor {actor} (IP: {ip}) invoked {method} in the last 7 days{count_note}."
                        ),
                        remediation: Some(format!(
                            "gcloud logging read 'protoPayload.methodName:\"{method}\"' --freshness=7d"
                        )),
                    });
                }
            }
            Err(e) => {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &e,
                    "roles/logging.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No high-risk SA key, billing, AI-enablement, or KMS destruction events in last 7 days",
        )
    }
}

// ============================================================================
// GCP-13: Unrestricted GCP API Keys
// ============================================================================
struct Gcp13UnrestrictedApiKeys;

#[async_trait]
impl Check for Gcp13UnrestrictedApiKeys {
    fn id(&self) -> &'static str {
        "GCP-13"
    }
    fn name(&self) -> &'static str {
        "Unrestricted GCP API Keys"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        true
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("v2/projects/{proj}/locations/global/keys");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.apikeys, &path, "keys")
                .await
            {
                Ok(keys) => {
                    any_ok = true;
                    for k in keys {
                        let name = k.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                        let restrictions = k.get("restrictions");
                        let has_api_targets = restrictions
                            .and_then(|r| r.get("apiTargets"))
                            .and_then(|a| a.as_array())
                            .map(|a| !a.is_empty())
                            .unwrap_or(false);
                        let has_client_restriction = restrictions
                            .map(|r| {
                                r.get("browserKeyRestrictions").is_some()
                                    || r.get("serverKeyRestrictions").is_some()
                                    || r.get("androidKeyRestrictions").is_some()
                                    || r.get("iosKeyRestrictions").is_some()
                            })
                            .unwrap_or(false);

                        if !has_api_targets || !has_client_restriction {
                            findings.push(Finding {
                                resource: name.to_string(),
                                severity: Severity::High,
                                title: "Unrestricted GCP API Key".to_string(),
                                detail: format!(
                                    "API key {name} lacks full API target and IP/referrer restrictions."
                                ),
                                remediation: Some(format!(
                                    "Restrict key {name} to required APIs and clients: gcloud services api-keys update {name} --api-target=service=<REQUIRED_API> --allowed-ips=<IP_OR_CIDR> (or --allowed-referrers=<URL>; use --append to preserve existing targets)"
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/serviceusage.apiKeysViewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All GCP API keys have API target and client restrictions",
        )
    }
}

// ============================================================================
// GCP-14: Cloud Run Untrusted Public Images & Egress
// ============================================================================
struct Gcp14CloudRunImagesAndEgress;

#[async_trait]
impl Check for Gcp14CloudRunImagesAndEgress {
    fn id(&self) -> &'static str {
        "GCP-14"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Cloud Run Untrusted Images & Egress"
    }
    fn category(&self) -> &'static str {
        "Compute & Serverless"
    }
    fn is_quick(&self) -> bool {
        true
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("v2/projects/{proj}/locations/-/services");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.run, &path, "services")
                .await
            {
                Ok(services) => {
                    any_ok = true;
                    for svc in services {
                        let svc_name = svc
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let containers = svc
                            .pointer("/template/containers")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        for c in containers {
                            let img = c.get("image").and_then(|v| v.as_str()).unwrap_or("");
                            if !img.is_empty() {
                                ctx.record_cloud_run_image(img.to_string()).await;
                            }
                            let lower = img.to_lowercase();
                            let ioc_hit = ctx
                                .ioc_feed
                                .as_ref()
                                .map(|f| f.match_image(img))
                                .unwrap_or(false);
                            let proxy_hit = lower.contains("vless")
                                || lower.contains("cliproxyapi")
                                || lower.contains("cpamp");
                            let registry_host = img.split('/').next().unwrap_or("");
                            let is_official_google = img.starts_with("us-docker.pkg.dev/cloudrun/")
                                || img.starts_with("gcr.io/cloudrun/")
                                || img.starts_with("gcr.io/google-containers/")
                                || ctx.trusted_registries.iter().any(|p| img.starts_with(p));
                            let is_trusted_host = is_official_google
                                || registry_host == "gcr.io"
                                || registry_host.ends_with(".gcr.io")
                                || registry_host.ends_with(".pkg.dev");
                            let is_cross_project_ar = !is_official_google
                                && registry_host.ends_with(".pkg.dev")
                                && !ctx.projects.is_empty()
                                && {
                                    let ar_proj = img.split('/').nth(1).unwrap_or("");
                                    !ctx.projects.iter().any(|p| p == ar_proj)
                                };
                            if ioc_hit || proxy_hit || !is_trusted_host || is_cross_project_ar {
                                findings.push(Finding {
                                    resource: svc_name.to_string(),
                                    severity: if ioc_hit || proxy_hit {
                                        Severity::Critical
                                    } else if is_cross_project_ar {
                                        Severity::Low
                                    } else {
                                        Severity::High
                                    },
                                    title: if ioc_hit {
                                        format!("IOC-matched Cloud Run image: {img}")
                                    } else if proxy_hit {
                                        format!("Known proxy/relay Cloud Run image: {img}")
                                    } else if is_cross_project_ar {
                                        format!("Cloud Run image from external Artifact Registry project: {img}")
                                    } else {
                                        format!("Untrusted public Cloud Run image: {img}")
                                    },
                                    detail: format!(
                                        "Cloud Run service {svc_name} uses image {img} outside trusted Artifact Registry / GCR."
                                    ),
                                    remediation: Some(format!(
                                        "Mirror and deploy {img} from Artifact Registry (*-docker.pkg.dev) or pass --trusted-registries"
                                    )),
                                });
                            }
                        }

                        let ingress = svc.get("ingress").and_then(|v| v.as_str()).unwrap_or("");
                        let has_vpc_access = svc.pointer("/template/vpcAccess").is_some();
                        if !has_vpc_access && ingress != "INGRESS_TRAFFIC_INTERNAL_ONLY" {
                            findings.push(Finding {
                                resource: svc_name.to_string(),
                                severity: Severity::Low,
                                title: "Cloud Run service missing Direct VPC Egress / Cloud NAT"
                                    .to_string(),
                                detail: format!(
                                    "Service {svc_name} has no vpcAccess configured for egress control."
                                ),
                                remediation: Some(format!(
                                    "gcloud run services update {} --vpc-egress=all-traffic --network=<VPC> --subnet=<SUBNET>",
                                    svc_name.rsplit('/').next().unwrap_or(svc_name)
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/run.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Cloud Run services use Artifact Registry images and VPC egress",
        )
    }
}

// ============================================================================
// GCP-15: VPC Service Controls Around Vertex AI & GCS
// ============================================================================
struct Gcp15VpcServiceControls;

#[async_trait]
impl Check for Gcp15VpcServiceControls {
    fn id(&self) -> &'static str {
        "GCP-15"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "VPC Service Controls (VPC-SC) Coverage"
    }
    fn category(&self) -> &'static str {
        "Network & Perimeter"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let org_parent = match &ctx.scope {
            Scope::Org(id) => format!("organizations/{id}"),
            Scope::All if !ctx.orgs.is_empty() => format!("organizations/{}", ctx.orgs[0]),
            _ => {
                return CheckResult::skipped(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    "VPC-SC Access Context Manager requires an Organization (--org <id>). Project-level fallback: enforce GCS PAP/UBLA (GCP-09), API key restrictions (GCP-13), and VPC firewall hardening (GCP-24).",
                );
            }
        };

        let mut findings = Vec::new();
        let path = format!("v1/accessPolicies?parent={org_parent}");
        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.accesscontextmanager,
                &path,
                "accessPolicies",
            )
            .await
        {
            Ok(policies) => {
                if policies.is_empty() {
                    findings.push(Finding {
                        resource: org_parent,
                        severity: Severity::Medium,
                        title: "No VPC Service Controls access policy found".to_string(),
                        detail: "No Access Context Manager policies / VPC-SC perimeters protect Vertex AI or GCS.".to_string(),
                        remediation: Some(
                            "Create an Access Context Manager policy and VPC-SC perimeter around aiplatform.googleapis.com and storage.googleapis.com"
                                .to_string(),
                        ),
                    });
                } else {
                    let mut protected_services = HashSet::new();
                    for pol in &policies {
                        if let Some(pol_name) = pol.get("name").and_then(|v| v.as_str()) {
                            let perim_path = format!("v1/{pol_name}/servicePerimeters");
                            if let Ok(perims) = ctx
                                .client
                                .get_paginated(
                                    &ctx.client.endpoints.accesscontextmanager,
                                    &perim_path,
                                    "servicePerimeters",
                                )
                                .await
                            {
                                for p in perims {
                                    if let Some(svcs) = p
                                        .pointer("/status/restrictedServices")
                                        .and_then(|v| v.as_array())
                                    {
                                        for s in svcs {
                                            if let Some(st) = s.as_str() {
                                                protected_services.insert(st.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !protected_services.contains("aiplatform.googleapis.com")
                        && !protected_services.contains("storage.googleapis.com")
                    {
                        findings.push(Finding {
                            resource: org_parent,
                            severity: Severity::Medium,
                            title: "VPC-SC perimeters do not restrict Vertex AI or GCS".to_string(),
                            detail: "Existing Access Context Manager perimeters do not include aiplatform.googleapis.com or storage.googleapis.com.".to_string(),
                            remediation: Some(
                                "Add aiplatform.googleapis.com and storage.googleapis.com to your VPC-SC service perimeter"
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
            Err(e) => {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &e,
                    "roles/accesscontextmanager.policyReader",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "VPC Service Controls perimeter protects Vertex AI / GCS",
        )
    }
}

// ============================================================================
// GCP-16: GCE Public IP + Default Compute SA + Broad Scope
// ============================================================================
struct Gcp16GcePublicIpDefaultSa;

#[async_trait]
impl Check for Gcp16GcePublicIpDefaultSa {
    fn id(&self) -> &'static str {
        "GCP-16"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "GCE Public IP + Default Compute SA + Broad Scope"
    }
    fn category(&self) -> &'static str {
        "Compute & Serverless"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("compute/v1/projects/{proj}/aggregated/instances");
            match ctx
                .client
                .get_json(&ctx.client.endpoints.compute, &path)
                .await
            {
                Ok(val) => {
                    any_ok = true;
                    if let Some(items) = val.get("items").and_then(|v| v.as_object()) {
                        for (_zone, zone_val) in items {
                            let instances = zone_val
                                .get("instances")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            for inst in instances {
                                let name =
                                    inst.get("name").and_then(|v| v.as_str()).unwrap_or("vm");
                                let has_public_ip = inst
                                    .get("networkInterfaces")
                                    .and_then(|v| v.as_array())
                                    .map(|nis| {
                                        nis.iter().any(|ni| {
                                            ni.get("accessConfigs")
                                                .and_then(|v| v.as_array())
                                                .map(|a| !a.is_empty())
                                                .unwrap_or(false)
                                        })
                                    })
                                    .unwrap_or(false);
                                let sas = inst
                                    .get("serviceAccounts")
                                    .and_then(|v| v.as_array())
                                    .cloned()
                                    .unwrap_or_default();

                                if has_public_ip && has_default_sa_broad_scope(&sas) {
                                    findings.push(Finding {
                                        resource: format!("projects/{proj}/instances/{name}"),
                                        severity: Severity::High,
                                        title: "GCE VM has public IP + default Compute SA + cloud-platform scope".to_string(),
                                        detail: format!(
                                            "VM {name} in {proj} combines an external IP with the default Compute SA and full cloud-platform scope."
                                        ),
                                        remediation: Some(format!(
                                            "Attach a dedicated least-privilege service account and remove external IP on {name}"
                                        )),
                                    });
                                }
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/compute.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No GCE VMs with public IP + default Compute SA + cloud-platform scope",
        )
    }
}

// ============================================================================
// GCP-17: Recent-vs-Baseline Behavioral Anomaly Drift
// ============================================================================
struct Gcp17BehavioralAnomalyDrift;

#[async_trait]
impl Check for Gcp17BehavioralAnomalyDrift {
    fn id(&self) -> &'static str {
        "GCP-17"
    }
    fn name(&self) -> &'static str {
        "Recent-vs-Baseline Behavioral Anomaly Drift"
    }
    fn category(&self) -> &'static str {
        "Behavioral Drift"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let now = Utc::now();
        let recent_start = now - Duration::days(i64::from(ctx.recent_days));
        let baseline_start = recent_start - Duration::days(i64::from(ctx.baseline_days));

        let res_names: Vec<String> = if ctx.scope == Scope::All {
            ctx.projects
                .iter()
                .map(|p| format!("projects/{p}"))
                .collect()
        } else {
            vec![ctx.scope.resource_name()]
        };
        let baseline_body = json!({
            "resourceNames": res_names.clone(),
            "filter": format!(
                "logName:\"cloudaudit.googleapis.com%2Factivity\" AND timestamp>=\"{}\" AND timestamp<\"{}\"",
                baseline_start.to_rfc3339(),
                recent_start.to_rfc3339()
            ),
            "pageSize": 200
        });
        let recent_body = json!({
            "resourceNames": res_names,
            "filter": format!(
                "logName:\"cloudaudit.googleapis.com%2Factivity\" AND timestamp>=\"{}\"",
                recent_start.to_rfc3339()
            ),
            "pageSize": 200
        });

        let baseline_entries = match ctx
            .client
            .post_paginated(
                &ctx.client.endpoints.logging,
                "v2/entries:list",
                &baseline_body,
                "entries",
            )
            .await
        {
            Ok(e) => e,
            Err(e) => {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &e,
                    "roles/logging.viewer",
                ) {
                    return skip;
                }
                Vec::new()
            }
        };

        let recent_entries = match ctx
            .client
            .post_paginated(
                &ctx.client.endpoints.logging,
                "v2/entries:list",
                &recent_body,
                "entries",
            )
            .await
        {
            Ok(e) => e,
            Err(e) => {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &e,
                    "roles/logging.viewer",
                ) {
                    return skip;
                }
                Vec::new()
            }
        };

        let ip_prefix = |ip: &str| -> String {
            let parts: Vec<&str> = ip.split('.').collect();
            if parts.len() == 4 {
                format!("{}.{}.{}", parts[0], parts[1], parts[2])
            } else {
                ip.to_string()
            }
        };
        let is_internal_or_service_agent = |actor: &str, ip: &str| -> bool {
            ip == "private"
                || ip == "gce-internal-ip"
                || actor.contains("@gcp-sa-")
                || actor.ends_with("@cloudservices.gserviceaccount.com")
                || actor.ends_with("@container-engine-robot.iam.gserviceaccount.com")
        };
        let is_sensitive_method = |method: &str| -> bool {
            method.contains("Iam")
                || method.contains("Key")
                || method.contains("Billing")
                || method.contains("EnableService")
                || method.contains("Firewall")
                || method.contains("Kms")
                || method.contains("CryptoKey")
                || method.contains("WorkloadIdentity")
                || method.contains("OrgPolicy")
                || method.contains("SetMetadata")
                || method.contains("Sink")
        };

        let mut base_actors: HashSet<String> = HashSet::new();
        let mut base_ips: HashSet<String> = HashSet::new();
        let mut base_regions: HashSet<String> = HashSet::new();
        let mut base_uas: HashMap<String, HashSet<String>> = HashMap::new();

        for e in &baseline_entries {
            if let Some(actor) = e
                .pointer("/protoPayload/authenticationInfo/principalEmail")
                .and_then(|v| v.as_str())
            {
                base_actors.insert(actor.to_string());
                if let Some(ua) = e
                    .pointer("/protoPayload/requestMetadata/callerSuppliedUserAgent")
                    .and_then(|v| v.as_str())
                {
                    base_uas
                        .entry(actor.to_string())
                        .or_default()
                        .insert(ua.to_string());
                }
            }
            if let Some(ip) = e
                .pointer("/protoPayload/requestMetadata/callerIp")
                .and_then(|v| v.as_str())
            {
                if ip != "private" && ip != "gce-internal-ip" {
                    base_ips.insert(ip_prefix(ip));
                }
            }
            if let Some(loc) = e
                .pointer("/resource/labels/location")
                .and_then(|v| v.as_str())
            {
                base_regions.insert(loc.to_string());
            }
        }

        let mut findings = Vec::new();
        let mut seen_ip: HashSet<(String, String)> = HashSet::new();
        let mut seen_actor: HashSet<String> = HashSet::new();
        let mut seen_region: HashSet<String> = HashSet::new();
        let mut seen_ua: HashSet<(String, String)> = HashSet::new();

        for e in &recent_entries {
            let actor = e
                .pointer("/protoPayload/authenticationInfo/principalEmail")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let method = e
                .pointer("/protoPayload/methodName")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let ip = e
                .pointer("/protoPayload/requestMetadata/callerIp")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ua = e
                .pointer("/protoPayload/requestMetadata/callerSuppliedUserAgent")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let loc = e
                .pointer("/resource/labels/location")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            // Always flag IOC IP hits even if baseline is empty
            if !ip.is_empty()
                && ctx
                    .ioc_feed
                    .as_ref()
                    .map(|f| f.match_ip(ip))
                    .unwrap_or(false)
            {
                findings.push(Finding {
                    resource: format!("ip:{ip}"),
                    severity: Severity::Critical,
                    title: format!("IOC-matched caller IP {ip} ({method})"),
                    detail: format!("Actor {actor} invoked {method} from IOC IP {ip}."),
                    remediation: None,
                });
                continue;
            }

            if is_internal_or_service_agent(actor, ip) {
                continue;
            }

            let sensitive = is_sensitive_method(method);
            let pref = ip_prefix(ip);
            if sensitive
                && !ip.is_empty()
                && !base_ips.is_empty()
                && !base_ips.contains(&pref)
                && seen_ip.insert((actor.to_string(), pref))
            {
                findings.push(Finding {
                    resource: format!("ip:{ip}"),
                    severity: Severity::Medium,
                    title: format!("Unseen caller IP {ip} ({method})"),
                    detail: format!("Actor {actor} invoked {method} from unseen IP {ip}."),
                    remediation: None,
                });
            }

            if sensitive
                && !base_actors.is_empty()
                && !base_actors.contains(actor)
                && seen_actor.insert(actor.to_string())
            {
                findings.push(Finding {
                    resource: format!("actor:{actor}"),
                    severity: Severity::High,
                    title: format!("First-time privileged actor {actor} in recent window"),
                    detail: format!(
                        "{actor} executed {method} in the last {}d but was not seen in the prior {}d baseline.",
                        ctx.recent_days, ctx.baseline_days
                    ),
                    remediation: Some(format!(
                        "Verify {actor} activity: gcloud logging read 'protoPayload.authenticationInfo.principalEmail=\"{actor}\"' --freshness={}d",
                        ctx.recent_days
                    )),
                });
            }

            if !loc.is_empty()
                && !base_regions.is_empty()
                && !base_regions.contains(loc)
                && seen_region.insert(loc.to_string())
            {
                findings.push(Finding {
                    resource: format!("region:{loc}"),
                    severity: Severity::Medium,
                    title: format!("First-time deployment region {loc} ({method})"),
                    detail: format!(
                        "Control-plane activity {method} occurred in region {loc}, unseen during baseline."
                    ),
                    remediation: None,
                });
            }

            let non_std_ua = ua.contains("curl")
                || ua.contains("python-requests")
                || ua.contains("Go-http-client");
            if non_std_ua && seen_ua.insert((actor.to_string(), ua.to_string())) {
                if let Some(known_uas) = base_uas.get(actor) {
                    if !known_uas.contains(ua) {
                        findings.push(Finding {
                            resource: format!("actor:{actor}"),
                            severity: Severity::Medium,
                            title: format!("Non-standard User-Agent ({ua}) for {actor}"),
                            detail: format!(
                                "Actor {actor} used {ua} for {method}, differing from baseline User-Agents."
                            ),
                            remediation: None,
                        });
                    }
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No behavioral drift detected between recent and baseline windows",
        )
    }
}

// ============================================================================
// GCP-18: Snapshot Baseline Diff
// ============================================================================
struct Gcp18BaselineSnapshotDiff;

#[async_trait]
impl Check for Gcp18BaselineSnapshotDiff {
    fn id(&self) -> &'static str {
        "GCP-18"
    }
    fn name(&self) -> &'static str {
        "Snapshot Baseline Diff"
    }
    fn category(&self) -> &'static str {
        "Behavioral Drift"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let current = ctx.snapshot.lock().await.clone();
        let diff_target = ctx
            .diff_baseline
            .clone()
            .unwrap_or_else(|| default_baseline_path(&ctx.scope));

        // Load and diff BEFORE saving so --save-baseline --diff-baseline compares against prior state
        let mut findings = Vec::new();
        let mut diff_ran = false;

        if ctx.diff_baseline.is_some() || diff_target.exists() {
            match load_snapshot(&diff_target).await {
                Ok(previous) => {
                    diff_ran = true;
                    let diff = diff_snapshots(&previous, &current);
                    for item in diff.new_iam_bindings {
                        findings.push(Finding {
                            resource: item.clone(),
                            severity: Severity::High,
                            title: "Net-new IAM binding since baseline".to_string(),
                            detail: format!("New IAM binding: {item}"),
                            remediation: None,
                        });
                    }
                    for item in diff.new_sa_key_ids {
                        findings.push(Finding {
                            resource: item.clone(),
                            severity: Severity::Critical,
                            title: "Net-new SA key since baseline".to_string(),
                            detail: format!("New service account key: {item}"),
                            remediation: None,
                        });
                    }
                    for item in diff.new_enabled_apis {
                        findings.push(Finding {
                            resource: item.clone(),
                            severity: Severity::Medium,
                            title: "Net-new enabled API since baseline".to_string(),
                            detail: format!("New enabled API: {item}"),
                            remediation: None,
                        });
                    }
                    for item in diff.new_public_endpoints {
                        findings.push(Finding {
                            resource: item.clone(),
                            severity: Severity::Critical,
                            title: "Net-new public endpoint since baseline".to_string(),
                            detail: format!("New public endpoint: {item}"),
                            remediation: None,
                        });
                    }
                    for item in diff.new_cloud_run_images {
                        findings.push(Finding {
                            resource: item.clone(),
                            severity: Severity::Medium,
                            title: "Net-new Cloud Run image since baseline".to_string(),
                            detail: format!("New Cloud Run image: {item}"),
                            remediation: None,
                        });
                    }
                }
                Err(e) if ctx.diff_baseline.is_some() => {
                    return CheckResult::skipped(
                        self.id(),
                        self.name(),
                        self.category(),
                        self.blast_radius(),
                        format!("Could not load baseline {}: {e}", diff_target.display()),
                    );
                }
                Err(_) => {}
            }
        }

        if let Some(save_path) = &ctx.save_baseline {
            if let Err(e) = save_snapshot(save_path, &current).await {
                return CheckResult::warn(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    format!("Failed to save baseline snapshot: {e}"),
                    findings,
                );
            }
        }

        if !diff_ran {
            return CheckResult::pass(
                self.id(),
                self.name(),
                self.category(),
                self.blast_radius(),
                if ctx.save_baseline.is_some() {
                    "Baseline snapshot saved"
                } else {
                    "No prior baseline snapshot to diff against (pass --save-baseline to create one)"
                },
            );
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No posture drift since saved baseline",
        )
    }
}

// ============================================================================
// GCP-19: Plaintext Secrets in Serverless Env Vars (NEVER print secret values!)
// ============================================================================
struct Gcp19ServerlessPlaintextSecrets;

#[async_trait]
impl Check for Gcp19ServerlessPlaintextSecrets {
    fn id(&self) -> &'static str {
        "GCP-19"
    }
    fn name(&self) -> &'static str {
        "Plaintext Secrets in Serverless Env Vars"
    }
    fn category(&self) -> &'static str {
        "Compute & Serverless"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            // Cloud Run v2
            let run_path = format!("v2/projects/{proj}/locations/-/services");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.run, &run_path, "services")
                .await
            {
                Ok(services) => {
                    any_ok = true;
                    for svc in services {
                        let svc_name = svc
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let containers = svc
                            .pointer("/template/containers")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        for c in containers {
                            let envs = c
                                .get("env")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            for env in envs {
                                if env.pointer("/valueSource/secretKeyRef").is_some() {
                                    continue;
                                }
                                let var_name =
                                    env.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let val = env.get("value").and_then(|v| v.as_str()).unwrap_or("");
                                let mut single = serde_json::Map::new();
                                single.insert(var_name.to_string(), Value::String(val.to_string()));
                                check_env_map(svc_name, &single, &mut findings);
                            }
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }

            // Cloud Functions v2
            let fn_path = format!("v2/projects/{proj}/locations/-/functions");
            if let Ok(funcs) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudfunctions, &fn_path, "functions")
                .await
            {
                any_ok = true;
                for f in funcs {
                    let fn_name = f.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                    if let Some(env_map) = f
                        .pointer("/serviceConfig/environmentVariables")
                        .and_then(|v| v.as_object())
                    {
                        check_env_map(fn_name, env_map, &mut findings);
                    }
                    if let Some(env_map) = f
                        .pointer("/buildConfig/environmentVariables")
                        .and_then(|v| v.as_object())
                    {
                        check_env_map(fn_name, env_map, &mut findings);
                    }
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/run.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No plaintext secret-like env vars found in Cloud Run / Cloud Functions",
        )
    }
}

// ============================================================================
// GCP-20: Vertex AI Workbench & Dataproc Public IPs
// ============================================================================
struct Gcp20NotebooksDataprocPublic;

#[async_trait]
impl Check for Gcp20NotebooksDataprocPublic {
    fn id(&self) -> &'static str {
        "GCP-20"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Vertex AI Workbench & Dataproc Public Exposure"
    }
    fn category(&self) -> &'static str {
        "Compute & Serverless"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let nb_path = format!("v2/projects/{proj}/locations/-/instances");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.notebooks, &nb_path, "instances")
                .await
            {
                Ok(instances) => {
                    any_ok = true;
                    for inst in instances {
                        let name = inst
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let no_public_ip = inst
                            .pointer("/gceSetup/disablePublicIp")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let sas = inst
                            .pointer("/gceSetup/serviceAccounts")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        if !no_public_ip || has_default_sa_broad_scope(&sas) {
                            findings.push(Finding {
                                resource: name.to_string(),
                                severity: Severity::High,
                                title: "Vertex AI Workbench instance has public IP or default SA"
                                    .to_string(),
                                detail: format!(
                                    "Workbench instance {name} has disablePublicIp={no_public_ip} or default Compute SA."
                                ),
                                remediation: Some(format!(
                                    "Recreate {name} with --no-public-ip and a dedicated service account"
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }

            let dp_path = format!("v1/projects/{proj}/regions/-/clusters");
            if let Ok(clusters) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.dataproc, &dp_path, "clusters")
                .await
            {
                any_ok = true;
                for cl in clusters {
                    let cname = cl
                        .get("clusterName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cluster");
                    let internal_only = cl
                        .pointer("/config/gceClusterConfig/internalIpOnly")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !internal_only {
                        findings.push(Finding {
                            resource: format!("projects/{proj}/clusters/{cname}"),
                            severity: Severity::High,
                            title: format!("Dataproc cluster {cname} has public IPs"),
                            detail: format!(
                                "Dataproc cluster {cname} in {proj} has internalIpOnly=false."
                            ),
                            remediation: Some(format!(
                                "Recreate Dataproc cluster {cname} with --no-address"
                            )),
                        });
                    }
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/notebooks.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No public-IP Vertex AI Workbench or Dataproc instances found",
        )
    }
}

// ============================================================================
// GCP-21: Cloud IAP CORSLeak & Missing Cloud Armor
// ============================================================================
struct Gcp21IapCorsAndCloudArmor;

#[async_trait]
impl Check for Gcp21IapCorsAndCloudArmor {
    fn id(&self) -> &'static str {
        "GCP-21"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Cloud IAP CORSLeak & Missing Cloud Armor"
    }
    fn category(&self) -> &'static str {
        "Network & Perimeter"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("compute/v1/projects/{proj}/global/backendServices");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.compute, &path, "items")
                .await
            {
                Ok(backends) => {
                    any_ok = true;
                    for bs in backends {
                        let name = bs.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                        let scheme = bs
                            .get("loadBalancingScheme")
                            .and_then(|v| v.as_str())
                            .unwrap_or("EXTERNAL");
                        let is_external = !scheme.starts_with("INTERNAL");

                        let iap_enabled = bs
                            .pointer("/iap/enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let has_wildcard_cors = bs
                            .get("customResponseHeaders")
                            .and_then(|v| v.as_array())
                            .map(|hdrs| {
                                hdrs.iter().any(|h| {
                                    let s = h.as_str().unwrap_or("");
                                    s.to_lowercase().contains("access-control-allow-origin")
                                        && s.contains('*')
                                })
                            })
                            .unwrap_or(false);
                        if iap_enabled && has_wildcard_cors {
                            findings.push(Finding {
                                resource: format!("projects/{proj}/global/backendServices/{name}"),
                                severity: Severity::High,
                                title: "IAP-enabled backend has wildcard CORS header".to_string(),
                                detail: format!(
                                    "Backend service {name} has IAP enabled with Access-Control-Allow-Origin: *."
                                ),
                                remediation: Some(format!(
                                    "Remove wildcard Access-Control-Allow-Origin from backend service {name}"
                                )),
                            });
                        }

                        let has_armor = bs.get("securityPolicy").is_some();
                        if is_external && !has_armor {
                            findings.push(Finding {
                                resource: format!("projects/{proj}/global/backendServices/{name}"),
                                severity: Severity::Medium,
                                title: "External backend service missing Cloud Armor policy"
                                    .to_string(),
                                detail: format!(
                                    "External backend service {name} has no Cloud Armor securityPolicy attached."
                                ),
                                remediation: Some(format!(
                                    "gcloud compute backend-services update {name} --security-policy=<POLICY> --global"
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/compute.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All external backend services have Cloud Armor and safe CORS headers",
        )
    }
}

// ============================================================================
// GCP-22: Cloud SQL 0.0.0.0/0 & Public BigQuery Datasets
// ============================================================================
struct Gcp22CloudSqlAndBigQuery;

#[async_trait]
impl Check for Gcp22CloudSqlAndBigQuery {
    fn id(&self) -> &'static str {
        "GCP-22"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Cloud SQL 0.0.0.0/0 & Public BigQuery Datasets"
    }
    fn category(&self) -> &'static str {
        "Public Exposure"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let sql_path = format!("v1/projects/{proj}/instances");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.sqladmin, &sql_path, "items")
                .await
            {
                Ok(instances) => {
                    any_ok = true;
                    for inst in instances {
                        let name = inst.get("name").and_then(|v| v.as_str()).unwrap_or("sql");
                        let open_net = inst
                            .pointer("/settings/ipConfiguration/authorizedNetworks")
                            .and_then(|v| v.as_array())
                            .map(|nets| {
                                nets.iter().any(|n| {
                                    n.get("value").and_then(|v| v.as_str()) == Some("0.0.0.0/0")
                                })
                            })
                            .unwrap_or(false);
                        let require_ssl = inst
                            .pointer("/settings/ipConfiguration/requireSsl")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let ssl_mode = inst
                            .pointer("/settings/ipConfiguration/sslMode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let ssl_enforced = ssl_mode == "ENCRYPTED_ONLY"
                            || ssl_mode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
                            || (ssl_mode.is_empty() && require_ssl);
                        let unencrypted_allowed = !ssl_enforced;
                        if open_net || unencrypted_allowed {
                            findings.push(Finding {
                                resource: format!("projects/{proj}/instances/{name}"),
                                severity: if open_net {
                                    Severity::Critical
                                } else {
                                    Severity::High
                                },
                                title: if open_net {
                                    "Cloud SQL instance allows 0.0.0.0/0".to_string()
                                } else {
                                    "Cloud SQL instance does not enforce SSL".to_string()
                                },
                                detail: format!(
                                    "Cloud SQL instance {name} in {proj} has open_0_0_0_0={open_net}, requireSsl={require_ssl}, sslMode={ssl_mode}."
                                ),
                                remediation: Some(format!(
                                    "gcloud sql instances patch {name} --require-ssl --project={proj}"
                                )),
                            });
                        }
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }

            // BigQuery public datasets
            let bq_path = format!("bigquery/v2/projects/{proj}/datasets");
            if let Ok(datasets) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.bigquery, &bq_path, "datasets")
                .await
            {
                any_ok = true;
                for ds in datasets {
                    let ds_id = ds
                        .pointer("/datasetReference/datasetId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if ds_id.is_empty() {
                        continue;
                    }
                    if let Ok(meta) = ctx
                        .client
                        .get_json(
                            &ctx.client.endpoints.bigquery,
                            &format!("bigquery/v2/projects/{proj}/datasets/{ds_id}"),
                        )
                        .await
                    {
                        if let Some(access) = meta.get("access").and_then(|v| v.as_array()) {
                            let is_public = access.iter().any(|a| {
                                let sg =
                                    a.get("specialGroup").and_then(|v| v.as_str()).unwrap_or("");
                                let iam_m =
                                    a.get("iamMember").and_then(|v| v.as_str()).unwrap_or("");
                                sg == "allUsers"
                                    || sg == "allAuthenticatedUsers"
                                    || iam_m == "allUsers"
                                    || iam_m == "allAuthenticatedUsers"
                            });
                            if is_public {
                                findings.push(Finding {
                                    resource: format!("bq://{proj}.{ds_id}"),
                                    severity: Severity::Critical,
                                    title: format!("Public BigQuery dataset {proj}.{ds_id}"),
                                    detail: format!(
                                        "BigQuery dataset {proj}.{ds_id} grants access to allUsers or allAuthenticatedUsers."
                                    ),
                                    remediation: Some(format!(
                                        "Remove allUsers/allAuthenticatedUsers from BigQuery dataset {proj}:{ds_id}"
                                    )),
                                });
                            }
                        }
                    }
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(skip) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/cloudsql.viewer",
                ) {
                    return skip;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No Cloud SQL 0.0.0.0/0, unencrypted SSL, or public BigQuery datasets found",
        )
    }
}
