use crate::checks::Check;
use crate::client::ApiError;
use crate::context::AuditContext;
use crate::model::{BlastRadius, CheckResult, Finding, Severity};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub fn all_checks() -> Vec<Arc<dyn Check>> {
    vec![
        Arc::new(Gws01AdminFido2),
        Arc::new(Gws02PrivilegedAccountIsolation),
        Arc::new(Gws03GcpSessionLifetime),
        Arc::new(Gws04ThirdPartyOAuthSprawl),
        Arc::new(Gws05AppPasswordsAndAutoForwarding),
        Arc::new(Gws06AdminAndLoginDrift),
        Arc::new(Gws07GcpToWorkspaceDwdPivot),
    ]
}

fn skip_gws(id: &str, name: &str, err: &ApiError) -> CheckResult {
    CheckResult::skipped(
        id,
        name,
        "Google Workspace",
        BlastRadius::SafeForProd,
        format!("Requires Workspace Read-Only Admin / Cloud Identity Policy Viewer: {err}"),
    )
}

fn finalize_gws(id: &str, name: &str, findings: Vec<Finding>, pass_msg: &str) -> CheckResult {
    if findings.is_empty() {
        return CheckResult::pass(
            id,
            name,
            "Google Workspace",
            BlastRadius::SafeForProd,
            pass_msg,
        );
    }
    let has_high = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    let summary = format!("{} finding(s) detected", findings.len());
    if has_high {
        CheckResult::fail(
            id,
            name,
            "Google Workspace",
            BlastRadius::SafeForProd,
            summary,
            findings,
        )
    } else {
        CheckResult::warn(
            id,
            name,
            "Google Workspace",
            BlastRadius::SafeForProd,
            summary,
            findings,
        )
    }
}

fn policy_setting<'a>(policy: &'a Value, type_substr: &str) -> Option<&'a Value> {
    let stype = policy
        .pointer("/setting/type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if stype.to_lowercase().contains(type_substr) {
        policy.pointer("/setting/value")
    } else {
        None
    }
}

// ============================================================================
// GWS-01: Admin FIDO2 / Phishing-Resistant 2SV
// ============================================================================
struct Gws01AdminFido2;

#[async_trait]
impl Check for Gws01AdminFido2 {
    fn id(&self) -> &'static str {
        "GWS-01"
    }
    fn name(&self) -> &'static str {
        "Admin FIDO2 / Phishing-Resistant 2SV"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();

        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.cloudidentity,
                "v1/policies",
                "policies",
            )
            .await
        {
            Ok(policies) => {
                let has_fido2 = policies.iter().any(|p| {
                    if let Some(val) = policy_setting(p, "two_step_verification") {
                        let allowed = val
                            .get("allowedMethods")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let enforced = val
                            .get("enforced")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        enforced && (allowed == "SECURITY_KEY_ONLY" || allowed == "FIDO2")
                    } else {
                        false
                    }
                });
                if !has_fido2 {
                    findings.push(Finding {
                        resource: "cloudidentity/policies".to_string(),
                        severity: Severity::High,
                        title: "No FIDO2 / Security-Key-only 2SV policy found for admins"
                            .to_string(),
                        detail: "Cloud Identity policies do not enforce phishing-resistant FIDO2 2SV for administrators.".to_string(),
                        remediation: Some(
                            "Enforce Security Key Only 2SV for Super Admins in Google Admin Console -> Security -> 2-Step Verification"
                                .to_string(),
                        ),
                    });
                }
                return finalize_gws(
                    self.id(),
                    self.name(),
                    findings,
                    "FIDO2 / Security-Key 2SV policy is enforced via Cloud Identity",
                );
            }
            Err(e) if e.is_permission_or_disabled() => {}
            Err(_) => {}
        }

        // Fallback to Admin SDK Directory API
        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.admin,
                "admin/directory/v1/users?customer=my_customer&query=isAdmin%3Dtrue",
                "users",
            )
            .await
        {
            Ok(users) => {
                for u in users {
                    let email = u
                        .get("primaryEmail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("admin");
                    let enrolled = u
                        .get("isEnrolledIn2Sv")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let enforced = u
                        .get("isEnforcedIn2Sv")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !enrolled || !enforced {
                        findings.push(Finding {
                            resource: format!("user:{email}"),
                            severity: Severity::Critical,
                            title: format!("Admin {email} lacks enforced 2SV"),
                            detail: format!(
                                "Admin {email} has isEnrolledIn2Sv={enrolled}, isEnforcedIn2Sv={enforced} (Note: cloud-identity.policies.readonly unavailable; checked Directory API)."
                            ),
                            remediation: Some(format!(
                                "Enforce 2SV and enroll a FIDO2 security key for {email}"
                            )),
                        });
                    }
                }
                finalize_gws(
                    self.id(),
                    self.name(),
                    findings,
                    "All admins have 2SV enrolled and enforced (Directory API fallback)",
                )
            }
            Err(e) => skip_gws(self.id(), self.name(), &e),
        }
    }
}

// ============================================================================
// GWS-02: Privileged Account Isolation
// ============================================================================
struct Gws02PrivilegedAccountIsolation;

#[async_trait]
impl Check for Gws02PrivilegedAccountIsolation {
    fn id(&self) -> &'static str {
        "GWS-02"
    }
    fn name(&self) -> &'static str {
        "Privileged Account Isolation (Super Admin Gmail)"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.admin,
                "admin/directory/v1/users?customer=my_customer&query=isAdmin%3Dtrue",
                "users",
            )
            .await
        {
            Ok(users) => {
                for u in users {
                    let email = u
                        .get("primaryEmail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("admin");
                    let is_super = u.get("isAdmin").and_then(|v| v.as_bool()).unwrap_or(false);
                    let mailbox_setup = u
                        .get("isMailboxSetup")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if is_super && mailbox_setup {
                        findings.push(Finding {
                            resource: format!("user:{email}"),
                            severity: Severity::High,
                            title: format!("Super Admin {email} has active Gmail mailbox"),
                            detail: format!(
                                "Super Admin {email} has isMailboxSetup=true instead of a dedicated email-disabled admin account."
                            ),
                            remediation: Some(format!(
                                "Use a dedicated Cloud Identity / email-disabled Super Admin account separate from {email}"
                            )),
                        });
                    }
                }
                finalize_gws(
                    self.id(),
                    self.name(),
                    findings,
                    "All Super Admin accounts are isolated without active Gmail mailboxes",
                )
            }
            Err(e) => skip_gws(self.id(), self.name(), &e),
        }
    }
}

// ============================================================================
// GWS-03: GCP Session Lifetime Policy
// ============================================================================
struct Gws03GcpSessionLifetime;

#[async_trait]
impl Check for Gws03GcpSessionLifetime {
    fn id(&self) -> &'static str {
        "GWS-03"
    }
    fn name(&self) -> &'static str {
        "GCP Session Lifetime Policy"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.cloudidentity,
                "v1/policies",
                "policies",
            )
            .await
        {
            Ok(policies) => {
                let has_short_session = policies.iter().any(|p| {
                    if let Some(val) = policy_setting(p, "gcp_session") {
                        let dur = val
                            .get("sessionDuration")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let secs = dur
                            .strip_suffix('s')
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(u64::MAX);
                        secs <= 12 * 3600
                    } else {
                        false
                    }
                });
                if !has_short_session {
                    findings.push(Finding {
                        resource: "cloudidentity/policies".to_string(),
                        severity: Severity::Medium,
                        title: "GCP session lifetime <=12h policy not detected".to_string(),
                        detail: "No Cloud Identity policy enforcing <=12h Google Cloud session duration + FIDO2 re-auth was found.".to_string(),
                        remediation: Some(
                            "Configure Google Cloud session control to <=12 hours with re-authentication in Admin Console"
                                .to_string(),
                        ),
                    });
                }
                finalize_gws(
                    self.id(),
                    self.name(),
                    findings,
                    "GCP session lifetime policy (<=12h) is configured",
                )
            }
            Err(e) => skip_gws(self.id(), self.name(), &e),
        }
    }
}

// ============================================================================
// GWS-04: Third-Party OAuth Token Sprawl
// ============================================================================
struct Gws04ThirdPartyOAuthSprawl;

#[async_trait]
impl Check for Gws04ThirdPartyOAuthSprawl {
    fn id(&self) -> &'static str {
        "GWS-04"
    }
    fn name(&self) -> &'static str {
        "Third-Party OAuth Token Sprawl"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        // Directory API tokens.list requires a specific userKey; enumerate admins first
        let admins = match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.admin,
                "admin/directory/v1/users?customer=my_customer&query=isAdmin%3Dtrue",
                "users",
            )
            .await
        {
            Ok(u) => u,
            Err(e) => return skip_gws(self.id(), self.name(), &e),
        };

        let mut findings = Vec::new();
        for admin in admins {
            let email = admin
                .get("primaryEmail")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if email.is_empty() {
                continue;
            }
            let tok_path = format!(
                "admin/directory/v1/users/{}/tokens",
                urlencoding::encode(email)
            );
            if let Ok(tokens) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.admin, &tok_path, "items")
                .await
            {
                for tok in tokens {
                    let client_id = tok
                        .get("clientId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let display = tok
                        .get("displayText")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    let ioc_hit = ctx
                        .ioc_feed
                        .as_ref()
                        .map(|f| f.match_oauth_client(client_id))
                        .unwrap_or(false);
                    let scopes = tok
                        .get("scopes")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let high_risk_scope = scopes.iter().any(|s| {
                        let st = s.as_str().unwrap_or("");
                        st.contains("cloud-platform")
                            || st.contains("mail.google.com")
                            || st.contains("admin.directory")
                    });

                    let is_google_first_party = client_id
                        == "32555940559.apps.googleusercontent.com"
                        || client_id
                            == "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com"
                        || (tok.get("nativeApp").and_then(|v| v.as_bool()) == Some(true)
                            && (display == "Google Cloud SDK" || display == "Google Chrome"));

                    if ioc_hit || (high_risk_scope && !is_google_first_party) {
                        findings.push(Finding {
                            resource: format!("oauth:{client_id}"),
                            severity: if ioc_hit {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            title: if ioc_hit {
                                format!("IOC-matched OAuth app: {display} ({client_id})")
                            } else {
                                format!("High-privilege third-party OAuth app: {display}")
                            },
                            detail: format!(
                                "Admin {email} authorized OAuth client {client_id} ({display}) with broad scopes."
                            ),
                            remediation: Some(format!(
                                "Review and revoke OAuth client {client_id} in Admin Console -> Security -> API Controls"
                            )),
                        });
                    }
                }
            }
        }

        finalize_gws(
            self.id(),
            self.name(),
            findings,
            "No high-risk or IOC-matched third-party OAuth tokens found",
        )
    }
}

// ============================================================================
// GWS-05: App Passwords & External Auto-Forwarding
// ============================================================================
struct Gws05AppPasswordsAndAutoForwarding;

#[async_trait]
impl Check for Gws05AppPasswordsAndAutoForwarding {
    fn id(&self) -> &'static str {
        "GWS-05"
    }
    fn name(&self) -> &'static str {
        "App Passwords & External Auto-Forwarding"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.cloudidentity,
                "v1/policies",
                "policies",
            )
            .await
        {
            Ok(policies) => {
                for p in policies {
                    if let Some(val) = policy_setting(&p, "app_password") {
                        if val.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
                            findings.push(Finding {
                                resource: "cloudidentity/policies".to_string(),
                                severity: Severity::High,
                                title: "Legacy App Passwords enabled".to_string(),
                                detail: "16-character App Passwords bypass 2SV and are a common BEC/warmup-pool vector.".to_string(),
                                remediation: Some(
                                    "Disable App Passwords in Google Admin Console".to_string(),
                                ),
                            });
                        }
                    }
                    if let Some(val) = policy_setting(&p, "auto_forwarding") {
                        if val.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
                            findings.push(Finding {
                                resource: "cloudidentity/policies".to_string(),
                                severity: Severity::High,
                                title: "External Gmail auto-forwarding enabled".to_string(),
                                detail: "Automatic forwarding to external addresses is enabled.".to_string(),
                                remediation: Some(
                                    "Disable external automatic forwarding in Admin Console -> Apps -> Gmail -> End User Access"
                                        .to_string(),
                                ),
                            });
                        }
                    }
                }
                finalize_gws(
                    self.id(),
                    self.name(),
                    findings,
                    "App Passwords and external auto-forwarding are disabled",
                )
            }
            Err(e) => skip_gws(self.id(), self.name(), &e),
        }
    }
}

// ============================================================================
// GWS-06: Admin & Login Behavioral Drift (Reports API)
// ============================================================================
struct Gws06AdminAndLoginDrift;

#[async_trait]
impl Check for Gws06AdminAndLoginDrift {
    fn id(&self) -> &'static str {
        "GWS-06"
    }
    fn name(&self) -> &'static str {
        "Workspace Admin & Login Behavioral Drift"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let now = Utc::now();
        let recent_start = (now - Duration::days(i64::from(ctx.recent_days))).to_rfc3339();
        let baseline_start =
            (now - Duration::days(i64::from(ctx.recent_days + ctx.baseline_days))).to_rfc3339();

        let base_login_path = format!(
            "admin/reports/v1/activity/users/all/applications/login?startTime={}&endTime={}",
            urlencoding::encode(&baseline_start),
            urlencoding::encode(&recent_start)
        );
        let recent_login_path = format!(
            "admin/reports/v1/activity/users/all/applications/login?startTime={}",
            urlencoding::encode(&recent_start)
        );
        let recent_admin_path = format!(
            "admin/reports/v1/activity/users/all/applications/admin?startTime={}",
            urlencoding::encode(&recent_start)
        );

        let base_logins = match ctx
            .client
            .get_paginated(&ctx.client.endpoints.admin, &base_login_path, "items")
            .await
        {
            Ok(i) => i,
            Err(e) => return skip_gws(self.id(), self.name(), &e),
        };

        let recent_logins = match ctx
            .client
            .get_paginated(&ctx.client.endpoints.admin, &recent_login_path, "items")
            .await
        {
            Ok(i) => i,
            Err(e) => return skip_gws(self.id(), self.name(), &e),
        };

        let ip_prefix = |ip: &str| -> String {
            let parts: Vec<&str> = ip.split('.').collect();
            if parts.len() == 4 {
                format!("{}.{}.{}", parts[0], parts[1], parts[2])
            } else {
                ip.to_string()
            }
        };
        let mut known_ips: HashSet<String> = HashSet::new();
        for item in &base_logins {
            if let Some(ip) = item.get("ipAddress").and_then(|v| v.as_str()) {
                known_ips.insert(ip_prefix(ip));
            }
        }

        let mut findings = Vec::new();
        let mut seen_actor_ip: HashSet<(String, String)> = HashSet::new();
        for item in &recent_logins {
            let ip = item.get("ipAddress").and_then(|v| v.as_str()).unwrap_or("");
            let actor = item
                .pointer("/actor/email")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let pref = ip_prefix(ip);
            if !ip.is_empty()
                && !known_ips.is_empty()
                && !known_ips.contains(&pref)
                && seen_actor_ip.insert((actor.to_string(), pref))
            {
                findings.push(Finding {
                    resource: format!("user:{actor}"),
                    severity: Severity::High,
                    title: format!("Admin login from unseen IP {ip}"),
                    detail: format!(
                        "Workspace user {actor} logged in from unseen IP {ip} in the last {}d.",
                        ctx.recent_days
                    ),
                    remediation: Some(format!(
                        "Verify login activity for {actor} from {ip} in Admin Console -> Reporting -> Audit"
                    )),
                });
            }
        }

        // Admin Reports API: Super Admin grants, 2SV downgrades, recovery changes, bulk user creation
        if let Ok(admin_events) = ctx
            .client
            .get_paginated(&ctx.client.endpoints.admin, &recent_admin_path, "items")
            .await
        {
            let mut create_counts: HashMap<String, usize> = HashMap::new();
            for item in &admin_events {
                let actor = item
                    .pointer("/actor/email")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                if let Some(events) = item.get("events").and_then(|v| v.as_array()) {
                    for ev in events {
                        let ev_name = ev.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if ev_name == "ASSIGN_ROLE"
                            || ev_name == "CHANGE_TWO_STEP_VERIFICATION"
                            || ev_name == "CHANGE_RECOVERY_EMAIL"
                            || ev_name == "CHANGE_RECOVERY_PHONE"
                        {
                            findings.push(Finding {
                                resource: format!("adminEvent:{ev_name}"),
                                severity: Severity::High,
                                title: format!("Sensitive Workspace admin event: {ev_name}"),
                                detail: format!(
                                    "Admin {actor} performed {ev_name} in the last {}d.",
                                    ctx.recent_days
                                ),
                                remediation: None,
                            });
                        } else if ev_name == "CREATE_USER" {
                            *create_counts.entry(actor.to_string()).or_default() += 1;
                        }
                    }
                }
            }
            for (actor, count) in create_counts {
                if count >= 10 {
                    findings.push(Finding {
                        resource: format!("user:{actor}"),
                        severity: Severity::High,
                        title: format!("Bulk user creation burst ({count} users) by {actor}"),
                        detail: format!(
                            "Admin {actor} created {count} users in the last {}d.",
                            ctx.recent_days
                        ),
                        remediation: None,
                    });
                }
            }
        }

        finalize_gws(
            self.id(),
            self.name(),
            findings,
            "No anomalous Workspace admin or login behavioral drift detected",
        )
    }
}

// ============================================================================
// GWS-07: GCP-to-Workspace Domain-Wide Delegation (DWD) Pivot
// ============================================================================
struct Gws07GcpToWorkspaceDwdPivot;

#[async_trait]
impl Check for Gws07GcpToWorkspaceDwdPivot {
    fn id(&self) -> &'static str {
        "GWS-07"
    }
    fn name(&self) -> &'static str {
        "GCP-to-Workspace Domain-Wide Delegation (DWD) Pivot"
    }
    fn category(&self) -> &'static str {
        "Google Workspace"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        // 1. Collect GCP Service Account oauth2ClientIds from audited projects
        let mut sa_by_client_id: HashMap<String, String> = HashMap::new();
        for proj in &ctx.projects {
            if let Ok(accts) = ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.iam,
                    &format!("v1/projects/{proj}/serviceAccounts"),
                    "accounts",
                )
                .await
            {
                for a in accts {
                    let cid = a
                        .get("oauth2ClientId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let email = a.get("email").and_then(|v| v.as_str()).unwrap_or("");
                    if !cid.is_empty() && !email.is_empty() {
                        sa_by_client_id.insert(cid.to_string(), email.to_string());
                    }
                }
            }
        }

        if sa_by_client_id.is_empty() {
            return CheckResult::pass(
                self.id(),
                self.name(),
                self.category(),
                self.blast_radius(),
                "No GCP Service Account OAuth2 client IDs found to cross-reference",
            );
        }

        // 2. Enumerate Workspace admins and inspect authorized OAuth tokens
        let admins = match ctx
            .client
            .get_paginated(
                &ctx.client.endpoints.admin,
                "admin/directory/v1/users?customer=my_customer&query=isAdmin%3Dtrue",
                "users",
            )
            .await
        {
            Ok(u) => u,
            Err(e) => return skip_gws(self.id(), self.name(), &e),
        };

        let mut findings = Vec::new();
        for admin in admins {
            let admin_email = admin
                .get("primaryEmail")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if admin_email.is_empty() {
                continue;
            }
            let tok_path = format!(
                "admin/directory/v1/users/{}/tokens",
                urlencoding::encode(admin_email)
            );
            if let Ok(tokens) = ctx
                .client
                .get_paginated(&ctx.client.endpoints.admin, &tok_path, "items")
                .await
            {
                for tok in tokens {
                    let cid = tok.get("clientId").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(sa_email) = sa_by_client_id.get(cid) {
                        let scopes = tok
                            .get("scopes")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let broad = scopes.iter().any(|s| {
                            let st = s.as_str().unwrap_or("");
                            st.contains("admin.directory")
                                || st.contains("mail.google.com")
                                || st.contains("drive")
                        });
                        if broad {
                            findings.push(Finding {
                                resource: format!("serviceAccount:{sa_email}"),
                                severity: Severity::Critical,
                                title: format!(
                                    "GCP SA {sa_email} has Domain-Wide Delegation to Workspace"
                                ),
                                detail: format!(
                                    "GCP SA {sa_email} (clientId {cid}) holds broad Workspace DWD scopes via {admin_email}."
                                ),
                                remediation: Some(format!(
                                    "Review and restrict DWD scopes for clientId {cid} in Workspace Admin Console -> Security -> API Controls -> Domain-wide Delegation"
                                )),
                            });
                        }
                    }
                }
            }
        }

        finalize_gws(
            self.id(),
            self.name(),
            findings,
            "No GCP Service Accounts hold broad Workspace Domain-Wide Delegation scopes",
        )
    }
}
