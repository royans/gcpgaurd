pub mod gcp;
pub mod gcp_services;
pub mod workspace;

use crate::client::ApiError;
use crate::context::AuditContext;
use crate::model::{
    classify_remediation, AuditReport, BlastRadius, CheckResult, CheckStatus, Finding,
    PriorityFinding, Profile, ReportSummary, Scope, Severity,
};
use crate::risk::score_finding;
use async_trait::async_trait;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;

#[async_trait]
pub trait Check: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn category(&self) -> &'static str;
    fn is_quick(&self) -> bool;
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::SafeForProd
    }
    async fn run(&self, ctx: &AuditContext) -> CheckResult;
}

pub(crate) fn skip_on_perm(
    id: &str,
    name: &str,
    cat: &str,
    blast: BlastRadius,
    err: &ApiError,
    hint: &str,
) -> Option<CheckResult> {
    if err.is_permission_or_disabled() {
        Some(CheckResult::skipped(
            id,
            name,
            cat,
            blast,
            format!("Missing permission or disabled API ({hint}): {err}"),
        ))
    } else {
        None
    }
}

pub(crate) fn finalize_findings(
    id: &str,
    name: &str,
    cat: &str,
    blast: BlastRadius,
    findings: Vec<Finding>,
    pass_msg: &str,
) -> CheckResult {
    if findings.is_empty() {
        return CheckResult::pass(id, name, cat, blast, pass_msg);
    }
    if findings.iter().all(|f| f.severity == Severity::Info) {
        return CheckResult {
            id: id.to_string(),
            name: name.to_string(),
            category: cat.to_string(),
            status: CheckStatus::Pass,
            blast_radius: blast,
            summary: pass_msg.to_string(),
            findings,
            skip_reason: None,
        };
    }
    let has_high_or_crit = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::Critical | Severity::High));
    let summary = format!("{} finding(s) detected", findings.len());
    if has_high_or_crit {
        CheckResult::fail(id, name, cat, blast, summary, findings)
    } else {
        CheckResult::warn(id, name, cat, blast, summary, findings)
    }
}

pub fn gcp_checks() -> Vec<Arc<dyn Check>> {
    let mut all = gcp::all_checks();
    all.extend(gcp_services::all_checks());
    all
}

pub fn workspace_checks() -> Vec<Arc<dyn Check>> {
    workspace::all_checks()
}

pub async fn run_audit(
    ctx: &AuditContext,
    workspace_enabled: bool,
    skip_checks: &[String],
    only_checks: &[String],
    quiet: bool,
) -> AuditReport {
    let start = std::time::Instant::now();
    let skip_set: HashSet<String> = skip_checks
        .iter()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    let only_set: HashSet<String> = only_checks
        .iter()
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .collect();

    let baseline_requested = ctx.save_baseline.is_some() || ctx.diff_baseline.is_some();

    let mut checks: Vec<Arc<dyn Check>> = Vec::new();
    let mut deferred_baseline: Option<Arc<dyn Check>> = None;

    for c in gcp_checks() {
        let id_upper = c.id().to_uppercase();
        if skip_set.contains(&id_upper) {
            continue;
        }
        if !only_set.is_empty() && !only_set.contains(&id_upper) {
            continue;
        }
        if id_upper == "GCP-18" {
            if !only_set.is_empty() || ctx.profile == Profile::Full || baseline_requested {
                deferred_baseline = Some(c);
            }
            continue;
        }
        if only_set.is_empty() && ctx.profile == Profile::Quick && !c.is_quick() {
            continue;
        }
        checks.push(c);
    }

    if workspace_enabled {
        for c in workspace_checks() {
            let id_upper = c.id().to_uppercase();
            if skip_set.contains(&id_upper) {
                continue;
            }
            if !only_set.is_empty() && !only_set.contains(&id_upper) {
                continue;
            }
            checks.push(c);
        }
    }

    if !quiet {
        eprintln!(
            "gcpguard: running {} check(s) across {} project(s)...",
            checks.len() + usize::from(deferred_baseline.is_some()),
            ctx.projects.len()
        );
    }

    let mut results: Vec<CheckResult> = stream::iter(checks)
        .map(|check| async move { check.run(ctx).await })
        .buffer_unordered(8)
        .collect()
        .await;

    if let Some(baseline_check) = deferred_baseline {
        results.push(baseline_check.run(ctx).await);
    }

    results.sort_by(|a, b| a.id.cmp(&b.id));

    let mut summary = ReportSummary {
        total_checks: results.len(),
        ..Default::default()
    };
    let mut missing_set: HashSet<String> = HashSet::new();
    let mut priorities: Vec<PriorityFinding> = Vec::new();
    let has_org = !ctx.orgs.is_empty() || matches!(ctx.scope, Scope::Org(_));

    for r in &mut results {
        r.findings
            .sort_by_key(|a| std::cmp::Reverse(score_finding(&r.id, a, has_org).score));
        match r.status {
            CheckStatus::Pass => summary.passed += 1,
            CheckStatus::Warn => summary.warned += 1,
            CheckStatus::Fail => summary.failed += 1,
            CheckStatus::Skipped => {
                summary.skipped += 1;
                if let Some(reason) = &r.skip_reason {
                    missing_set.insert(reason.clone());
                }
            }
        }
        for f in &r.findings {
            match f.severity {
                Severity::Critical => summary.critical_findings += 1,
                Severity::High => summary.high_findings += 1,
                Severity::Medium => summary.medium_findings += 1,
                Severity::Low => summary.low_findings += 1,
                Severity::Info => summary.info_findings += 1,
            }
            let risk = score_finding(&r.id, f, has_org);
            let (remediation_command, remediation_guidance) =
                classify_remediation(f.remediation.as_deref());
            priorities.push(PriorityFinding {
                check_id: r.id.clone(),
                risk_score: risk.score,
                priority: risk.priority.to_string(),
                severity: f.severity,
                blast_radius: r.blast_radius,
                needs_investigation: risk.needs_investigation,
                investigation_hint: risk.investigation_hint.map(|s| s.to_string()),
                resource: f.resource.clone(),
                title: f.title.clone(),
                detail: if f.detail.is_empty() {
                    None
                } else {
                    Some(f.detail.clone())
                },
                remediation_command,
                remediation_guidance,
            });
        }
    }

    priorities.sort_by_key(|a| {
        (
            std::cmp::Reverse(a.risk_score),
            std::cmp::Reverse(a.severity),
        )
    });
    let all_priorities = priorities.clone();
    priorities.truncate(25);
    let mut missing_permissions: Vec<String> = missing_set.into_iter().collect();
    missing_permissions.sort();

    AuditReport {
        tool: "gcpguard".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        build_time: env!("GCPGUARD_BUILD_TIME").to_string(),
        repository: "https://github.com/royans/gcpgaurd".to_string(),
        docs_url: "https://github.com/royans/gcpgaurd/blob/main/docs/checks.md".to_string(),
        timestamp: Utc::now().to_rfc3339(),
        duration_ms: start.elapsed().as_millis() as u64,
        scope: ctx.scope.clone(),
        profile: ctx.profile,
        workspace_enabled,
        projects_scanned: ctx.projects.clone(),
        summary,
        missing_permissions,
        top_priorities: priorities,
        all_priorities,
        truncated_findings: 0,
        suppressed_findings: 0,
        results,
    }
}
