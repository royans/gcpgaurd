use crate::cli::{FailOnArg, FormatArg};
use crate::model::{AuditReport, CheckStatus, Severity};
use anyhow::Result;
use serde_json::json;

/// Strip ANSI CSI/OSC escape sequences and control characters from untrusted API strings.
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek() {
                Some(&'[') => {
                    chars.next();
                    for nc in chars.by_ref() {
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

pub fn render_report(
    report: &AuditReport,
    format: FormatArg,
    use_color: bool,
    all_findings: bool,
) -> Result<String> {
    match format {
        FormatArg::Terminal => Ok(render_terminal(report, use_color, all_findings)),
        FormatArg::Json => Ok(serde_json::to_string_pretty(report)?),
        FormatArg::Sarif => Ok(serde_json::to_string_pretty(&render_sarif(report))?),
        FormatArg::Markdown => Ok(render_markdown(report)),
    }
}

pub fn render_terminal(report: &AuditReport, use_color: bool, all_findings: bool) -> String {
    let (green, yellow, red, cyan, dim, bold, reset) = if use_color {
        (
            "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[36m", "\x1b[2m", "\x1b[1m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let mut out = String::new();
    let sep = "=".repeat(78);
    let thin = "-".repeat(78);

    // 1. Header Box
    out.push_str(&format!("{sep}\n"));
    out.push_str(&format!(
        "{bold}gcpguard v{} (built {}){reset} — Read-Only GCP & Workspace Security Auditor\n",
        report.version, report.build_time
    ));
    out.push_str(&format!(
        "{dim}Repo: {} | Docs: {}{reset}\n",
        report.repository, report.docs_url
    ));
    out.push_str(&format!(
        "Scope: {} | Profile: {:?} | Projects: {} | Duration: {:.2}s\n",
        sanitize_terminal(&report.scope.to_string()),
        report.profile,
        report.projects_scanned.len(),
        report.duration_ms as f64 / 1000.0
    ));

    let (mut p0, mut p1, mut p2, mut p3) = (0usize, 0usize, 0usize, 0usize);
    for p in &report.all_priorities {
        match p.priority.as_str() {
            "P0" => p0 += 1,
            "P1" => p1 += 1,
            "P2" => p2 += 1,
            _ => p3 += 1,
        }
    }
    out.push_str(&format!(
        "Checks: {green}{} PASS{reset} | {yellow}{} WARN{reset} | {red}{} FAIL{reset} | {dim}{} SKIPPED{reset}\n",
        report.summary.passed, report.summary.warned, report.summary.failed, report.summary.skipped
    ));
    out.push_str(&format!(
        "Priorities: {red}{} P0 Immediate{reset} | {red}{} P1 Urgent{reset} | {yellow}{} P2 Moderate{reset} | {dim}{} P3 Review{reset}\n",
        p0, p1, p2, p3
    ));
    out.push_str(&format!("{sep}\n"));

    // 2. Priority Action Queue (sorted highest risk_score -> lowest)
    if !report.all_priorities.is_empty() {
        out.push_str(&format!(
            "\n{bold}PRIORITY ACTION QUEUE (Highest Risk First){reset}\n{thin}\n"
        ));
        let mut p3_by_check: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut p3_suppressed: usize = 0;

        for (idx, p) in report.all_priorities.iter().enumerate() {
            if !all_findings && p.priority == "P3" {
                let count = p3_by_check.entry(p.check_id.clone()).or_insert(0);
                *count += 1;
                if *count > 3 {
                    p3_suppressed += 1;
                    continue;
                }
            }

            let p_color = match p.priority.as_str() {
                "P0" | "P1" => red,
                "P2" => yellow,
                _ => dim,
            };
            out.push_str(&format!(
                "{bold}#{:<2}{reset} {p_color}[{:>3}/100 {}]{reset} {cyan}{:<6}{reset} {}\n",
                idx + 1,
                p.risk_score,
                p.priority,
                p.check_id,
                sanitize_terminal(&p.resource)
            ));
            out.push_str(&format!(
                "    Issue: {} ({})\n",
                sanitize_terminal(&p.title),
                p.blast_radius
            ));
            if let Some(detail) = &p.detail {
                if p.priority != "P3" || p.check_id == "GCP-01" || p.check_id == "GCP-06" {
                    out.push_str(&format!(
                        "    {dim}Context:{reset} {}\n",
                        sanitize_terminal(detail)
                    ));
                }
            }
            if p.needs_investigation {
                if let Some(hint) = &p.investigation_hint {
                    out.push_str(&format!(
                        "    {yellow}? Investigate:{reset} {}\n",
                        sanitize_terminal(hint)
                    ));
                }
            }
            if let Some(cmd) = &p.remediation_command {
                out.push_str(&format!(
                    "    {dim}Fix:{reset} {}\n",
                    sanitize_terminal(cmd)
                ));
            } else if let Some(guide) = &p.remediation_guidance {
                out.push_str(&format!(
                    "    {dim}Fix:{reset} {}\n",
                    sanitize_terminal(guide)
                ));
            }
        }
        if p3_suppressed > 0 {
            out.push_str(&format!(
                "{dim}... +{p3_suppressed} more P3 review finding(s) collapsed (pass --all-findings or --format json to list all){reset}\n"
            ));
        }
    }

    // 3. Compact Check Matrix (FAIL -> WARN -> PASS -> SKIPPED)
    out.push_str(&format!("\n{bold}CHECK MATRIX{reset}\n{thin}\n"));
    let mut sorted_results: Vec<_> = report.results.iter().collect();
    sorted_results.sort_by_key(|r| match r.status {
        CheckStatus::Fail => 0,
        CheckStatus::Warn => 1,
        CheckStatus::Pass => 2,
        CheckStatus::Skipped => 3,
    });
    for r in &sorted_results {
        let tag = match r.status {
            CheckStatus::Pass => format!("{green}[PASS]   {reset}"),
            CheckStatus::Warn => format!("{yellow}[WARN]   {reset}"),
            CheckStatus::Fail => format!("{red}[FAIL]   {reset}"),
            CheckStatus::Skipped => format!("{dim}[SKIPPED]{reset}"),
        };
        let count_str = if r.findings.is_empty() {
            String::new()
        } else {
            format!(" ({} findings)", r.findings.len())
        };
        out.push_str(&format!(
            "{} {:<6} {:<48}{} {dim}[{}]{reset}\n",
            tag,
            r.id,
            sanitize_terminal(&r.name),
            count_str,
            r.blast_radius
        ));
    }

    // 4. Compact Skipped Checks Summary
    let skipped: Vec<_> = sorted_results
        .iter()
        .filter(|r| r.status == CheckStatus::Skipped)
        .collect();
    if !skipped.is_empty() {
        out.push_str(&format!("\n{bold}SKIPPED CHECKS{reset}\n{thin}\n"));
        for r in skipped {
            let reason = r.skip_reason.as_deref().unwrap_or("");
            let note = if reason.contains("not been used in project") || reason.contains("disabled")
            {
                "API disabled in project (unused — safe unless feature is needed)"
            } else {
                "Missing read-only IAM permission (see docs/iam-setup.md)"
            };
            out.push_str(&format!("  {dim}{:<6} {}{reset}\n", r.id, note));
        }
    }

    out.push_str(&format!("{thin}\n"));
    out.push_str(&format!(
        "{dim}Check details & LLM remediation context: {}{reset}\n",
        report.docs_url
    ));
    out
}

pub fn render_markdown(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str("# gcpguard Security Posture Report\n\n");
    out.push_str(&format!(
        "- **Version:** `v{}` (built `{}`)\n",
        report.version, report.build_time
    ));
    out.push_str(&format!("- **Repository:** {}\n", report.repository));
    out.push_str(&format!("- **Check Reference:** {}\n", report.docs_url));
    out.push_str(&format!("- **Scope:** `{}`\n", report.scope));
    out.push_str(&format!("- **Profile:** `{:?}`\n", report.profile));
    out.push_str(&format!("- **Timestamp:** `{}`\n", report.timestamp));
    out.push_str(&format!(
        "- **Summary:** {} PASS, {} WARN, {} FAIL, {} SKIPPED ({:.2}s)\n\n",
        report.summary.passed,
        report.summary.warned,
        report.summary.failed,
        report.summary.skipped,
        report.duration_ms as f64 / 1000.0
    ));

    out.push_str("| Check | Name | Status | Blast Radius | Summary |\n");
    out.push_str("|---|---|---|---|---|\n");
    for r in &report.results {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            r.id, r.name, r.status, r.blast_radius, r.summary
        ));
    }

    let with_findings: Vec<_> = report
        .results
        .iter()
        .filter(|r| !r.findings.is_empty())
        .collect();
    if !with_findings.is_empty() {
        out.push_str("\n## Findings\n\n");
        for r in with_findings {
            out.push_str(&format!("### {} — {}\n\n", r.id, r.name));
            for f in &r.findings {
                out.push_str(&format!(
                    "- **[{}]** `{}`: {} — {}\n",
                    f.severity, f.resource, f.title, f.detail
                ));
                if let Some(rem) = &f.remediation {
                    out.push_str(&format!("  - Remediation: `{rem}`\n"));
                }
            }
            out.push('\n');
        }
    }
    out
}

pub fn render_sarif(report: &AuditReport) -> serde_json::Value {
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for r in &report.results {
        rules.push(json!({
            "id": r.id,
            "name": r.name,
            "shortDescription": { "text": r.name },
            "properties": {
                "category": r.category,
                "blastRadius": r.blast_radius.to_string()
            }
        }));

        for f in &r.findings {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            results.push(json!({
                "ruleId": r.id,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.detail) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.resource }
                    }
                }]
            }));
        }
    }

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "gcpguard",
                    "version": report.version,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

pub fn should_fail(report: &AuditReport, fail_on: Option<FailOnArg>) -> bool {
    let Some(threshold) = fail_on else {
        return false;
    };
    let min_sev = match threshold {
        FailOnArg::Critical => Severity::Critical,
        FailOnArg::High => Severity::High,
        FailOnArg::Medium => Severity::Medium,
    };
    report
        .results
        .iter()
        .filter(|r| r.status == CheckStatus::Fail)
        .flat_map(|r| r.findings.iter())
        .any(|f| f.severity >= min_sev)
}
