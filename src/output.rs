use crate::cli::{FailOnArg, FormatArg};
use crate::model::{AuditReport, CheckStatus, Severity};
use anyhow::Result;
use serde_json::json;

const MAX_TERMINAL_FINDINGS_PER_CHECK: usize = 10;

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
    let (green, yellow, red, dim, bold, reset) = if use_color {
        (
            "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[1m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };

    let mut out = String::new();
    out.push_str(&format!(
        "{bold}gcpguard v{} (built {}){reset} — Read-Only GCP & Google Workspace Security Posture Auditor\n",
        report.version, report.build_time
    ));
    out.push_str(&format!(
        "{dim}Repo: {} | Docs: {}{reset}\n",
        report.repository, report.docs_url
    ));
    out.push_str(&format!(
        "Scope: {} | Profile: {:?} | Projects: {}\n",
        sanitize_terminal(&report.scope.to_string()),
        report.profile,
        report.projects_scanned.len()
    ));
    out.push_str(&"-".repeat(78));
    out.push('\n');

    for r in &report.results {
        let tag = match r.status {
            CheckStatus::Pass => format!("{green}[PASS]   {reset}"),
            CheckStatus::Warn => format!("{yellow}[WARN]   {reset}"),
            CheckStatus::Fail => format!("{red}[FAIL]   {reset}"),
            CheckStatus::Skipped => format!("{dim}[SKIPPED]{reset}"),
        };
        out.push_str(&format!(
            "{} {:<7} {:<45} ({})\n",
            tag,
            r.id,
            sanitize_terminal(&r.name),
            r.blast_radius
        ));
        if r.status == CheckStatus::Skipped {
            if let Some(reason) = &r.skip_reason {
                out.push_str(&format!(
                    "         {dim}Reason: {}{reset}\n",
                    sanitize_terminal(reason)
                ));
            }
        }
        let limit = if all_findings {
            r.findings.len()
        } else {
            MAX_TERMINAL_FINDINGS_PER_CHECK
        };
        for f in r.findings.iter().take(limit) {
            let sev_color = match f.severity {
                Severity::Critical | Severity::High => red,
                Severity::Medium => yellow,
                Severity::Low | Severity::Info => dim,
            };
            out.push_str(&format!(
                "         - {sev_color}[{}]{reset} {}: {}\n",
                f.severity,
                sanitize_terminal(&f.resource),
                sanitize_terminal(&f.title)
            ));
            if let Some(rem) = &f.remediation {
                out.push_str(&format!(
                    "           {dim}Fix: {}{reset}\n",
                    sanitize_terminal(rem)
                ));
            }
        }
        if !all_findings && r.findings.len() > MAX_TERMINAL_FINDINGS_PER_CHECK {
            out.push_str(&format!(
                "         {dim}... and {} more finding(s) (pass --all-findings or --format json){reset}\n",
                r.findings.len() - MAX_TERMINAL_FINDINGS_PER_CHECK
            ));
        }
    }

    out.push_str(&"-".repeat(78));
    out.push('\n');
    out.push_str(&format!(
        "Summary: {} checks | {green}{} PASS{reset} | {yellow}{} WARN{reset} | {red}{} FAIL{reset} | {dim}{} SKIPPED{reset} ({:.2}s)\n",
        report.summary.total_checks,
        report.summary.passed,
        report.summary.warned,
        report.summary.failed,
        report.summary.skipped,
        report.duration_ms as f64 / 1000.0
    ));
    out.push_str(&format!(
        "Findings: {red}{} CRITICAL{reset} | {red}{} HIGH{reset} | {yellow}{} MEDIUM{reset} | {} LOW | {} INFO\n",
        report.summary.critical_findings,
        report.summary.high_findings,
        report.summary.medium_findings,
        report.summary.low_findings,
        report.summary.info_findings
    ));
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
