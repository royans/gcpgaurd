use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum Scope {
    Project(String),
    Folder(String),
    Org(String),
    All,
}

impl Scope {
    pub fn resource_name(&self) -> String {
        match self {
            Scope::Project(id) => format!("projects/{id}"),
            Scope::Folder(id) => format!("folders/{id}"),
            Scope::Org(id) => format!("organizations/{id}"),
            Scope::All => "all".to_string(),
        }
    }

    pub fn slug(&self) -> String {
        let raw = match self {
            Scope::Project(id) => format!("project-{id}"),
            Scope::Folder(id) => format!("folder-{id}"),
            Scope::Org(id) => format!("org-{id}"),
            Scope::All => "all".to_string(),
        };
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    pub fn is_org_or_folder(&self) -> bool {
        matches!(self, Scope::Folder(_) | Scope::Org(_))
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.resource_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Quick,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckStatus::Pass => write!(f, "PASS"),
            CheckStatus::Warn => write!(f, "WARN"),
            CheckStatus::Fail => write!(f, "FAIL"),
            CheckStatus::Skipped => write!(f, "SKIPPED"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlastRadius {
    #[serde(rename = "Safe for Prod")]
    SafeForProd,
    #[serde(rename = "Dry-Run First")]
    DryRunFirst,
    #[serde(rename = "Sandbox Only")]
    SandboxOnly,
}

impl fmt::Display for BlastRadius {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlastRadius::SafeForProd => write!(f, "Safe for Prod"),
            BlastRadius::DryRunFirst => write!(f, "Dry-Run First"),
            BlastRadius::SandboxOnly => write!(f, "Sandbox Only"),
        }
    }
}

pub fn classify_remediation(rem: Option<&str>) -> (Option<String>, Option<String>) {
    match rem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) if r.starts_with("gcloud ") && !r.contains('<') && !r.contains('>') => {
            (Some(r.to_string()), None)
        }
        Some(r) => (None, Some(r.to_string())),
        None => (None, None),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    pub resource: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub remediation: Option<String>,
}

impl Serialize for Finding {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct FindingJson<'a> {
            resource: &'a str,
            severity: Severity,
            title: &'a str,
            detail: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            remediation: &'a Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            remediation_command: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            remediation_guidance: Option<String>,
        }
        let (remediation_command, remediation_guidance) =
            classify_remediation(self.remediation.as_deref());
        FindingJson {
            resource: &self.resource,
            severity: self.severity,
            title: &self.title,
            detail: &self.detail,
            remediation: &self.remediation,
            remediation_command,
            remediation_guidance,
        }
        .serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriorityFinding {
    pub check_id: String,
    pub risk_score: u8,
    pub priority: String,
    pub severity: Severity,
    pub blast_radius: BlastRadius,
    pub needs_investigation: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub investigation_hint: Option<String>,
    pub resource: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_guidance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub name: String,
    pub category: String,
    pub status: CheckStatus,
    pub blast_radius: BlastRadius,
    pub summary: String,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

impl CheckResult {
    pub fn pass(
        id: &str,
        name: &str,
        category: &str,
        blast_radius: BlastRadius,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            category: category.to_string(),
            status: CheckStatus::Pass,
            blast_radius,
            summary: summary.into(),
            findings: Vec::new(),
            skip_reason: None,
        }
    }

    pub fn warn(
        id: &str,
        name: &str,
        category: &str,
        blast_radius: BlastRadius,
        summary: impl Into<String>,
        findings: Vec<Finding>,
    ) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            category: category.to_string(),
            status: CheckStatus::Warn,
            blast_radius,
            summary: summary.into(),
            findings,
            skip_reason: None,
        }
    }

    pub fn fail(
        id: &str,
        name: &str,
        category: &str,
        blast_radius: BlastRadius,
        summary: impl Into<String>,
        findings: Vec<Finding>,
    ) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            category: category.to_string(),
            status: CheckStatus::Fail,
            blast_radius,
            summary: summary.into(),
            findings,
            skip_reason: None,
        }
    }

    pub fn skipped(
        id: &str,
        name: &str,
        category: &str,
        blast_radius: BlastRadius,
        reason: impl Into<String>,
    ) -> Self {
        let reason_str = reason.into();
        Self {
            id: id.to_string(),
            name: name.to_string(),
            category: category.to_string(),
            status: CheckStatus::Skipped,
            blast_radius,
            summary: reason_str.clone(),
            findings: Vec::new(),
            skip_reason: Some(reason_str),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_checks: usize,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub skipped: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
    pub medium_findings: usize,
    pub low_findings: usize,
    pub info_findings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub tool: String,
    pub version: String,
    pub build_time: String,
    pub repository: String,
    pub docs_url: String,
    pub timestamp: String,
    pub duration_ms: u64,
    pub scope: Scope,
    pub profile: Profile,
    pub workspace_enabled: bool,
    pub projects_scanned: Vec<String>,
    pub summary: ReportSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_priorities: Vec<PriorityFinding>,
    #[serde(skip)]
    pub all_priorities: Vec<PriorityFinding>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub truncated_findings: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed_findings: usize,
    pub results: Vec<CheckResult>,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

impl AuditReport {
    pub fn apply_ignore_list(&mut self, ignore: &crate::ignore::IgnoreList) {
        let mut suppressed = 0usize;
        for r in &mut self.results {
            let before = r.findings.len();
            r.findings
                .retain(|f| !ignore.is_ignored(&r.id, &f.resource));
            suppressed += before - r.findings.len();
            if before > 0 && r.findings.is_empty() && r.status != CheckStatus::Skipped {
                r.status = CheckStatus::Pass;
                r.summary = "All findings suppressed by ignore file".to_string();
            }
        }
        self.all_priorities
            .retain(|p| !ignore.is_ignored(&p.check_id, &p.resource));
        self.top_priorities = self.all_priorities.iter().take(25).cloned().collect();
        self.suppressed_findings += suppressed;

        // Recompute summary counts after suppression
        self.summary = ReportSummary {
            total_checks: self.results.len(),
            ..Default::default()
        };
        for r in &self.results {
            match r.status {
                CheckStatus::Pass => self.summary.passed += 1,
                CheckStatus::Warn => self.summary.warned += 1,
                CheckStatus::Fail => self.summary.failed += 1,
                CheckStatus::Skipped => self.summary.skipped += 1,
            }
            for f in &r.findings {
                match f.severity {
                    Severity::Critical => self.summary.critical_findings += 1,
                    Severity::High => self.summary.high_findings += 1,
                    Severity::Medium => self.summary.medium_findings += 1,
                    Severity::Low => self.summary.low_findings += 1,
                    Severity::Info => self.summary.info_findings += 1,
                }
            }
        }
    }

    pub fn apply_filters(
        &mut self,
        only_failed: bool,
        min_severity: Option<Severity>,
        max_findings: Option<usize>,
    ) {
        if only_failed {
            self.results
                .retain(|r| matches!(r.status, CheckStatus::Fail | CheckStatus::Warn));
        }

        if let Some(min_sev) = min_severity {
            for r in &mut self.results {
                r.findings.retain(|f| f.severity >= min_sev);
            }
        }

        if let Some(max) = max_findings {
            let mut remaining = max;
            let mut omitted = 0usize;
            for r in &mut self.results {
                if r.findings.len() > remaining {
                    omitted += r.findings.len() - remaining;
                    r.findings.truncate(remaining);
                    remaining = 0;
                } else {
                    remaining -= r.findings.len();
                }
            }
            self.truncated_findings = omitted;
        }
    }
}
