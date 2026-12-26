use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgnoreRule {
    pub check_id: String,
    pub resource: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreList {
    pub rules: Vec<IgnoreRule>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IgnoreFileFormat {
    Array(Vec<IgnoreRule>),
    Object { ignore: Vec<IgnoreRule> },
}

impl IgnoreList {
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read ignore file {}", path.display()))?;
        let parsed: IgnoreFileFormat = serde_json::from_str(&content)
            .with_context(|| format!("Failed to parse ignore file {}", path.display()))?;
        let rules = match parsed {
            IgnoreFileFormat::Array(r) => r,
            IgnoreFileFormat::Object { ignore } => ignore,
        };
        Ok(Self { rules })
    }

    pub fn is_ignored(&self, check_id: &str, resource: &str) -> bool {
        let today = Utc::now().date_naive();
        let now = Utc::now();
        self.rules.iter().any(|rule| {
            if let Some(exp) = &rule.expires {
                if let Ok(dt) = DateTime::parse_from_rfc3339(exp) {
                    if dt.with_timezone(&Utc) < now {
                        return false;
                    }
                } else if let Ok(d) = NaiveDate::parse_from_str(exp, "%Y-%m-%d") {
                    if d < today {
                        return false;
                    }
                }
            }
            let id_match = rule.check_id == "*" || rule.check_id.eq_ignore_ascii_case(check_id);
            if !id_match {
                return false;
            }
            if rule.resource == "*" || rule.resource == resource {
                return true;
            }
            if let Some(prefix) = rule.resource.strip_suffix('*') {
                return resource.starts_with(prefix);
            }
            false
        })
    }
}
