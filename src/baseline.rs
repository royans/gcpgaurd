use crate::model::Scope;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PostureSnapshot {
    pub scope: String,
    pub captured_at: String,
    pub iam_bindings: BTreeSet<String>,
    pub sa_key_ids: BTreeSet<String>,
    pub enabled_apis: BTreeSet<String>,
    pub public_endpoints: BTreeSet<String>,
    pub cloud_run_images: BTreeSet<String>,
}

impl PostureSnapshot {
    pub fn new(scope: &Scope) -> Self {
        Self {
            scope: scope.resource_name(),
            captured_at: Utc::now().to_rfc3339(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BaselineDiff {
    pub new_iam_bindings: Vec<String>,
    pub new_sa_key_ids: Vec<String>,
    pub new_enabled_apis: Vec<String>,
    pub new_public_endpoints: Vec<String>,
    pub new_cloud_run_images: Vec<String>,
}

impl BaselineDiff {
    pub fn is_empty(&self) -> bool {
        self.new_iam_bindings.is_empty()
            && self.new_sa_key_ids.is_empty()
            && self.new_enabled_apis.is_empty()
            && self.new_public_endpoints.is_empty()
            && self.new_cloud_run_images.is_empty()
    }
}

pub fn default_baseline_path(scope: &Scope) -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    home.join(".gcpguard")
        .join(format!("baseline-{}.json", scope.slug()))
}

pub fn resolve_baseline_path(arg: Option<&str>, scope: &Scope) -> Option<PathBuf> {
    arg.map(|p| {
        if p.trim().is_empty() {
            default_baseline_path(scope)
        } else {
            PathBuf::from(p)
        }
    })
}

pub async fn save_snapshot(path: &Path, snapshot: &PostureSnapshot) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let json = serde_json::to_string_pretty(snapshot)?;
    tokio::fs::write(path, json).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub async fn load_snapshot(path: &Path) -> Result<PostureSnapshot> {
    let raw = tokio::fs::read_to_string(path).await?;
    let snap: PostureSnapshot = serde_json::from_str(&raw)?;
    Ok(snap)
}

pub fn diff_snapshots(previous: &PostureSnapshot, current: &PostureSnapshot) -> BaselineDiff {
    BaselineDiff {
        new_iam_bindings: current
            .iam_bindings
            .difference(&previous.iam_bindings)
            .cloned()
            .collect(),
        new_sa_key_ids: current
            .sa_key_ids
            .difference(&previous.sa_key_ids)
            .cloned()
            .collect(),
        new_enabled_apis: current
            .enabled_apis
            .difference(&previous.enabled_apis)
            .cloned()
            .collect(),
        new_public_endpoints: current
            .public_endpoints
            .difference(&previous.public_endpoints)
            .cloned()
            .collect(),
        new_cloud_run_images: current
            .cloud_run_images
            .difference(&previous.cloud_run_images)
            .cloned()
            .collect(),
    }
}
