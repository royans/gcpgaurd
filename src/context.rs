use crate::baseline::PostureSnapshot;
use crate::client::GcpClient;
use crate::ioc::IocFeed;
use crate::model::{Profile, Scope};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct AuditContext {
    pub client: GcpClient,
    pub scope: Scope,
    pub profile: Profile,
    pub baseline_days: u32,
    pub recent_days: u32,
    pub ioc_feed: Option<IocFeed>,
    pub save_baseline: Option<PathBuf>,
    pub diff_baseline: Option<PathBuf>,
    pub projects: Vec<String>,
    pub project_numbers: HashMap<String, String>,
    pub orgs: Vec<String>,
    pub trusted_domains: Vec<String>,
    pub trusted_registries: Vec<String>,
    pub snapshot: Arc<Mutex<PostureSnapshot>>,
}

impl AuditContext {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        client: GcpClient,
        scope: Scope,
        profile: Profile,
        baseline_days: u32,
        recent_days: u32,
        ioc_feed: Option<IocFeed>,
        save_baseline: Option<PathBuf>,
        diff_baseline: Option<PathBuf>,
    ) -> Self {
        let (projects, project_numbers, orgs) = resolve_scope(&client, &scope).await;
        let snapshot = Arc::new(Mutex::new(PostureSnapshot::new(&scope)));
        Self {
            client,
            scope,
            profile,
            baseline_days,
            recent_days,
            ioc_feed,
            save_baseline,
            diff_baseline,
            projects,
            project_numbers,
            orgs,
            trusted_domains: Vec::new(),
            trusted_registries: Vec::new(),
            snapshot,
        }
    }

    pub fn with_trusted_domains(mut self, domains: Vec<String>) -> Self {
        self.trusted_domains = domains
            .into_iter()
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self
    }

    pub fn with_trusted_registries(mut self, registries: Vec<String>) -> Self {
        self.trusted_registries = registries
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        self
    }

    pub async fn record_iam_binding(&self, binding: String) {
        self.snapshot.lock().await.iam_bindings.insert(binding);
    }

    pub async fn record_sa_key_id(&self, key_id: String) {
        self.snapshot.lock().await.sa_key_ids.insert(key_id);
    }

    pub async fn record_enabled_api(&self, api: String) {
        self.snapshot.lock().await.enabled_apis.insert(api);
    }

    pub async fn record_public_endpoint(&self, endpoint: String) {
        self.snapshot.lock().await.public_endpoints.insert(endpoint);
    }

    pub async fn record_cloud_run_image(&self, image: String) {
        self.snapshot.lock().await.cloud_run_images.insert(image);
    }
}

async fn resolve_scope(
    client: &GcpClient,
    scope: &Scope,
) -> (Vec<String>, HashMap<String, String>, Vec<String>) {
    let mut project_numbers = HashMap::new();
    match scope {
        Scope::Project(id) => {
            if let Ok(p) = client
                .get_json(
                    &client.endpoints.cloudresourcemanager,
                    &format!("v3/projects/{id}"),
                )
                .await
            {
                if let Some(num) = p
                    .get("name")
                    .and_then(|v| v.as_str())
                    .and_then(|n| n.strip_prefix("projects/"))
                {
                    project_numbers.insert(id.clone(), num.to_string());
                }
            }
            (vec![id.clone()], project_numbers, Vec::new())
        }
        Scope::Org(id) => (
            resolve_folder_or_org_projects(client, scope, &mut project_numbers).await,
            project_numbers,
            vec![id.clone()],
        ),
        Scope::Folder(_) => (
            resolve_folder_or_org_projects(client, scope, &mut project_numbers).await,
            project_numbers,
            Vec::new(),
        ),
        Scope::All => {
            let mut orgs: Vec<String> = client
                .get_paginated(
                    &client.endpoints.cloudresourcemanager,
                    "v3/organizations:search",
                    "organizations",
                )
                .await
                .unwrap_or_default()
                .iter()
                .filter_map(|o| {
                    o.get("name")
                        .and_then(|v| v.as_str())
                        .and_then(|n| n.rsplit('/').next())
                        .map(|s| s.to_string())
                })
                .collect();
            orgs.sort();
            orgs.dedup();

            let mut projects: Vec<String> = Vec::new();
            let v3_projs = client
                .get_paginated(
                    &client.endpoints.cloudresourcemanager,
                    "v3/projects:search?query=lifecycleState%3AACTIVE",
                    "projects",
                )
                .await
                .unwrap_or_default();
            for p in &v3_projs {
                if let Some(pid) = p.get("projectId").and_then(|v| v.as_str()) {
                    projects.push(pid.to_string());
                    if let Some(num) = p
                        .get("name")
                        .and_then(|v| v.as_str())
                        .and_then(|n| n.strip_prefix("projects/"))
                    {
                        project_numbers.insert(pid.to_string(), num.to_string());
                    }
                }
            }
            if projects.is_empty() {
                let v1_projs = client
                    .get_paginated(
                        &client.endpoints.cloudresourcemanager,
                        "v1/projects?filter=lifecycleState%3AACTIVE",
                        "projects",
                    )
                    .await
                    .unwrap_or_default();
                for p in &v1_projs {
                    if let Some(pid) = p.get("projectId").and_then(|v| v.as_str()) {
                        projects.push(pid.to_string());
                        if let Some(num) = p.get("projectNumber").and_then(|v| v.as_str()) {
                            project_numbers.insert(pid.to_string(), num.to_string());
                        }
                    }
                }
            }
            projects.sort();
            projects.dedup();
            (projects, project_numbers, orgs)
        }
    }
}

async fn resolve_folder_or_org_projects(
    client: &GcpClient,
    scope: &Scope,
    project_numbers: &mut HashMap<String, String>,
) -> Vec<String> {
    let cai_path = format!(
        "v1/{}:searchAllResources?assetTypes=cloudresourcemanager.googleapis.com/Project",
        scope.resource_name()
    );
    if let Ok(results) = client
        .get_paginated(&client.endpoints.cloudasset, &cai_path, "results")
        .await
    {
        let mut ids: Vec<String> = Vec::new();
        for asset in &results {
            if let Some(pid) = extract_project_id(asset) {
                if let Some(num) = asset
                    .get("project")
                    .and_then(|v| v.as_str())
                    .and_then(|p| p.strip_prefix("projects/"))
                {
                    project_numbers.insert(pid.clone(), num.to_string());
                }
                ids.push(pid);
            }
        }
        if !ids.is_empty() {
            ids.sort();
            ids.dedup();
            return ids;
        }
    }

    let crm_path = format!("v3/projects?parent={}", scope.resource_name());
    if let Ok(results) = client
        .get_paginated(
            &client.endpoints.cloudresourcemanager,
            &crm_path,
            "projects",
        )
        .await
    {
        let mut ids: Vec<String> = Vec::new();
        for p in &results {
            if let Some(pid) = p.get("projectId").and_then(|v| v.as_str()) {
                ids.push(pid.to_string());
                if let Some(num) = p
                    .get("name")
                    .and_then(|v| v.as_str())
                    .and_then(|n| n.strip_prefix("projects/"))
                {
                    project_numbers.insert(pid.to_string(), num.to_string());
                }
            }
        }
        ids.sort();
        ids.dedup();
        return ids;
    }
    Vec::new()
}

fn extract_project_id(asset: &Value) -> Option<String> {
    if let Some(id) = asset
        .get("additionalAttributes")
        .and_then(|a| a.get("projectId"))
        .and_then(|v| v.as_str())
    {
        return Some(id.to_string());
    }
    if let Some(name) = asset.get("name").and_then(|v| v.as_str()) {
        if let Some(last) = name.rsplit('/').next() {
            if !last.is_empty() {
                return Some(last.to_string());
            }
        }
    }
    asset
        .get("displayName")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}
