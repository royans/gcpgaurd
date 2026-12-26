use crate::baseline::PostureSnapshot;
use crate::client::GcpClient;
use crate::ioc::IocFeed;
use crate::model::{Profile, Scope};
use serde_json::Value;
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
    pub orgs: Vec<String>,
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
        let (projects, orgs) = resolve_scope(&client, &scope).await;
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
            orgs,
            snapshot,
        }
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

async fn resolve_scope(client: &GcpClient, scope: &Scope) -> (Vec<String>, Vec<String>) {
    match scope {
        Scope::Project(id) => (vec![id.clone()], Vec::new()),
        Scope::Org(id) => (
            resolve_folder_or_org_projects(client, scope).await,
            vec![id.clone()],
        ),
        Scope::Folder(_) => (
            resolve_folder_or_org_projects(client, scope).await,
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

            let mut projects: Vec<String> = client
                .get_paginated(
                    &client.endpoints.cloudresourcemanager,
                    "v3/projects:search?query=lifecycleState%3AACTIVE",
                    "projects",
                )
                .await
                .unwrap_or_default()
                .iter()
                .filter_map(|p| {
                    p.get("projectId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            if projects.is_empty() {
                projects = client
                    .get_paginated(
                        &client.endpoints.cloudresourcemanager,
                        "v1/projects?filter=lifecycleState%3AACTIVE",
                        "projects",
                    )
                    .await
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|p| {
                        p.get("projectId")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect();
            }
            projects.sort();
            projects.dedup();
            (projects, orgs)
        }
    }
}

async fn resolve_folder_or_org_projects(client: &GcpClient, scope: &Scope) -> Vec<String> {
    let cai_path = format!(
        "v1/{}:searchAllResources?assetTypes=cloudresourcemanager.googleapis.com/Project",
        scope.resource_name()
    );
    if let Ok(results) = client
        .get_paginated(&client.endpoints.cloudasset, &cai_path, "results")
        .await
    {
        let mut ids: Vec<String> = results.iter().filter_map(extract_project_id).collect();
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
        let mut ids: Vec<String> = results
            .iter()
            .filter_map(|p| {
                p.get("projectId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .collect();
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
