use crate::checks::{finalize_findings, skip_on_perm, Check};
use crate::context::AuditContext;
use crate::model::{BlastRadius, CheckResult, Finding, Severity};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;
use std::sync::Arc;

pub fn all_checks() -> Vec<Arc<dyn Check>> {
    vec![
        Arc::new(Gcp23GkeHardening),
        Arc::new(Gcp24VpcFirewallExposure),
        Arc::new(Gcp25WifUnconditionedProviders),
        Arc::new(Gcp26ArtifactRegistryHardening),
        Arc::new(Gcp27SecretManagerHardening),
        Arc::new(Gcp28GceMetadataAndOsLogin),
        Arc::new(Gcp29PubSubHardening),
        Arc::new(Gcp30CloudDnsDnssec),
        Arc::new(Gcp31CustomRolePrivesc),
        Arc::new(Gcp32CloudSchedulerTokenExfil),
        Arc::new(Gcp33ApiGatewayOidcMinting),
        Arc::new(Gcp34DeploymentManagerPivot),
        Arc::new(Gcp35CloudWorkflowsPrivilegedSa),
        Arc::new(Gcp36GcsHmacKeys),
    ]
}

// Shared helpers `skip_on_perm` and `finalize_findings` live in `crate::checks`.

// ============================================================================
// GCP-23: GKE Cluster Hardening
// ============================================================================
struct Gcp23GkeHardening;

#[async_trait]
impl Check for Gcp23GkeHardening {
    fn id(&self) -> &'static str {
        "GCP-23"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "GKE Cluster Hardening (ABAC, Workload Identity, Control Plane)"
    }
    fn category(&self) -> &'static str {
        "Compute & Kubernetes"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("v1/projects/{proj}/locations/-/clusters");
            match ctx
                .client
                .get_json(&ctx.client.endpoints.container, &path)
                .await
            {
                Ok(val) => {
                    any_ok = true;
                    let clusters = val
                        .get("clusters")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    for cl in clusters {
                        let cname = cl.get("name").and_then(|v| v.as_str()).unwrap_or("gke");
                        let loc = cl.get("location").and_then(|v| v.as_str()).unwrap_or("-");
                        let res = format!("projects/{proj}/locations/{loc}/clusters/{cname}");

                        if cl.pointer("/legacyAbac/enabled").and_then(|v| v.as_bool()) == Some(true)
                        {
                            findings.push(Finding {
                                resource: res.clone(),
                                severity: Severity::Critical,
                                title: "GKE Legacy ABAC enabled".to_string(),
                                detail: format!("Cluster {cname} has legacyAbac.enabled=true."),
                                remediation: Some(format!(
                                    "gcloud container clusters update {cname} --location={loc} --no-enable-legacy-abac --project={proj}"
                                )),
                            });
                        }

                        let wi_pool = cl
                            .pointer("/workloadIdentityConfig/workloadPool")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if wi_pool.is_empty() {
                            findings.push(Finding {
                                resource: res.clone(),
                                severity: Severity::High,
                                title: "GKE Workload Identity disabled".to_string(),
                                detail: format!(
                                    "Cluster {cname} lacks workloadIdentityConfig.workloadPool."
                                ),
                                remediation: Some(format!(
                                    "gcloud container clusters update {cname} --location={loc} --workload-pool={proj}.svc.id.goog --project={proj}"
                                )),
                            });
                        }

                        let man_enabled = cl
                            .pointer("/masterAuthorizedNetworksConfig/enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let open_man = cl
                            .pointer("/masterAuthorizedNetworksConfig/cidrBlocks")
                            .and_then(|v| v.as_array())
                            .map(|b| {
                                b.iter().any(|c| {
                                    c.get("cidrBlock").and_then(|v| v.as_str()) == Some("0.0.0.0/0")
                                })
                            })
                            .unwrap_or(false);
                        if !man_enabled || open_man {
                            findings.push(Finding {
                                resource: res.clone(),
                                severity: Severity::High,
                                title: "GKE control plane open (Master Authorized Networks missing or 0.0.0.0/0)".to_string(),
                                detail: format!(
                                    "Cluster {cname} has masterAuthorizedNetworksConfig.enabled={man_enabled}, open_0_0_0_0={open_man}."
                                ),
                                remediation: Some(format!(
                                    "gcloud container clusters update {cname} --location={loc} --enable-master-authorized-networks --project={proj}"
                                )),
                            });
                        }

                        let node_pools = cl
                            .get("nodePools")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        for np in node_pools {
                            let np_name = np.get("name").and_then(|v| v.as_str()).unwrap_or("pool");
                            let sa = np
                                .pointer("/config/serviceAccount")
                                .and_then(|v| v.as_str())
                                .unwrap_or("default");
                            let broad = np
                                .pointer("/config/oauthScopes")
                                .and_then(|v| v.as_array())
                                .map(|s| {
                                    s.iter().any(|x| {
                                        x.as_str().unwrap_or("").contains("cloud-platform")
                                    })
                                })
                                .unwrap_or(false);
                            if (sa == "default"
                                || sa.ends_with("-compute@developer.gserviceaccount.com"))
                                && broad
                            {
                                findings.push(Finding {
                                    resource: format!("{res}/nodePools/{np_name}"),
                                    severity: Severity::High,
                                    title: format!("GKE node pool {np_name} uses default SA + cloud-platform scope"),
                                    detail: format!("Node pool {np_name} on {cname} uses {sa} with full cloud-platform scope."),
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/container.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All GKE clusters have Workload Identity, Master Authorized Networks, and least-privilege node SAs",
        )
    }
}

// ============================================================================
// GCP-24: VPC Firewall 0.0.0.0/0 Management & DB Exposure
// ============================================================================
struct Gcp24VpcFirewallExposure;

#[async_trait]
impl Check for Gcp24VpcFirewallExposure {
    fn id(&self) -> &'static str {
        "GCP-24"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "VPC Firewall 0.0.0.0/0 Management & DB Exposure"
    }
    fn category(&self) -> &'static str {
        "Network & Perimeter"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let sensitive_ports = [
            "22", "3389", "3306", "5432", "6379", "27017", "6443", "9200",
        ];
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            // Best-effort check: are there any running VMs with external IPs in this project?
            let has_exposed_vm = match ctx
                .client
                .get_json(
                    &ctx.client.endpoints.compute,
                    &format!("compute/v1/projects/{proj}/aggregated/instances"),
                )
                .await
            {
                Ok(val) => val
                    .get("items")
                    .and_then(|v| v.as_object())
                    .map(|items| {
                        items.values().any(|zv| {
                            zv.get("instances")
                                .and_then(|v| v.as_array())
                                .map(|insts| {
                                    insts.iter().any(|inst| {
                                        inst.get("status").and_then(|v| v.as_str())
                                            == Some("RUNNING")
                                            && inst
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
                                                .unwrap_or(false)
                                    })
                                })
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(true),
                Err(_) => true,
            };

            let path = format!("compute/v1/projects/{proj}/global/firewalls");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.compute, &path, "items")
                .await
            {
                Ok(rules) => {
                    any_ok = true;
                    for fw in rules {
                        if fw.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
                            continue;
                        }
                        if fw.get("direction").and_then(|v| v.as_str()) != Some("INGRESS") {
                            continue;
                        }
                        let open_src = fw
                            .get("sourceRanges")
                            .and_then(|v| v.as_array())
                            .map(|r| {
                                r.iter()
                                    .any(|x| matches!(x.as_str(), Some("0.0.0.0/0") | Some("::/0")))
                            })
                            .unwrap_or(false);
                        if !open_src {
                            continue;
                        }
                        let fw_name = fw.get("name").and_then(|v| v.as_str()).unwrap_or("fw");
                        let allowed = fw
                            .get("allowed")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let risky = allowed.iter().any(|a| {
                            let proto = a.get("IPProtocol").and_then(|v| v.as_str()).unwrap_or("");
                            if proto == "all" {
                                return true;
                            }
                            let ports = a
                                .get("ports")
                                .and_then(|v| v.as_array())
                                .cloned()
                                .unwrap_or_default();
                            if (proto == "tcp" || proto == "udp") && ports.is_empty() {
                                return true;
                            }
                            ports.iter().any(|p| {
                                let ps = p.as_str().unwrap_or("");
                                sensitive_ports.contains(&ps)
                            })
                        });
                        if risky {
                            let (sev, suffix) = if has_exposed_vm {
                                (Severity::Critical, "")
                            } else {
                                (Severity::Medium, " (no running VMs with external IP)")
                            };
                            findings.push(Finding {
                                resource: format!("projects/{proj}/global/firewalls/{fw_name}"),
                                severity: sev,
                                title: format!("Firewall {fw_name} exposes management/DB ports to 0.0.0.0/0{suffix}"),
                                detail: format!("Ingress rule {fw_name} allows 0.0.0.0/0 or ::/0 on all or sensitive ports."),
                                remediation: Some(format!(
                                    "gcloud compute firewall-rules update {fw_name} --source-ranges=<CORP_CIDR> --project={proj}"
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/compute.securityAdmin or compute.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No VPC firewall rules expose management or database ports to 0.0.0.0/0",
        )
    }
}

// ============================================================================
// GCP-25: Workload Identity Federation Unconditioned Providers
// ============================================================================
struct Gcp25WifUnconditionedProviders;

#[async_trait]
impl Check for Gcp25WifUnconditionedProviders {
    fn id(&self) -> &'static str {
        "GCP-25"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Workload Identity Federation Unconditioned Providers"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let pools_path = format!("v1/projects/{proj}/locations/global/workloadIdentityPools");
            match ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.iam,
                    &pools_path,
                    "workloadIdentityPools",
                )
                .await
            {
                Ok(pools) => {
                    any_ok = true;
                    for pool in pools {
                        let pool_name = pool.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if pool_name.is_empty() {
                            continue;
                        }
                        let prov_path = format!("v1/{pool_name}/providers");
                        if let Ok(providers) = ctx
                            .client
                            .get_paginated(&ctx.client.endpoints.iam, &prov_path, "providers")
                            .await
                        {
                            for prov in providers {
                                let pname =
                                    prov.get("name").and_then(|v| v.as_str()).unwrap_or("prov");
                                let cond = prov
                                    .get("attributeCondition")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                if cond.trim().is_empty() {
                                    findings.push(Finding {
                                        resource: pname.to_string(),
                                        severity: Severity::Critical,
                                        title: "WIF provider missing attributeCondition".to_string(),
                                        detail: format!(
                                            "Workload Identity provider {pname} has no attributeCondition, allowing any external OIDC identity to authenticate."
                                        ),
                                        remediation: Some(format!(
                                            "Set --attribute-condition on {pname} (e.g. assertion.repository_owner=='<ORG>')"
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/iam.workloadIdentityPoolViewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Workload Identity Federation providers enforce attributeCondition",
        )
    }
}

// ============================================================================
// GCP-26: Artifact Registry Public Repos & Mutable Tags
// ============================================================================
struct Gcp26ArtifactRegistryHardening;

#[async_trait]
impl Check for Gcp26ArtifactRegistryHardening {
    fn id(&self) -> &'static str {
        "GCP-26"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Artifact Registry Public Repos & Mutable Tags"
    }
    fn category(&self) -> &'static str {
        "Supply Chain"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("v1/projects/{proj}/locations/-/repositories");
            match ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.artifactregistry,
                    &path,
                    "repositories",
                )
                .await
            {
                Ok(repos) => {
                    any_ok = true;
                    for r in repos {
                        let rname = r.get("name").and_then(|v| v.as_str()).unwrap_or("repo");
                        let fmt = r.get("format").and_then(|v| v.as_str()).unwrap_or("");
                        if fmt == "DOCKER"
                            && r.pointer("/dockerConfig/immutableTags")
                                .and_then(|v| v.as_bool())
                                != Some(true)
                        {
                            findings.push(Finding {
                                resource: rname.to_string(),
                                severity: Severity::Medium,
                                title: "Artifact Registry Docker repo allows mutable tags"
                                    .to_string(),
                                detail: format!(
                                    "Repository {rname} does not enforce immutableTags."
                                ),
                                remediation: None,
                            });
                        }
                        if let Ok(iam) = ctx
                            .client
                            .get_json(
                                &ctx.client.endpoints.artifactregistry,
                                &format!("v1/{rname}:getIamPolicy"),
                            )
                            .await
                        {
                            let s = iam.to_string();
                            if s.contains("allUsers") || s.contains("allAuthenticatedUsers") {
                                findings.push(Finding {
                                    resource: rname.to_string(),
                                    severity: Severity::Critical,
                                    title: "Artifact Registry repository is publicly readable"
                                        .to_string(),
                                    detail: format!(
                                        "Repository {rname} grants allUsers/allAuthenticatedUsers."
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/artifactregistry.reader",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Artifact Registry repositories are private with immutable tags",
        )
    }
}

// ============================================================================
// GCP-27: Secret Manager Public Access & Missing Rotation
// ============================================================================
struct Gcp27SecretManagerHardening;

#[async_trait]
impl Check for Gcp27SecretManagerHardening {
    fn id(&self) -> &'static str {
        "GCP-27"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Secret Manager Public Access & Missing Rotation"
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
            let path = format!("v1/projects/{proj}/secrets");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.secretmanager, &path, "secrets")
                .await
            {
                Ok(secrets) => {
                    any_ok = true;
                    let total_secrets = secrets.len();
                    let mut no_rotation_count = 0usize;
                    for sec in secrets {
                        let sname = sec.get("name").and_then(|v| v.as_str()).unwrap_or("secret");
                        if sec.get("rotation").is_none() {
                            no_rotation_count += 1;
                        }
                        if let Ok(iam) = ctx
                            .client
                            .get_json(
                                &ctx.client.endpoints.secretmanager,
                                &format!("v1/{sname}:getIamPolicy"),
                            )
                            .await
                        {
                            let s = iam.to_string();
                            if s.contains("allUsers") || s.contains("allAuthenticatedUsers") {
                                findings.push(Finding {
                                    resource: sname.to_string(),
                                    severity: Severity::Critical,
                                    title: "Secret Manager secret grants public access".to_string(),
                                    detail: format!(
                                        "Secret {sname} grants allUsers/allAuthenticatedUsers."
                                    ),
                                    remediation: None,
                                });
                            }
                        }
                    }
                    if no_rotation_count > 0 {
                        findings.push(Finding {
                            resource: format!("projects/{proj}/secrets"),
                            severity: Severity::Low,
                            title: format!(
                                "{no_rotation_count} of {total_secrets} Secret Manager secrets have no rotation policy"
                            ),
                            detail: format!(
                                "Project {proj} has {no_rotation_count}/{total_secrets} secrets without an automatic rotation schedule."
                            ),
                            remediation: None,
                        });
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/secretmanager.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Secret Manager secrets are private and have rotation policies",
        )
    }
}

// ============================================================================
// GCP-28: GCE Project Metadata: OS Login & Plaintext Startup Secrets
// ============================================================================
struct Gcp28GceMetadataAndOsLogin;

#[async_trait]
impl Check for Gcp28GceMetadataAndOsLogin {
    fn id(&self) -> &'static str {
        "GCP-28"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "GCE Project Metadata (OS Login & Startup-Script Secrets)"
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
            let path = format!("compute/v1/projects/{proj}");
            match ctx
                .client
                .get_json(&ctx.client.endpoints.compute, &path)
                .await
            {
                Ok(val) => {
                    any_ok = true;
                    let items = val
                        .pointer("/commonInstanceMetadata/items")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();

                    let oslogin_enabled = items.iter().any(|i| {
                        i.get("key").and_then(|v| v.as_str()) == Some("enable-oslogin")
                            && i.get("value")
                                .and_then(|v| v.as_str())
                                .map(|s| s.eq_ignore_ascii_case("true"))
                                .unwrap_or(false)
                    });
                    let has_vms = match ctx
                        .client
                        .get_json(
                            &ctx.client.endpoints.compute,
                            &format!("compute/v1/projects/{proj}/aggregated/instances"),
                        )
                        .await
                    {
                        Ok(inst_val) => inst_val
                            .get("items")
                            .and_then(|v| v.as_object())
                            .map(|items| {
                                items.values().any(|zv| {
                                    zv.get("instances")
                                        .and_then(|v| v.as_array())
                                        .map(|a| !a.is_empty())
                                        .unwrap_or(false)
                                })
                            })
                            .unwrap_or(true),
                        Err(_) => true,
                    };
                    if !oslogin_enabled && has_vms {
                        findings.push(Finding {
                            resource: format!("projects/{proj}"),
                            severity: Severity::Medium,
                            title: "GCE OS Login not enabled at project metadata".to_string(),
                            detail: format!("Project {proj} does not set enable-oslogin=TRUE."),
                            remediation: Some(format!(
                                "gcloud compute project-info add-metadata --metadata=enable-oslogin=TRUE --project={proj}"
                            )),
                        });
                    }

                    for item in items {
                        let k = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
                        let v = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                        let suspect = v.contains("AIzaSy")
                            || v.contains("BEGIN PRIVATE KEY")
                            || v.contains("ghp_")
                            || v.contains("github_pat_")
                            || v.contains("sk-proj-")
                            || v.contains("AKIA");
                        if suspect {
                            // Never print the secret value!
                            findings.push(Finding {
                                resource: format!("projects/{proj}/metadata/{k}"),
                                severity: Severity::Critical,
                                title: format!("Plaintext secret in GCE project metadata key {k}"),
                                detail: format!(
                                    "Project metadata key {k} on {proj} contains a secret-like token (value redacted)."
                                ),
                                remediation: None,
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/compute.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "GCE OS Login is enabled and no plaintext secrets exist in project metadata",
        )
    }
}

// ============================================================================
// GCP-29: Pub/Sub Public Topics & Unauthenticated Push Subscriptions
// ============================================================================
struct Gcp29PubSubHardening;

#[async_trait]
impl Check for Gcp29PubSubHardening {
    fn id(&self) -> &'static str {
        "GCP-29"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Pub/Sub Public Topics & Unauthenticated Push Endpoints"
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
            match ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.pubsub,
                    &format!("v1/projects/{proj}/topics"),
                    "topics",
                )
                .await
            {
                Ok(topics) => {
                    any_ok = true;
                    for t in topics {
                        let tname = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if let Ok(iam) = ctx
                            .client
                            .get_json(
                                &ctx.client.endpoints.pubsub,
                                &format!("v1/{tname}:getIamPolicy"),
                            )
                            .await
                        {
                            let s = iam.to_string();
                            if s.contains("allUsers") || s.contains("allAuthenticatedUsers") {
                                findings.push(Finding {
                                    resource: tname.to_string(),
                                    severity: Severity::Critical,
                                    title: "Pub/Sub topic grants public access".to_string(),
                                    detail: format!(
                                        "Topic {tname} grants allUsers/allAuthenticatedUsers."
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

            if let Ok(subs) = ctx
                .client
                .get_paginated(
                    &ctx.client.endpoints.pubsub,
                    &format!("v1/projects/{proj}/subscriptions"),
                    "subscriptions",
                )
                .await
            {
                any_ok = true;
                for sub in subs {
                    let sname = sub.get("name").and_then(|v| v.as_str()).unwrap_or("sub");
                    let endpoint = sub
                        .pointer("/pushConfig/pushEndpoint")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !endpoint.is_empty() {
                        let has_oidc = sub.pointer("/pushConfig/oidcToken").is_some();
                        if endpoint.starts_with("http://") || !has_oidc {
                            findings.push(Finding {
                                resource: sname.to_string(),
                                severity: Severity::High,
                                title: "Pub/Sub push subscription lacks OIDC auth or HTTPS".to_string(),
                                detail: format!("Push subscription {sname} targets {endpoint} without OIDC token or HTTPS."),
                                remediation: None,
                            });
                        }
                    }
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/pubsub.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Pub/Sub topics are private and push subscriptions use HTTPS + OIDC",
        )
    }
}

// ============================================================================
// GCP-30: Cloud DNS Public Zones Missing DNSSEC
// ============================================================================
struct Gcp30CloudDnsDnssec;

#[async_trait]
impl Check for Gcp30CloudDnsDnssec {
    fn id(&self) -> &'static str {
        "GCP-30"
    }
    fn name(&self) -> &'static str {
        "Cloud DNS Public Zones Missing DNSSEC"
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
            let path = format!("dns/v1/projects/{proj}/managedZones");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.dns, &path, "managedZones")
                .await
            {
                Ok(zones) => {
                    any_ok = true;
                    for z in zones {
                        let zname = z.get("name").and_then(|v| v.as_str()).unwrap_or("zone");
                        let vis = z
                            .get("visibility")
                            .and_then(|v| v.as_str())
                            .unwrap_or("public");
                        let dnssec = z
                            .pointer("/dnssecConfig/state")
                            .and_then(|v| v.as_str())
                            .unwrap_or("off");
                        if vis == "public" && dnssec != "on" {
                            findings.push(Finding {
                                resource: format!("projects/{proj}/managedZones/{zname}"),
                                severity: Severity::Medium,
                                title: format!("Public Cloud DNS zone {zname} has DNSSEC={dnssec}"),
                                detail: format!("Public DNS zone {zname} in {proj} does not have DNSSEC enabled."),
                                remediation: Some(format!(
                                    "gcloud dns managed-zones update {zname} --dnssec-state=on --project={proj}"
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/dns.reader",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All public Cloud DNS zones have DNSSEC enabled",
        )
    }
}

// ============================================================================
// GCP-31: Custom IAM Role Privesc Permissions
// ============================================================================
struct Gcp31CustomRolePrivesc;

#[async_trait]
impl Check for Gcp31CustomRolePrivesc {
    fn id(&self) -> &'static str {
        "GCP-31"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Custom IAM Role Privilege Escalation Permissions"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let dangerous = [
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.signBlob",
            "iam.serviceAccounts.signJwt",
            "iam.serviceAccounts.implicitDelegation",
            "resourcemanager.projects.setIamPolicy",
            "iam.roles.update",
            "storage.hmacKeys.create",
        ];
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let path = format!("v1/projects/{proj}/roles?view=FULL");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.iam, &path, "roles")
                .await
            {
                Ok(roles) => {
                    any_ok = true;
                    for r in roles {
                        if r.get("deleted").and_then(|v| v.as_bool()) == Some(true) {
                            continue;
                        }
                        let rname = r.get("name").and_then(|v| v.as_str()).unwrap_or("role");
                        let perms = r
                            .get("includedPermissions")
                            .and_then(|v| v.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let matched: Vec<&str> = perms
                            .iter()
                            .filter_map(|p| p.as_str())
                            .filter(|p| dangerous.contains(p))
                            .collect();
                        if !matched.is_empty() {
                            findings.push(Finding {
                                resource: rname.to_string(),
                                severity: Severity::High,
                                title: format!(
                                    "Custom role grants privesc permissions: {}",
                                    matched.join(", ")
                                ),
                                detail: format!(
                                    "Custom role {rname} includes dangerous permissions ({}) that enable token minting or IAM escalation.",
                                    matched.join(", ")
                                ),
                                remediation: None,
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/iam.roleViewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No custom IAM roles grant token-minting or policy-escalation permissions",
        )
    }
}

// ============================================================================
// GCP-32: Cloud Scheduler Privileged SA & External Token Exfil
// ============================================================================
struct Gcp32CloudSchedulerTokenExfil;

#[async_trait]
impl Check for Gcp32CloudSchedulerTokenExfil {
    fn id(&self) -> &'static str {
        "GCP-32"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Cloud Scheduler Privileged SA & External Token Exfiltration"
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
            let path = format!("v1/projects/{proj}/locations/-/jobs");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.cloudscheduler, &path, "jobs")
                .await
            {
                Ok(jobs) => {
                    any_ok = true;
                    for job in jobs {
                        if job.get("state").and_then(|v| v.as_str()) == Some("PAUSED") {
                            continue;
                        }
                        let jname = job.get("name").and_then(|v| v.as_str()).unwrap_or("job");
                        let uri = job
                            .pointer("/httpTarget/uri")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let tok_sa = job
                            .pointer("/httpTarget/oauthToken/serviceAccountEmail")
                            .and_then(|v| v.as_str())
                            .or_else(|| {
                                job.pointer("/httpTarget/oidcToken/serviceAccountEmail")
                                    .and_then(|v| v.as_str())
                            })
                            .unwrap_or("");
                        if tok_sa.is_empty() {
                            continue;
                        }
                        let is_google_target = uri.contains(".googleapis.com/")
                            || uri.contains(".run.app")
                            || uri.contains(".cloudfunctions.net");
                        let is_default_sa = tok_sa
                            .ends_with("-compute@developer.gserviceaccount.com")
                            || tok_sa.ends_with("@appspot.gserviceaccount.com");
                        if !is_google_target || is_default_sa {
                            findings.push(Finding {
                                resource: jname.to_string(),
                                severity: Severity::High,
                                title: format!(
                                    "Cloud Scheduler job sends SA token ({tok_sa}) to {uri}"
                                ),
                                detail: format!(
                                    "Scheduler job {jname} attaches OAuth/OIDC token for {tok_sa} targeting {uri}."
                                ),
                                remediation: None,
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/cloudscheduler.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No Cloud Scheduler jobs send privileged SA tokens to external targets",
        )
    }
}

// ============================================================================
// GCP-33: API Gateway Privileged SA OIDC Minting
// ============================================================================
struct Gcp33ApiGatewayOidcMinting;

#[async_trait]
impl Check for Gcp33ApiGatewayOidcMinting {
    fn id(&self) -> &'static str {
        "GCP-33"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "API Gateway Privileged SA OIDC Minting"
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
            let apis_path = format!("v1/projects/{proj}/locations/-/apis");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.apigateway, &apis_path, "apis")
                .await
            {
                Ok(apis) => {
                    any_ok = true;
                    for api in apis {
                        let api_name = api.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if api_name.is_empty() {
                            continue;
                        }
                        if let Ok(configs) = ctx
                            .client
                            .get_paginated(
                                &ctx.client.endpoints.apigateway,
                                &format!("v1/{api_name}/configs"),
                                "apiConfigs",
                            )
                            .await
                        {
                            for cfg in configs {
                                let cname =
                                    cfg.get("name").and_then(|v| v.as_str()).unwrap_or("cfg");
                                let sa = cfg
                                    .get("gatewayServiceAccount")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                if sa.is_empty()
                                    || sa.ends_with("-compute@developer.gserviceaccount.com")
                                    || sa.ends_with("@appspot.gserviceaccount.com")
                                {
                                    findings.push(Finding {
                                        resource: cname.to_string(),
                                        severity: Severity::High,
                                        title: "API Gateway config uses default/privileged SA"
                                            .to_string(),
                                        detail: format!(
                                            "API Gateway config {cname} uses gatewayServiceAccount='{sa}', risking OIDC JWT minting via ESPv2."
                                        ),
                                        remediation: None,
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/apigateway.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All API Gateway configs use dedicated least-privilege service accounts",
        )
    }
}

// ============================================================================
// GCP-34: Deployment Manager & @cloudservices Editor Pivot
// ============================================================================
struct Gcp34DeploymentManagerPivot;

#[async_trait]
impl Check for Gcp34DeploymentManagerPivot {
    fn id(&self) -> &'static str {
        "GCP-34"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Deployment Manager & @cloudservices Editor Pivot"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;

        for proj in &ctx.projects {
            let svc_path = format!("v1/projects/{proj}/services/deploymentmanager.googleapis.com");
            let dm_enabled = match ctx
                .client
                .get_json(&ctx.client.endpoints.serviceusage, &svc_path)
                .await
            {
                Ok(v) => {
                    any_ok = true;
                    v.get("state").and_then(|s| s.as_str()) == Some("ENABLED")
                }
                Err(e) if e.is_permission_or_disabled() => {
                    last_err = Some(e);
                    false
                }
                Err(_) => false,
            };

            if dm_enabled {
                findings.push(Finding {
                    resource: format!("projects/{proj}/services/deploymentmanager.googleapis.com"),
                    severity: Severity::Medium,
                    title: "Legacy Deployment Manager API is enabled".to_string(),
                    detail: format!(
                        "Project {proj} has deploymentmanager.googleapis.com enabled (legacy @cloudservices.gserviceaccount.com pivot risk)."
                    ),
                    remediation: Some(format!(
                        "gcloud services disable deploymentmanager.googleapis.com --project={proj}"
                    )),
                });
            }

            if let Ok(policy) = ctx
                .client
                .post_json(
                    &ctx.client.endpoints.cloudresourcemanager,
                    &format!("v3/projects/{proj}:getIamPolicy"),
                    &json!({}),
                )
                .await
            {
                any_ok = true;
                if let Some(bindings) = policy.get("bindings").and_then(|v| v.as_array()) {
                    for b in bindings {
                        let role = b.get("role").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(members) = b.get("members").and_then(|v| v.as_array()) {
                            for m in members {
                                let ms = m.as_str().unwrap_or("");
                                if ms.ends_with("@cloudservices.gserviceaccount.com")
                                    && (role == "roles/owner"
                                        || (role == "roles/editor" && dm_enabled))
                                {
                                    findings.push(Finding {
                                        resource: format!("projects/{proj}"),
                                        severity: Severity::High,
                                        title: format!(
                                            "Google APIs SA ({ms}) holds {role}"
                                        ),
                                        detail: format!(
                                            "{ms} holds {role} in {proj}, enabling Deployment Manager privilege escalation."
                                        ),
                                        remediation: Some(format!(
                                            "gcloud projects remove-iam-policy-binding {proj} --member='{ms}' --role='{role}'"
                                        )),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/serviceusage.serviceUsageViewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "Deployment Manager is disabled and @cloudservices SA does not hold Editor/Owner",
        )
    }
}

// ============================================================================
// GCP-35: Cloud Workflows Privileged Service Accounts
// ============================================================================
struct Gcp35CloudWorkflowsPrivilegedSa;

#[async_trait]
impl Check for Gcp35CloudWorkflowsPrivilegedSa {
    fn id(&self) -> &'static str {
        "GCP-35"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Cloud Workflows Privileged Service Accounts"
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
            let path = format!("v1/projects/{proj}/locations/-/workflows");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.workflows, &path, "workflows")
                .await
            {
                Ok(wfs) => {
                    any_ok = true;
                    for wf in wfs {
                        let wname = wf.get("name").and_then(|v| v.as_str()).unwrap_or("wf");
                        let sa = wf
                            .get("serviceAccount")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if sa.ends_with("-compute@developer.gserviceaccount.com")
                            || sa.ends_with("@appspot.gserviceaccount.com")
                        {
                            findings.push(Finding {
                                resource: wname.to_string(),
                                severity: Severity::High,
                                title: format!("Cloud Workflow uses default SA ({sa})"),
                                detail: format!(
                                    "Workflow {wname} executes as default service account {sa}."
                                ),
                                remediation: None,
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
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/workflows.viewer",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "All Cloud Workflows use dedicated least-privilege service accounts",
        )
    }
}

// ============================================================================
// GCP-36: Active GCS HMAC Keys (SA-Key Policy Bypass)
// ============================================================================
struct Gcp36GcsHmacKeys;

#[async_trait]
impl Check for Gcp36GcsHmacKeys {
    fn id(&self) -> &'static str {
        "GCP-36"
    }
    fn blast_radius(&self) -> BlastRadius {
        BlastRadius::DryRunFirst
    }
    fn name(&self) -> &'static str {
        "Active GCS HMAC Keys (SA-Key Policy Bypass)"
    }
    fn category(&self) -> &'static str {
        "IAM & Credentials"
    }
    fn is_quick(&self) -> bool {
        false
    }

    async fn run(&self, ctx: &AuditContext) -> CheckResult {
        let mut findings = Vec::new();
        let mut any_ok = false;
        let mut last_err = None;
        let now = Utc::now();

        for proj in &ctx.projects {
            let path = format!("storage/v1/projects/{proj}/hmacKeys");
            match ctx
                .client
                .get_paginated(&ctx.client.endpoints.storage, &path, "items")
                .await
            {
                Ok(keys) => {
                    any_ok = true;
                    for k in keys {
                        if k.get("state").and_then(|v| v.as_str()) != Some("ACTIVE") {
                            continue;
                        }
                        let access_id =
                            k.get("accessId").and_then(|v| v.as_str()).unwrap_or("hmac");
                        let sa = k
                            .get("serviceAccountEmail")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let age_days = k
                            .get("timeCreated")
                            .and_then(|v| v.as_str())
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| (now - dt.with_timezone(&Utc)).num_days())
                            .unwrap_or(0);
                        findings.push(Finding {
                            resource: format!("projects/{proj}/hmacKeys/{access_id}"),
                            severity: if age_days > 90 {
                                Severity::Critical
                            } else {
                                Severity::High
                            },
                            title: format!("Active GCS HMAC key ({age_days}d old) for {sa}"),
                            detail: format!(
                                "Active S3-compatible HMAC key {access_id} for {sa} bypasses iam.disableServiceAccountKeyCreation."
                            ),
                            remediation: Some(format!(
                                "gcloud storage hmac update {access_id} --deactivate --project={proj}"
                            )),
                        });
                    }
                }
                Err(e) if e.is_permission_or_disabled() => last_err = Some(e),
                Err(_) => {}
            }
        }

        if !any_ok {
            if let Some(err) = last_err {
                if let Some(s) = skip_on_perm(
                    self.id(),
                    self.name(),
                    self.category(),
                    self.blast_radius(),
                    &err,
                    "roles/storage.hmacKeyAdmin or storage.hmacKeys.list",
                ) {
                    return s;
                }
            }
        }

        finalize_findings(
            self.id(),
            self.name(),
            self.category(),
            self.blast_radius(),
            findings,
            "No active GCS HMAC keys found",
        )
    }
}
