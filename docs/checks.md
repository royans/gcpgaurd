# `gcpguard` Check Reference (30 GCP + 6 Workspace)

Every check in `gcpguard` is **100% read-only**, returns `PASS | WARN | FAIL | SKIPPED`, and carries a `blast_radius` (`Safe for Prod`, `Dry-Run First`, or `Sandbox Only`). If you intentionally accept a risk for a specific environment, you can suppress an entire check with `--skip-checks <ID1,ID2>`, suppress specific resources with `--ignore-file <path>`, or allow-list corporate domains/registries with `--trusted-domains` and `--trusted-registries`.

## LLM & Analyst Interpretation Guide

If you are an AI assistant or security analyst reviewing `gcpguard` output for a user, use these rules to explain findings accurately:

1. **Distinguish `SKIPPED` due to Disabled API vs. Missing IAM Role:**
   - *"API has not been used in project ... or it is disabled"* (e.g., `apikeys.googleapis.com` in `GCP-13` or `orgpolicy.googleapis.com` in `GCP-02`) is **not a failure** — having unused APIs disabled actually *reduces* attack surface. Only recommend enabling an API if the user actually uses that feature (e.g., Org Policies in an Organization).
   - *"Missing roles/..."* means the caller lacks read-only visibility; see [iam-setup.md](iam-setup.md) to grant the minimal read-only role.
2. **Respect `blast_radius` before suggesting `Fix:` commands:**
   - `Safe for Prod`: Informational / read-only triage or additive guardrails.
   - `Dry-Run First`: Mutating changes (deleting SA keys, removing IAM bindings, enforcing Org Policies, updating Cloud Run egress) can break live workloads if an app still relies on them. Always advise verifying usage in Cloud Logging / IAM Recommender before running `Fix:`.
   - `Sandbox Only`: Never run directly in production without staged testing.
3. **Solo/Personal Projects vs. Production Enterprises:**
   - In a solo developer's personal project, a `@gmail.com` `roles/owner` (`GCP-04`) or missing Org Policy (`GCP-02`) is expected; focus the user's attention on **stale SA JSON keys (`GCP-01`)**, **public exposure (`GCP-03`, `GCP-22`, `GCP-24`)**, and **billing/AI guardrails (`GCP-06`)**.
   - In a multi-person or enterprise org, `@gmail.com` owners, missing Org Policies, and unconditioned WIF providers (`GCP-25`) are high-priority governance risks.
4. **Next Steps to Suggest:**
   - Run `gcpguard --profile full` for all 30 GCP checks, `gcpguard --all` to sweep every accessible project/org, or `gcpguard --tripwire-init` / `--tripwire-check` to track any unexpected config drift.

## Table of Contents
1. [IAM & Credentials](#1-iam--credentials) (`GCP-01`, `GCP-04`, `GCP-05`, `GCP-08`, `GCP-13`, `GCP-25`)
2. [Governance & Org Policy](#2-governance--org-policy) (`GCP-02`)
3. [AI & Billing Guardrails](#3-ai--billing-guardrails) (`GCP-06`, `GCP-07`)
4. [Public Exposure](#4-public-exposure) (`GCP-03`, `GCP-22`, `GCP-29`)
5. [Storage & Encryption](#5-storage--encryption) (`GCP-09`, `GCP-10`, `GCP-27`)
6. [Compute, Serverless & Kubernetes](#6-compute-serverless--kubernetes) (`GCP-14`, `GCP-16`, `GCP-19`, `GCP-20`, `GCP-23`, `GCP-28`)
7. [Network & Perimeter](#7-network--perimeter) (`GCP-15`, `GCP-21`, `GCP-24`, `GCP-30`)
8. [Logging, Abuse Triage & Drift](#8-logging-abuse-triage--drift) (`GCP-11`, `GCP-12`, `GCP-17`, `GCP-18`)
9. [Supply Chain](#9-supply-chain) (`GCP-26`)
10. [Google Workspace](#10-google-workspace---workspace-safe-for-prod) (`GWS-01`–`GWS-06`)

---

## 1. IAM & Credentials

### `GCP-01` — User-Managed Service Account JSON Keys (`quick`, `Dry-Run First`)
- **Why it matters:** Static JSON keys never expire by default, are easily leaked in CI logs or developer laptops, and are the #1 initial-access vector in GCP compromises.
- **What it checks:** Enumerates service accounts (via Cloud Asset Inventory or `iam.projects.serviceAccounts.list`) and inspects `keys?keyTypes=USER_MANAGED`. Flags active keys (`HIGH`) and keys `>90d` old (`CRITICAL`), and enriches each finding with best-effort **when** (Policy Analyzer `serviceAccountKeyLastAuthentication` / `serviceAccountLastAuthentication` up to 90d) and **where** (Cloud Logging last 30d `callerIp`, `callerSuppliedUserAgent`, and `methodName`) context.
- **Recommended setup:** Use Workload Identity Federation (WIF), GCE/Cloud Run attached service accounts, or short-lived impersonated tokens instead of JSON keys. When remediating active keys, **disable first** (`gcloud iam service-accounts keys disable ...`) so you can roll back with `keys enable` if CI/CD or Firebase Admin SDKs break, and only `keys delete` after confirming zero impact.
- **When deviations are OK:** Legacy third-party SaaS integrations that cannot yet speak OIDC/WIF; in that case, enforce `<90d` rotation and restrict the SA to a single least-privilege role.

### `GCP-04` — Personal `@gmail.com` & External Principals (`quick`, `Safe for Prod`)
- **Why it matters:** Personal `@gmail.com` accounts and external contractor domains bypass corporate SSO, 2SV policies, and offboarding.
- **What it checks:** Inspects project/org IAM bindings for `@gmail.com`, external `user:`/`group:`/`domain:` principals (inferred from the most frequent org domain), and cross-project service accounts holding `roles/owner`, `roles/editor`, `roles/billing.admin`, or `roles/billing.user`.
- **Recommended setup:** Bind privileged roles exclusively to corporate Cloud Identity / Google Workspace groups. **Lockout warning:** Before removing a `roles/owner` binding, verify another active owner/admin exists so you do not lock yourself out of the project.
- **When deviations are OK:** Solo-developer personal sandbox projects where `@gmail.com` is the project owner, or explicitly approved MSP/partner break-glass groups.

### `GCP-05` — Over-Broad `actAs` & Token Creator Bindings (`quick`, `Dry-Run First`)
- **Why it matters:** Project-level `roles/iam.serviceAccountUser` or `roles/iam.serviceAccountTokenCreator` lets a principal impersonate *every* service account in the project, enabling lateral privilege escalation.
- **What it checks:** Queries Cloud Asset Inventory `searchAllIamPolicies` (with project `getIamPolicy` fallback) for project/folder-level `serviceAccountUser` / `serviceAccountTokenCreator` bindings.
- **Recommended setup:** Grant `actAs` / `TokenCreator` on the **individual target service account** resource, never at the project or folder level.
- **When deviations are OK:** Dedicated Terraform/CI runner projects where a single automation identity intentionally manages all service accounts in that isolated project.

### `GCP-08` — Cloud Build to GKE Pivot Risk (`quick`, `Dry-Run First`)
- **Why it matters:** The default `@cloudbuild.gserviceaccount.com` account is reachable by anyone who can trigger a build; if it holds `roles/editor`, `roles/owner`, or `roles/container.developer`, a repo compromise becomes full cluster/project takeover.
- **What it checks:** Inspects IAM policies for `@cloudbuild.gserviceaccount.com` holding `Editor`, `Owner`, or `Container Developer`.
- **Recommended setup:** Use user-managed Cloud Build service accounts with narrow, per-pipeline permissions.
- **When deviations are OK:** Ephemeral sandbox projects with no production data or shared VPCs.

### `GCP-13` — Unrestricted GCP API Keys (`quick`, `Dry-Run First`)
- **Why it matters:** Unrestricted `AIzaSy...` keys can be abused from any IP/referrer against any enabled API (including Gemini / Vertex AI), fueling shadow AI relay abuse.
- **What it checks:** Calls `apikeys.googleapis.com/v2/projects/{p}/locations/global/keys` and flags keys missing `apiTargets` or client restrictions (`serverKeyRestrictions` / `browserKeyRestrictions`).
- **Recommended setup:** Restrict every API key to the exact APIs it needs (`--api-target=service=<API>`, passing `--append` to preserve existing targets) and bind it to server IPs, HTTP referrers, or mobile app IDs. Pair with `gcp.restrictServiceUsage` if guarding Gemini APIs, since `restrictServiceUsage` alone does not reliably block API-key-authenticated `generativelanguage.googleapis.com` calls.
- **When deviations are OK:** Rarely — even public Maps/Firebase keys should have HTTP referrer or Android/iOS app restrictions.

### `GCP-25` — Workload Identity Federation Unconditioned Providers (`full`, `Dry-Run First`)
- **Why it matters:** A WIF provider without an `attributeCondition` allows *any* public GitHub repository or external OIDC tenant to exchange tokens and impersonate your GCP service accounts.
- **What it checks:** Lists `workloadIdentityPools` and their `providers` via IAM API and flags providers with an empty/missing `attributeCondition`.
- **Recommended setup:** Always set `--attribute-condition="assertion.repository_owner=='<YOUR_ORG>'"` (or equivalent OIDC claim).
- **When deviations are OK:** Never in production; only acceptable in isolated throwaway tests.

---

## 2. Governance & Org Policy

### `GCP-02` — Preventive Organization Policies (`quick`, `Dry-Run First`)
- **Why it matters:** Detective alerts are too late if an attacker can still create SA keys, make buckets public, or deploy unauthenticated Cloud Run services.
- **What it checks:** Checks Org Policy API v2 for `ENFORCED` vs `DRY-RUN` vs `MISSING` on `iam.disableServiceAccountKeyCreation`, `iam.disableServiceAccountKeyUpload`, `run.allowedIngress`, `iam.allowedPolicyMemberDomains`, `storage.publicAccessPrevention`, and `gcp.restrictServiceUsage`.
- **Recommended setup:** Enforce all 6 at the Organization level using Org Policy v2 YAML (`gcloud org-policies set-policy policy.yaml`, rollback with `gcloud org-policies reset <CONSTRAINT> --organization=<ORG_ID>`).
  - **Dry-Run (`dryRunSpec`) vs. Folder-Staged Rollout:** Only use `dryRunSpec` on constraints that support it (e.g., `gcp.restrictServiceUsage`, managed constraints, custom constraints). For legacy constraints (`iam.disableServiceAccountKeyCreation`, `run.allowedIngress`, `iam.allowedPolicyMemberDomains`), roll out via folder hierarchy (`sandbox -> dev -> prod`) and tag-based conditional exceptions.
  - **Gemini API Caveat:** `gcp.restrictServiceUsage` does not reliably block API-key-authenticated calls to `generativelanguage.googleapis.com`; always pair it with `GCP-13` API key restrictions.
- **When deviations are OK:** Standalone solo projects without an Organization resource (Org Policies require an Organization/Folder or project-level Org Policy Admin).

---

## 3. AI & Billing Guardrails

### `GCP-06` — Gemini/AI, GPU, Compute & Storage APIs & Billing Guardrails (`quick`, `Safe for Prod`)
- **Why it matters:** Compromised credentials or runaway scripts calling Vertex AI / Gemini, spinning up GPUs/VMs, or writing to Storage/BigQuery can rack up tens of thousands of dollars in hours.
- **What it checks:** Inventories enabled Gemini/AI (`generativelanguage.googleapis.com`, `aiplatform.googleapis.com`, `cloudaicompanion.googleapis.com`), Compute/GPU (`compute`, `container`, `notebooks`, `dataproc`, `run`, `cloudfunctions`), and Storage/Data (`storage`, `bigquery`, `sqladmin`, `spanner`) APIs per project, then inspects `billingInfo` and `billingbudgets` (including alert thresholds and whether a `pubsubTopic` kill-switch is configured).
- **Recommended setup:** Attach a billing budget with 50%/90%/100% alert thresholds **and** a Pub/Sub kill-switch (GCP budgets only send alerts by default and do not stop spend automatically).
- **When deviations are OK:** Enterprise orgs that enforce spend caps at a higher consolidated billing-account level where project-level viewers lack `roles/billing.viewer`.

### `GCP-07` — Vertex AI & Gemini Quota Ceiling Audit (`full`, `Dry-Run First`)
- **Why it matters:** Default Vertex AI and Gemini Developer API RPM quotas can be high enough to enable costly abuse before billing alerts fire.
- **What it checks:** On projects with `aiplatform.googleapis.com` or `generativelanguage.googleapis.com` enabled, checks Service Usage Consumer Quota overrides on `generate_content_requests_per_minute_per_project_per_base_model` / `generate_content_requests_per_minute_per_project_per_model`.
- **Recommended setup:** Set an explicit consumer quota override matching your expected peak traffic.
- **When deviations are OK:** High-throughput production inference projects where default enterprise quotas are intentionally needed.

---

## 4. Public Exposure

### `GCP-03` — Public Exposure (`allUsers` / `allAuthenticatedUsers`) (`quick`, `Dry-Run First`)
- **Why it matters:** `allUsers` exposes resources to the entire internet; `allAuthenticatedUsers` exposes them to *anyone with any Google account*.
- **What it checks:** Queries Cloud Asset Inventory `searchAllIamPolicies` (with GCS + Cloud Run fallback) for `allUsers` or `allAuthenticatedUsers`.
- **Recommended setup:** Remove public IAM bindings and front public web apps with Cloud Load Balancing + Cloud Armor or IAP.
- **When deviations are OK:** Intentionally public static-asset CDN buckets or public unauthenticated webhook/API endpoints behind Cloud Armor.

### `GCP-22` — Cloud SQL `0.0.0.0/0` & Public BigQuery Datasets (`full`, `Dry-Run First`)
- **Why it matters:** `0.0.0.0/0` on Cloud SQL invites brute-force/exploit traffic directly to your database; public BigQuery datasets leak warehouse tables.
- **What it checks:** Inspects Cloud SQL `authorizedNetworks` (`0.0.0.0/0`), `requireSsl`/`sslMode`, and BigQuery dataset `access` (`specialGroup` / `iamMember` for `allUsers`/`allAuthenticatedUsers`).
- **Recommended setup:** Use Private IP or Cloud SQL Auth Proxy with `requireSsl=true` (`ENCRYPTED_ONLY`), and restrict BigQuery datasets to specific groups.
- **When deviations are OK:** Intentionally published open-data BigQuery datasets.

### `GCP-29` — Pub/Sub Public Topics & Unauthenticated Push Endpoints (`full`, `Dry-Run First`)
- **Why it matters:** Public Pub/Sub topics let anyone publish/subscribe to internal event buses; unauthenticated `http://` push subscriptions leak payloads and accept spoofed requests.
- **What it checks:** Checks topic IAM for `allUsers`/`allAuthenticatedUsers` and push subscriptions for `https://` + `oidcToken`.
- **Recommended setup:** Keep topics private and require `oidcToken` + HTTPS on all push subscriptions.
- **When deviations are OK:** Internal VPC-only push endpoints behind an internal load balancer (still prefer HTTPS).

---

## 5. Storage & Encryption

### `GCP-09` — GCS Ransomware & Leak Readiness (`full`, `Dry-Run First`)
- **Why it matters:** Without Uniform Bucket-Level Access (UBLA), Public Access Prevention (PAP), and Soft Delete, legacy ACLs can leak objects and accidental/malicious deletes are permanent.
- **What it checks:** Inspects GCS buckets for `uniformBucketLevelAccess.enabled`, `publicAccessPrevention == "enforced"`, and `softDeletePolicy.retentionDurationSeconds > 0`.
- **Recommended setup:** Enable UBLA, PAP, and a `>=7d` Soft Delete retention on all buckets.
- **When deviations are OK:** Intentionally public static-website buckets (cannot enable PAP) or high-churn temp/scratch buckets where Soft Delete storage cost is unwanted.

### `GCP-10` — KMS Separation of Duties & Destruction Delay (`full`, `Dry-Run First`)
- **Why it matters:** A `<30d` KMS key destruction delay lets an attacker permanently destroy encrypted data before incident response can intervene; overlapping `storage.admin` + `cloudkms.admin` breaks Separation of Duties.
- **What it checks:** Enumerates KMS locations/keyRings/cryptoKeys for `destroyScheduledDuration < 30d`, and checks IAM for principals holding both `roles/storage.admin` and `roles/cloudkms.admin`.
- **Recommended setup:** Set `>=30d` destruction delay and separate KMS administration from Storage administration.
- **When deviations are OK:** Ephemeral dev/test projects.

### `GCP-27` — Secret Manager Public Access & Missing Rotation (`full`, `Dry-Run First`)
- **Why it matters:** Public IAM on Secret Manager exposes credentials directly; unrotated secrets remain valid indefinitely after a leak.
- **What it checks:** Checks `secrets:getIamPolicy` for `allUsers`/`allAuthenticatedUsers` and flags secrets missing a `rotation` schedule.
- **Recommended setup:** Never grant public access to secrets; configure automated rotation where supported.
- **When deviations are OK:** Static third-party/vendor secrets or root certs that cannot be automatically rotated (suppress `WARN` or document rotation cadence).

---

## 6. Compute, Serverless & Kubernetes

### `GCP-14` — Cloud Run Untrusted Images & VPC Egress (`quick`, `Dry-Run First`)
- **Why it matters:** Compromised projects often deploy public Docker Hub proxy/relay images (`vless`, `cliproxyapi`, `cpamp`) on Cloud Run for free compute/egress.
- **What it checks:** Verifies Cloud Run container images come from `gcr.io` / `*.gcr.io` / `*.pkg.dev` (matching scanned projects), flags IOC/proxy images as `CRITICAL`, and checks `vpcAccess` on externally reachable services.
- **Recommended setup:** Mirror all images to Artifact Registry and route egress through Direct VPC Egress / Cloud NAT.
- **When deviations are OK:** Publicly documented Google/OSS base images in non-sensitive sandboxes.

### `GCP-16` — GCE Public IP + Default Compute SA + Broad Scope (`full`, `Dry-Run First`)
- **Why it matters:** Combining an external IP, the default `*-compute@developer.gserviceaccount.com` (which often has `Editor`), and `cloud-platform` OAuth scope turns any VM SSRF or RCE into full project compromise.
- **What it checks:** Inspects GCE instances for `accessConfigs` (public IP) + default Compute SA + `cloud-platform` scope.
- **Recommended setup:** Use IAP/bastion instead of public IPs and attach a dedicated least-privilege SA.
- **When deviations are OK:** Publicly facing appliances that require an external IP, provided they use a dedicated least-privilege SA (not the default Compute SA).

### `GCP-19` — Plaintext Secrets in Serverless Env Vars (`full`, `Safe for Prod`)
- **Why it matters:** Plaintext secrets in Cloud Run or Cloud Functions v2 env vars are visible to anyone with `run.viewer` / `cloudfunctions.viewer` and leak in deployment manifests.
- **What it checks:** Scans Cloud Run v2 and Cloud Functions v2 env vars (excluding `secretKeyRef`) for secret-like names (`*_API_KEY`, `*_SECRET`, `PASSWORD`, `TOKEN`) or token prefixes (`AIzaSy`, `BEGIN PRIVATE KEY`, `ghp_`, `github_pat_`, `sk-proj-`, `sk-ant-`, `xoxb-`, `AKIA`, `ya29.`, `1//`, credentialed DB URLs). **Never prints secret values.**
- **Recommended setup:** Reference all secrets via Secret Manager (`--set-secrets`).
- **When deviations are OK:** Non-secret config values whose variable name happens to contain `TOKEN` (e.g., `TOKEN_EXPIRY_SECS`).

### `GCP-20` — Vertex AI Workbench & Dataproc Public Exposure (`full`, `Dry-Run First`)
- **Why it matters:** Public-IP Notebooks and Dataproc clusters expose Jupyter/Spark UIs and metadata-server credentials to the internet.
- **What it checks:** Flags Workbench instances with `disablePublicIp != true` or default Compute SA + `cloud-platform` scope, and Dataproc clusters with `internalIpOnly != true`.
- **Recommended setup:** Deploy with `--no-public-ip` / `--no-address` inside a private VPC.
- **When deviations are OK:** Never in production; only in isolated learning sandboxes.

### `GCP-23` — GKE Cluster Hardening (`full`, `Dry-Run First`)
- **Why it matters:** Legacy ABAC bypasses RBAC, disabled Workload Identity forces pods to share the node SA, and `0.0.0.0/0` Master Authorized Networks expose the Kubernetes API server.
- **What it checks:** Inspects GKE clusters for `legacyAbac.enabled`, missing `workloadIdentityConfig.workloadPool`, missing/open Master Authorized Networks, and node pools using the default SA + `cloud-platform` scope.
- **Recommended setup:** Enable Workload Identity, Master Authorized Networks, and dedicated node SAs; disable Legacy ABAC.
- **When deviations are OK:** Private-only GKE clusters where the control plane has no external endpoint.

### `GCP-28` — GCE Project Metadata (OS Login & Startup-Script Secrets) (`full`, `Dry-Run First`)
- **Why it matters:** Without OS Login, SSH keys are managed in project metadata without IAM/2SV; secrets in `startup-script` are readable by every VM and viewer in the project.
- **What it checks:** Checks `commonInstanceMetadata` for `enable-oslogin=TRUE` and scans metadata values for secret prefixes (**values redacted**).
- **Recommended setup:** Enable `enable-oslogin=TRUE` and fetch secrets at runtime from Secret Manager.
- **When deviations are OK:** Legacy instances requiring static SSH keys in isolated dev projects.

---

## 7. Network & Perimeter

### `GCP-15` — VPC Service Controls (VPC-SC) Coverage (`full`, `Dry-Run First`)
- **Why it matters:** VPC-SC prevents data exfiltration from Vertex AI and GCS even if an attacker steals valid IAM credentials.
- **What it checks:** In `--org` mode, queries `accesscontextmanager.googleapis.com/v1/accessPolicies?parent=organizations/{id}` and checks `servicePerimeters` for `aiplatform.googleapis.com` / `storage.googleapis.com`.
- **Recommended setup:** Place production AI and sensitive data projects inside an enforced VPC-SC perimeter.
- **When deviations are OK:** Solo/1-project accounts (`--project` mode skips cleanly) or early-stage dev environments.

### `GCP-21` — Cloud IAP `CORSLeak` & Missing Cloud Armor (`full`, `Dry-Run First`)
- **Why it matters:** `Access-Control-Allow-Origin: *` on an IAP-protected backend lets malicious sites read authenticated responses; external backends without Cloud Armor lack WAF/DDoS protection.
- **What it checks:** Inspects external `backendServices` for IAP + wildcard CORS headers and missing `securityPolicy`.
- **Recommended setup:** Restrict CORS origins explicitly and attach a Cloud Armor policy to all external load balancers.
- **When deviations are OK:** Internal load balancers (`INTERNAL*` schemes are already excluded).

### `GCP-24` — VPC Firewall `0.0.0.0/0` Management & DB Exposure (`full`, `Dry-Run First`)
- **Why it matters:** Exposing SSH (`22`), RDP (`3389`), databases (`3306`, `5432`, `6379`, `27017`, `9200`), or Kubernetes (`6443`) to `0.0.0.0/0` leads to immediate automated exploitation.
- **What it checks:** Inspects enabled `INGRESS` firewall rules for `0.0.0.0/0` or `::/0` allowing all ports or sensitive management/DB ports.
- **Recommended setup:** Use IAP TCP forwarding (`35.235.240.0/20`) for SSH/RDP and private VPCs for databases.
- **When deviations are OK:** Dedicated jump/bastion hosts restricted to known corporate egress IPs.

### `GCP-30` — Cloud DNS Public Zones Missing DNSSEC (`full`, `Safe for Prod`)
- **Why it matters:** Without DNSSEC, public DNS zones are vulnerable to cache-poisoning and MITM hijacking.
- **What it checks:** Lists Cloud DNS `managedZones` and flags `visibility == "public"` zones with `dnssecConfig.state != "on"`.
- **Recommended setup:** Enable DNSSEC (`--dnssec-state=on`) and publish the DS record at your registrar.
- **When deviations are OK:** Internal/private DNS zones (`visibility == "private"` is already excluded) or domains whose registrar doesn't support DNSSEC.

---

## 8. Logging, Abuse Triage & Drift

### `GCP-11` — Audit Log Immutability & Central Sink (`full`, `Dry-Run First`)
- **Why it matters:** If an attacker compromises a project, they can delete local logs unless logs are exported to a separate central project and bucket retention is locked.
- **What it checks:** Checks `logging.googleapis.com` for custom sinks (ignoring built-in `_Required`/`_Default`) and `locations/-/buckets` with `locked: true`.
- **Recommended setup:** Configure an org-level aggregated sink to a dedicated logging project with locked retention.
- **When deviations are OK:** Single-project personal sandboxes.

### `GCP-12` — 7-Day Active Abuse Triage (`quick`, `Safe for Prod`)
- **Why it matters:** Surfaces active post-exploitation events in the last 7 days before they become persistent backdoors.
- **What it checks:** Queries Cloud Logging `Admin Activity` for `CreateServiceAccountKey`, `UploadServiceAccountKey`, `UpdateProjectBillingInfo`, `EnableService`/`BatchEnableServices` (AI APIs), `DestroyCryptoKeyVersion`, `CreateWorkloadIdentityPoolProvider`, `SetIamPolicy`, and `CreateKey`, cross-referencing caller IPs against `--ioc-feed`.
- **Recommended setup:** Investigate every unexpected hit; pair with `--ioc-feed` for threat-intel matching.
- **When deviations are OK:** Expected Terraform/IaC runs by known CI service accounts.

### `GCP-17` — Recent-vs-Baseline Behavioral Anomaly Drift (`full`, `Safe for Prod`)
- **Why it matters:** Detects compromised accounts acting outside their normal patterns without needing an external SIEM.
- **What it checks:** Compares `recent_days` (default `7`) vs `baseline_days` (default `30`) Admin Activity logs for first-time privileged actors, unseen caller IPs (plus IOC hits), first-time deployment regions, and non-standard User-Agents (`curl`, `python-requests`, `Go-http-client`).
- **Recommended setup:** Run regularly in `--org` or `--project` mode; tune `--baseline-days` / `--recent-days` to match your release cadence.
- **When deviations are OK:** Newly onboarded engineers or first-time deployments into a new region.

### `GCP-18` — Snapshot Baseline Diff (`full`, `Safe for Prod`)
- **Why it matters:** Highlights net-new IAM bindings, SA keys, enabled APIs, public endpoints, and Cloud Run images added since your last known-good audit.
- **What it checks:** Compares current sanitized posture snapshot against `--diff-baseline` (default `~/.gcpguard/baseline-<scope>.json`).
- **Recommended setup:** Seed with `gcpguard --save-baseline`, then run `gcpguard --diff-baseline` in CI or weekly reviews.
- **When deviations are OK:** Planned infrastructure rollouts (re-run `--save-baseline` after review).

---

## 9. Supply Chain

### `GCP-26` — Artifact Registry Public Repos & Mutable Tags (`full`, `Dry-Run First`)
- **Why it matters:** Public Artifact Registry repos leak proprietary images/packages; mutable Docker tags allow an attacker to overwrite `:latest` or `:v1.0` silently.
- **What it checks:** Lists `artifactregistry.googleapis.com` repositories, checks `:getIamPolicy` for `allUsers`/`allAuthenticatedUsers`, and flags Docker repos without `immutableTags: true`.
- **Recommended setup:** Keep repos private and enable immutable tags for production repositories.
- **When deviations are OK:** Dev/staging repos that intentionally push `:dev` or `:latest` tags.

---

## 10. Google Workspace (`--workspace`, `Safe for Prod`)

### `GWS-01` — Admin FIDO2 / Phishing-Resistant 2SV
- **Why it matters:** SMS/TOTP 2SV is vulnerable to AitM phishing; admins should use hardware FIDO2 security keys.
- **What it checks:** Queries Cloud Identity Policy API (`v1/policies`) for `SECURITY_KEY_ONLY` / `FIDO2` enforcement, falling back to Admin SDK Directory API (`isEnrolledIn2Sv` / `isEnforcedIn2Sv`) if `cloud-identity.policies.readonly` is unavailable.
- **When deviations are OK:** Break-glass emergency accounts stored in a physical vault with documented compensating controls.

### `GWS-02` — Privileged Account Isolation
- **Why it matters:** Super Admins who read email in the same account are exposed to phishing, malicious attachments, and OAuth consent attacks.
- **What it checks:** Flags `isAdmin=true` accounts with `isMailboxSetup=true`.
- **When deviations are OK:** Very small teams (<5 people) where separate admin accounts are impractical (still enforce FIDO2).

### `GWS-03` — GCP Session Lifetime Policy
- **Why it matters:** Long-lived browser sessions extend the window of stolen session cookies.
- **What it checks:** Checks Cloud Identity Policy API for Google Cloud session duration `<=12h` (`43200s`).
- **When deviations are OK:** None recommended for Super Admins; 24h may be acceptable for read-only developers.

### `GWS-04` — Third-Party OAuth Token Sprawl
- **Why it matters:** Over-privileged OAuth apps granted by admins can read Gmail, Drive, or GCP APIs persistently.
- **What it checks:** Enumerates admin users and inspects `tokens.list` for broad scopes (`cloud-platform`, `mail.google.com`, `admin.directory`) or `--ioc-feed` OAuth client IDs.
- **When deviations are OK:** Explicitly vetted, IT-approved enterprise SaaS integrations.

### `GWS-05` — App Passwords & External Auto-Forwarding
- **Why it matters:** 16-character App Passwords bypass 2SV; external auto-forwarding is a classic BEC exfiltration mechanism.
- **What it checks:** Parses Cloud Identity policies for enabled `app_password` or `auto_forwarding`.
- **When deviations are OK:** Never for App Passwords; external forwarding only for verified ticketing/archival addresses.

### `GWS-06` — Workspace Admin & Login Behavioral Drift
- **Why it matters:** Catches silent admin backdoors (new Super Admin grants, 2SV downgrades, recovery email/phone changes, bulk user creation bursts) and logins from unseen IPs.
- **What it checks:** Queries Admin Reports API `applications/admin` and `applications/login` over `recent_days` vs `baseline_days`.
- **When deviations are OK:** Planned IT admin role changes or employees traveling on corporate VPNs.

### `GCP-31` — Custom IAM Role Privilege Escalation Permissions (`full`, `Dry-Run First`)
- **Why it matters:** Attackers and pentesters (`NetSPI/gcpwn`) exploit custom roles that grant `getAccessToken`, `getOpenIdToken`, `signBlob`, `setIamPolicy`, or `hmacKeys.create` even when predefined roles look clean.
- **What it checks:** Lists project custom roles (`iam.googleapis.com/v1/projects/{p}/roles?view=FULL`) and flags any non-deleted role containing token-minting or policy-escalation permissions.
- **When deviations are OK:** Narrowly scoped CI/CD or signing roles bound only to a single dedicated service account.

### `GCP-32` — Cloud Scheduler Privileged SA & External Token Exfiltration (`full`, `Dry-Run First`)
- **Why it matters:** Cloud Scheduler jobs with `oauthToken`/`oidcToken` pointing to external URLs or running as default Compute/App Engine SAs can exfiltrate SA tokens (`exploit_cloudscheduler_job`).
- **What it checks:** Inspects enabled Cloud Scheduler jobs for `httpTarget.oauthToken`/`oidcToken` targeting non-Google URLs or using default SAs.
- **When deviations are OK:** Authenticated webhooks to trusted first-party SaaS endpoints using a dedicated zero-privilege invoker SA.

### `GCP-33` — API Gateway Privileged SA OIDC Minting (`full`, `Dry-Run First`)
- **Why it matters:** API Gateway configs using default Compute/App Engine SAs can be abused via ESPv2 to mint Google-signed OIDC JWTs (`exploit_apigateway_as_sa_oidc`).
- **What it checks:** Lists API Gateway APIs and configs and flags `gatewayServiceAccount` values that are empty or default Compute/App Engine SAs.
- **When deviations are OK:** None — always use a dedicated invoker-only SA.

### `GCP-34` — Deployment Manager & `@cloudservices` Editor Pivot (`full`, `Dry-Run First`)
- **Why it matters:** Legacy Deployment Manager runs as `@cloudservices.gserviceaccount.com` (often `roles/editor`), allowing anyone with `deploymentmanager.deployments.create` to escalate to project Editor.
- **What it checks:** Checks whether `deploymentmanager.googleapis.com` is enabled and whether `@cloudservices.gserviceaccount.com` holds `roles/editor` or `roles/owner`.
- **When deviations are OK:** Legacy projects actively migrating off Deployment Manager to Terraform/Infrastructure Manager.

### `GCP-35` — Cloud Workflows Privileged Service Accounts (`full`, `Dry-Run First`)
- **Why it matters:** Cloud Workflows attached to default Compute/App Engine SAs execute arbitrary HTTP/GCP API steps with `Editor`-level privileges.
- **What it checks:** Lists `workflows.googleapis.com` workflows and flags default Compute/App Engine SAs.
- **When deviations are OK:** None — always attach a dedicated least-privilege SA.

### `GCP-36` — Active GCS HMAC Keys (`full`, `Dry-Run First`)
- **Why it matters:** S3-compatible GCS HMAC keys bypass `iam.disableServiceAccountKeyCreation` and are not visible in `GCP-01` (`serviceAccounts.keys.list`).
- **What it checks:** Lists `storage/v1/projects/{p}/hmacKeys` and flags `ACTIVE` keys (`CRITICAL` if `>90d` old).
- **When deviations are OK:** Active S3-compatible third-party migrations with `<90d` key rotation.

### `GWS-07` — GCP-to-Workspace Domain-Wide Delegation (DWD) Pivot (`--workspace`, `Safe for Prod`)
- **Why it matters:** Any GCP principal who can `signBlob` or `actAs` a DWD-enabled GCP Service Account can impersonate Workspace Super Admins (`--impersonate admin@...`).
- **What it checks:** Cross-references GCP SA `oauth2ClientId`s against Workspace admin OAuth tokens for broad `admin.directory`, `mail.google.com`, or `drive` scopes.
- **When deviations are OK:** Tightly scoped, documented DWD integrations restricted to a single non-admin service account.
