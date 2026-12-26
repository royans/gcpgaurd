# Least-Privilege IAM & Workspace Setup

`gcpguard` is **100% read-only** and designed to work with **zero environment variables** and **zero static JSON keys**.

---

## 1. Solo Developer / Single Project

If you already use `gcloud` locally or in Google Cloud Shell:

```sh
gcloud auth login
gcloud config set project <YOUR_PROJECT_ID>
gcpguard
```

No extra IAM setup is required if your user has `roles/viewer` or `roles/owner` on the project.

---

## 2. Enterprise Organization / Folder Audit

Grant a dedicated read-only auditor principal (user, group, or Workload Identity Federation principal) the following **read-only** roles at the Organization or Folder level:

```sh
ORG_ID="123456789012"
PRINCIPAL="group:security-auditors@example.com"

for role in \
  roles/viewer \
  roles/iam.securityReviewer \
  roles/cloudasset.viewer \
  roles/orgpolicy.policyViewer \
  roles/serviceusage.apiKeysViewer \
  roles/iam.workloadIdentityPoolViewer \
  roles/artifactregistry.reader \
  roles/secretmanager.viewer
do
  gcloud organizations add-iam-policy-binding "$ORG_ID" \
    --member="$PRINCIPAL" \
    --role="$role"
done
```

### Optional Roles (For Full Coverage & Usage Context)
- **Billing Budgets (`GCP-06`):** Grant `roles/billing.viewer` on the **Billing Account** (not the org).
- **VPC Service Controls (`GCP-15`):** Grant `roles/accesscontextmanager.policyReader` on the Organization.
- **SA Key Last-Used Context (`GCP-01`):** Grant `roles/policyanalyzer.activityAnalysisViewer` (90-day last-auth timestamps) and `roles/logging.viewer` (30-day caller IP, user-agent, and method).

### Graceful Degradation
`gcpguard` **never crashes on HTTP 403**. If a role or API is missing, the affected check is marked `SKIPPED` and listed in `missing_permissions` (JSON) so you know the exact role needed.

---

## 3. Optional `--workspace` Setup

`--workspace` is **OFF by default**. When enabled:
1. Ensure the calling identity has **Workspace Read-Only Admin** (for Directory API `users.list` / `tokens.list` and Reports API `applications/admin` + `applications/login`).
2. Optionally grant **Cloud Identity Policy Viewer** (`cloud-identity.policies.readonly`) for `GWS-01`, `GWS-03`, and `GWS-05`.
   - If `cloud-identity.policies.readonly` is unavailable, `GWS-01` automatically falls back to the Admin SDK Directory API (`isEnrolledIn2Sv` / `isEnforcedIn2Sv`) and notes the fallback.
