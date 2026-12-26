# CI/CD (SARIF + WIF) & Tripwire Config Integrity

---

## 1. GitHub Actions with Workload Identity Federation & SARIF

`gcpguard` auto-detects `GOOGLE_APPLICATION_CREDENTIALS` (including `external_account` WIF JSONs) and outputs **SARIF 2.1.0** for GitHub Code Scanning:

```yaml
name: GCP Security Posture Audit
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write
  security-events: write

jobs:
  gcpguard:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ secrets.WIF_PROVIDER }}
          service_account: ${{ secrets.WIF_SA }}

      - name: Install & Run gcpguard
        run: |
          curl -fsSL https://raw.githubusercontent.com/royans/gcpgaurd/main/install.sh | sh
          set +e
          ~/.local/bin/gcpguard --org "${{ vars.GCP_ORG_ID }}" --profile full --format sarif --output gcpguard.sarif --fail-on high
          rc=$?
          set -e
          # Exit 2 = auth/scope/runtime error (fail the job); Exit 1 = findings (upload SARIF)
          if [ "$rc" -eq 2 ]; then exit 2; fi

      - name: Upload SARIF to GitHub Security
        if: always() && hashFiles('gcpguard.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: gcpguard.sarif
```

---

## 2. Tripwire GCP Config Integrity Mode

Traditional security rules only catch *known* misconfigurations. **Tripwire mode** snapshots **all** GCP configurations in your scope (Cloud Asset Inventory resources, IAM bindings, enabled APIs, Service Accounts, GCS buckets, Cloud Run images/ingress, VPC firewalls, Secret Manager metadata) so you can detect *any* unexpected change — even on services without dedicated rules.

### Human Workflow
```sh
# 1. Capture and seal a baseline snapshot (~/.gcpguard/tripwire-<scope>.json)
gcpguard --tripwire-init

# 2. Later, verify if anything was Added, Removed, or Modified
gcpguard --tripwire-check

# 3. After reviewing and approving legitimate changes, seal the new baseline
gcpguard --tripwire-update
```

Each entry is fingerprinted with SHA-256 and the snapshot file is sealed with `snapshot_sha256` (`0600` permissions). If the snapshot file is tampered with on disk, `gcpguard` surfaces a `[TAMPER WARNING]`.

### AI Agent Workflow (CLI & MCP)
- **CLI:** `gcpguard --agent --tripwire-check` returns a structured JSON `TripwireDiffReport` (`added`, `removed`, `modified` with `before` / `after`).
- **MCP:** Call `gcpguard_tripwire_init` and `gcpguard_tripwire_check` so an AI assistant can triage each diff and tell you whether it looks like normal deployment churn or a suspicious change.

### Caveats (When Tripwire Drift Is Normal)
- **High-churn dev/CI projects:** Autoscaling GCE instances, ephemeral Cloud Run revisions, or frequent Terraform applies will naturally show up as `ADDED`/`MODIFIED` entries.
- **Best fit:** Production projects, IAM/Org-Policy baselines, and shared-VPC/networking projects where unexpected changes should be rare and immediately reviewed.

### Persisting Tripwire Snapshots in CI
Because GitHub Actions runners are ephemeral, store `~/.gcpguard/tripwire-<scope>.json` in a private GCS bucket (with Object Versioning) and pass `--tripwire-check /tmp/tripwire.json` after downloading it.

---

## 3. IOC Feed Format (`--ioc-feed`)

`--ioc-feed` accepts a local file path or `https://` URL (max 10 MB) in **JSON object**, **JSON array**, or **CSV** format:

```json
{
  "images": ["cliproxyapi", "docker.io/evil/relay:latest"],
  "ips": ["198.51.100.77"],
  "oauth_client_ids": ["1234567890-bad.apps.googleusercontent.com"]
}
```

Or CSV (`type,value`):
```csv
type,value
image,cliproxyapi
ip,198.51.100.77
oauth_client_id,1234567890-bad.apps.googleusercontent.com
```
