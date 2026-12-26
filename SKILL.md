---
name: gcpguard
description: 100% read-only GCP and Google Workspace security posture auditor. Use when auditing GCP projects, folders, or organizations for IAM, Org Policy, AI/Vertex billing, Cloud Run, GCS, KMS, or Workspace security risks.
---

# `gcpguard` Skill

## When to Use
- Auditing a GCP project, folder, or organization for security misconfigurations or active abuse.
- Checking Google Workspace 2SV, session lifetime, OAuth sprawl, or login drift (`--workspace`).

## How to Run
1. Discover checks & schema without auth:
   `gcpguard --describe`
2. Run a fast, machine-parseable audit:
   `gcpguard --agent` (or `--project <id>` / `--org <id> --profile full --only-failed --min-severity high --max-findings 25`)
3. Run a targeted re-check:
   `gcpguard --agent --only-checks GCP-01,GCP-14`
4. Tripwire GCP config integrity snapshot & diff:
   `gcpguard --agent --tripwire-init` / `gcpguard --agent --tripwire-check`
5. MCP stdio server (`gcpguard --mcp`) exposing `gcpguard_list_checks`, `gcpguard_capabilities`, `gcpguard_audit`, `gcpguard_tripwire_init`, and `gcpguard_tripwire_check`.

## Agent Report Fields
- `top_priorities`: Top 10 findings sorted `CRITICAL` → `HIGH` → `MEDIUM`.
- `missing_permissions`: Deduplicated list of missing IAM roles/APIs from `SKIPPED` checks.
- `remediation_command` (runnable `gcloud` command) vs `remediation_guidance` (manual steps).

## Exit Codes
- `0`: Completed
- `1`: Findings met `--fail-on`
- `2`: Auth/scope/runtime error (JSON error envelope on stdout in `--agent` mode)

## Safety
- `gcpguard` is strictly read-only. Never run `finding.remediation` commands without explicit user confirmation.
