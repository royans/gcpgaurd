# `gcpguard` — Single-Binary GCP & Google Workspace Security Posture Auditor

[![CI](https://github.com/royans/gcpgaurd/actions/workflows/ci.yml/badge.svg)](https://github.com/royans/gcpgaurd/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

A fast, zero-dependency, 100% read-only GCP (and optional Google Workspace) security posture auditor written in pure Rust (`rustls` + `ring` + `webpki-roots`, no OpenSSL). Designed to work identically for a 1-project solo developer and a 2,000+ project enterprise.

## Zero-Env-Var Quick Start (30 Seconds)

Human users **never** need to export environment variables, create Service Account JSON keys, install Python/Docker/Node, or edit config files.

### Google Cloud Shell / macOS / Linux
```sh
curl -fsSL https://raw.githubusercontent.com/royans/gcpgaurd/main/install.sh | sh && ~/.local/bin/gcpguard
```
*(If not logged in locally, `gcpguard` prints `Not authenticated. Run: gcloud auth login`.)*

### Common 1-Line Invocations
```sh
# Current active gcloud project (or auto-discovers all accessible projects/orgs if unset)
gcpguard

# Explicitly auto-discover and audit all accessible organizations & active projects
gcpguard --all

# Organization-wide Cloud Asset Inventory sweep
gcpguard --org 123456789012

# Include optional Google Workspace 2SV / session / OAuth / App-Password checks
gcpguard --org 123456789012 --workspace

# Full 36-check audit exported to Markdown
gcpguard --profile full --format markdown --output audit.md

# List all checks or re-verify specific checks
gcpguard --list-checks
gcpguard --only-checks GCP-01,GCP-14

# Match live resources/logs against an IOC feed
gcpguard --ioc-feed iocs.json

# Save & diff posture baselines
gcpguard --save-baseline
gcpguard --diff-baseline

# Tripwire-style integrity snapshot & change detection (covers ALL GCP resources)
gcpguard --tripwire-init
gcpguard --tripwire-check
```

## Example Scorecard Output

```text
gcpguard v0.1.0 | Scope: projects/my-prod-project | Profile: Quick | Projects: 1
------------------------------------------------------------------------------
[FAIL]    GCP-01  User-Managed Service Account JSON Keys        (Dry-Run First)
         - [CRITICAL] projects/my-prod-project/serviceAccounts/ci@.../keys/a1b2: Active user-managed SA key (142d old)
           Fix: gcloud iam service-accounts keys disable a1b2 --iam-account=ci@... --project=my-prod-project
[PASS]    GCP-02  Preventive Organization Policies              (Dry-Run First)
[PASS]    GCP-03  Public Exposure (allUsers / allAuthenticatedUsers) (Dry-Run First)
...
------------------------------------------------------------------------------
Summary: 10 checks | 8 PASS | 0 WARN | 1 FAIL | 1 SKIPPED (1.84s)
Findings: 1 CRITICAL | 0 HIGH | 0 MEDIUM | 0 LOW | 0 INFO
```

## Coverage

### 36 Core GCP Checks
| ID | Check | Profile |
|---|---|---|
| `GCP-01` | User-Managed Service Account JSON Keys | `quick` |
| `GCP-02` | Preventive Organization Policies | `quick` |
| `GCP-03` | Public Exposure (`allUsers` / `allAuthenticatedUsers`) | `quick` |
| `GCP-04` | Personal `@gmail.com` & External Principals | `quick` |
| `GCP-05` | Over-Broad `actAs` & Token Creator Bindings | `quick` |
| `GCP-06` | AI APIs Enabled Without Billing Budgets | `quick` |
| `GCP-07` | Vertex AI Quota Ceiling Audit | `full` |
| `GCP-08` | Cloud Build to GKE Pivot Risk | `quick` |
| `GCP-09` | GCS Ransomware & Leak Readiness (UBLA, PAP, Soft Delete) | `full` |
| `GCP-10` | KMS Separation of Duties & Destruction Delay | `full` |
| `GCP-11` | Audit Log Immutability & Central Sink | `full` |
| `GCP-12` | 7-Day Active Abuse Triage | `quick` |
| `GCP-13` | Unrestricted GCP API Keys (`AIzaSy...`) | `quick` |
| `GCP-14` | Cloud Run Untrusted Images & VPC Egress | `quick` |
| `GCP-15` | VPC Service Controls (VPC-SC) Coverage | `full` |
| `GCP-16` | GCE Public IP + Default Compute SA + Broad Scope | `full` |
| `GCP-17` | Recent-vs-Baseline Behavioral Anomaly Drift | `full` |
| `GCP-18` | Snapshot Baseline Diff (`--save-baseline` / `--diff-baseline`) | `full` |
| `GCP-19` | Plaintext Secrets in Serverless Env Vars (redacted) | `full` |
| `GCP-20` | Vertex AI Workbench & Dataproc Public Exposure | `full` |
| `GCP-21` | Cloud IAP `CORSLeak` & Missing Cloud Armor | `full` |
| `GCP-22` | Cloud SQL `0.0.0.0/0` & Public BigQuery Datasets | `full` |
| `GCP-23` | GKE Cluster Hardening (ABAC, Workload Identity, Control Plane) | `full` |
| `GCP-24` | VPC Firewall `0.0.0.0/0` Management & DB Exposure | `full` |
| `GCP-25` | Workload Identity Federation Unconditioned Providers | `full` |
| `GCP-26` | Artifact Registry Public Repos & Mutable Tags | `full` |
| `GCP-27` | Secret Manager Public Access & Missing Rotation | `full` |
| `GCP-28` | GCE Project Metadata (OS Login & Startup-Script Secrets) | `full` |
| `GCP-29` | Pub/Sub Public Topics & Unauthenticated Push Endpoints | `full` |
| `GCP-30` | Cloud DNS Public Zones Missing DNSSEC | `full` |
| `GCP-31` | Custom IAM Role Privilege Escalation Permissions | `full` |
| `GCP-32` | Cloud Scheduler Privileged SA & External Token Exfiltration | `full` |
| `GCP-33` | API Gateway Privileged SA OIDC Minting | `full` |
| `GCP-34` | Deployment Manager & `@cloudservices` Editor Pivot | `full` |
| `GCP-35` | Cloud Workflows Privileged Service Accounts | `full` |
| `GCP-36` | Active GCS HMAC Keys (SA-Key Policy Bypass) | `full` |

### 7 Optional `--workspace` Checks
| ID | Check |
|---|---|
| `GWS-01` | Admin FIDO2 / Phishing-Resistant 2SV |
| `GWS-02` | Privileged Account Isolation (Super Admin Gmail) |
| `GWS-03` | GCP Session Lifetime Policy (`<=12h`) |
| `GWS-04` | Third-Party OAuth Token Sprawl |
| `GWS-05` | App Passwords & External Auto-Forwarding |
| `GWS-06` | Workspace Admin & Login Behavioral Drift (Reports API) |
| `GWS-07` | GCP-to-Workspace Domain-Wide Delegation (DWD) Pivot |

## Required Read-Only Roles

- **GCP:** `roles/viewer`, `roles/iam.securityReviewer`, `roles/cloudasset.viewer`, `roles/orgpolicy.policyViewer`, `roles/billing.viewer` (optional; missing roles gracefully mark affected checks `SKIPPED`).
- **Workspace (`--workspace`):** Workspace Read-Only Admin + Cloud Identity Policy Viewer.

<details>
<summary>CI/CD & Headless Mode (Workload Identity Federation / Metadata Server)</summary>

In GCE, Cloud Run, GKE, or GitHub Actions with Workload Identity Federation, `gcpguard` silently auto-detects the GCP Metadata Server (`169.254.169.254`) or `GOOGLE_APPLICATION_CREDENTIALS` without requiring any user-facing environment variables. An optional `GOOGLE_ACCESS_TOKEN` env var is also supported as a final fallback.

</details>

## AI Agent & MCP Integration

`gcpguard` is built for autonomous AI tools (Claude Code, Cursor, Codex, Gemini CLI, Antigravity):

- **Capabilities manifest (no auth required):** `gcpguard --describe`
- **Agent mode (clean JSON stdout, quiet stderr, structured JSON errors):** `gcpguard --agent`
- **Built-in MCP stdio server:** `gcpguard --mcp` (exposes `gcpguard_list_checks`, `gcpguard_capabilities`, and `gcpguard_audit`)
- See [AGENTS.md](AGENTS.md) and [SKILL.md](SKILL.md) for drop-in agent instructions and MCP config.

## Build from Source

```sh
git clone https://github.com/royans/gcpgaurd.git && cd gcpgaurd && cargo build --release
```

## Documentation

- [docs/checks.md](docs/checks.md) — Detailed guide for all 30 GCP + 6 Workspace checks (why each matters, what it checks, and when deviations are OK).
- [docs/iam-setup.md](docs/iam-setup.md) — Least-privilege read-only IAM & Workspace setup.
- [docs/ci-and-tripwire.md](docs/ci-and-tripwire.md) — GitHub Actions WIF + SARIF and Tripwire GCP config integrity guide.

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, git hooks (`./install-git-hooks.sh`), and adding checks.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting and read-only guarantees.

## License

GNU General Public License v3.0 (GPL-3.0-or-later). See [LICENSE](LICENSE).
