# `gcpguard` Agent Playbook

`gcpguard` is a 100% read-only, zero-dependency, single-binary GCP & Google Workspace security posture auditor designed for autonomous AI agents and MCP hosts.

## 1. Non-Interactive Install
```sh
curl -fsSL https://raw.githubusercontent.com/royans/gcpgaurd/main/install.sh | sh
```
Installs to `~/.local/bin/gcpguard` with SHA-256 verification (no `sudo`).

## 2. Discovery & Execution (CLI)
- **Inspect capabilities without auth:**
  ```sh
  ~/.local/bin/gcpguard --describe
  ```
- **Run audit in agent mode (clean JSON stdout, quiet stderr, structured JSON errors):**
  ```sh
  ~/.local/bin/gcpguard --agent --project <PROJECT_ID>
  ~/.local/bin/gcpguard --agent --org <ORG_ID> --profile full --workspace --only-failed --min-severity high --max-findings 25
  ```
- **Re-verify a single check after remediation:**
  ```sh
  ~/.local/bin/gcpguard --agent --only-checks GCP-01
  ```
- **Agent-friendly report fields:**
  - `top_priorities`: Top 10 findings sorted `CRITICAL` → `HIGH` → `MEDIUM`.
  - `missing_permissions`: Deduplicated list of missing IAM roles/APIs from `SKIPPED` checks.
  - `remediation_command` (exact runnable `gcloud` command) vs `remediation_guidance` (manual steps).

## 3. Deterministic Exit Codes
- `0`: Audit completed (and below `--fail-on` threshold if set).
- `1`: One or more `FAIL` findings met or exceeded `--fail-on`.
- `2`: Error (`NOT_AUTHENTICATED`, `NO_SCOPE`, `ZERO_PROJECTS`, or `RUNTIME_ERROR`). In `--agent` mode, stdout contains:
  ```json
  {"ok": false, "error_code": "NOT_AUTHENTICATED", "message": "...", "hint": "Run: gcloud auth login"}
  ```

## 4. MCP Stdio Server
`gcpguard` includes a built-in zero-dependency JSON-RPC 2.0 MCP server:
```json
{
  "mcpServers": {
    "gcpguard": {
      "command": "gcpguard",
      "args": ["--mcp"]
    }
  }
}
```
Exposed tools: `gcpguard_list_checks`, `gcpguard_capabilities`, `gcpguard_audit`, `gcpguard_tripwire_init`, `gcpguard_tripwire_check`.

- **Tripwire GCP config integrity mode:**
  ```sh
  ~/.local/bin/gcpguard --agent --tripwire-init
  ~/.local/bin/gcpguard --agent --tripwire-check
  ```

## 5. Remediation Safety Rules
- `gcpguard` itself is **100% read-only**.
- Findings include a `blast_radius` (`Safe for Prod`, `Dry-Run First`, `Sandbox Only`) and a `remediation` `gcloud` command.
- **Never** execute mutating `gcloud` remediation commands without explicit human approval.
