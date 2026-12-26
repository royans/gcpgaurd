# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `gcpguard`, please **do not** open a public GitHub issue.
Instead, report it privately via GitHub Security Advisories ("Report a vulnerability" under the Security tab).

## Security Guarantees

- **100% Read-Only:** `gcpguard` only performs read-only (`GET` / read-only `POST` query) calls against GCP and Google Workspace APIs. It never modifies IAM policies, service accounts, buckets, or org policies.
- **Zero Telemetry:** `gcpguard` sends no analytics, crash reports, or usage telemetry.
- **No Secret Persistence:** `gcpguard` never stores access tokens on disk and redacts secret-like environment variable values (`GCP-19`).

## Contributor Secret Hygiene

Before making commits, install the repository pre-commit hook:

```sh
./install-git-hooks.sh
```
