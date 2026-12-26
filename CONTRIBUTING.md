# Contributing to `gcpguard`

Thank you for contributing!

## Local Setup

1. Install the pre-commit security & formatting hook:
   ```sh
   ./install-git-hooks.sh
   ```
2. Run formatting, lints, and the full test suite before opening a PR:
   ```sh
   cargo fmt -- --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   ```

## Adding a New Check

1. Implement the `Check` trait (`id`, `name`, `category`, `is_quick`, `blast_radius`, `run`) in `src/checks/`.
2. Reuse `crate::checks::{skip_on_perm, finalize_findings}` for consistent 403 handling and status aggregation.
3. Register the check in `src/checks/mod.rs` (`gcp_checks()` or `workspace_checks()`).
4. Add `wiremock` integration tests in `tests/audit_tests.rs` and update `README.md`.
