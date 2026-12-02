# ADR-0001: Static analysis only; the auditor never executes plugin code

- Status: Accepted
- Date: 2026-12-01

## Context
Plugins under review may be malicious. Running their install scripts, hooks, MCP servers or tests during
assessment would expose the auditor host (and anything reachable from it, including CI tokens) to that code.

## Decision
The auditor only clones, hashes and pattern-matches plugin content. git runs with hooks disabled, no submodules,
no LFS download, symlinks as plain files and a scrubbed environment. Package managers are never invoked; manifests
and lockfiles are parsed as data. External tools are restricted to static analysers (Semgrep, Gitleaks, Trivy, OSV-Scanner).
Dynamic analysis is a separate, manual procedure in a disposable VM (docs/dynamic-analysis.md).

## Consequences
- Safe to run in CI and on reviewer workstations.
- Runtime-only behaviour is not observed; the gap is stated in every report (section 7).
