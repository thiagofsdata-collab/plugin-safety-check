# Architecture

## Overview

The auditor is a single Python package (`auditor/`) with a CLI front end. It has two runtime dependencies
(PyYAML and jsonschema). Everything else is the standard library and the `git` executable. External security
tools are optional and invoked as subprocesses.

```text
auditor/
├── cli.py                    argparse CLI; maps commands to operations; exit codes
├── operations.py             intake, scan, review_update, decide, record_install, verify_install, monitor, ...
├── config.py                 auditor.yaml loading + schema validation (fail closed on invalid config)
├── models.py                 Severity, FindingKind, Finding, ScannerResult, PluginStatus
├── log.py                    JSON-lines structured logging to stderr
├── intake/
│   ├── metadata.py           validation of names, git refs, SHAs, free text, permissions
│   ├── repository.py         URL allowlist validation, hardened GitClient, isolated Workspace
│   └── inventory.py          file walk (no symlink following), SHA-256, role classification
├── scanners/
│   ├── base.py               ScanContext, rule loading/validation, rule engine, evidence sanitisation
│   ├── manifest_scanner.py   plugin.json, marketplace.json, hooks, .mcp.json, settings, frontmatter, repo supply-chain inputs
│   ├── script_scanner.py     rules/dangerous_commands.yaml + rules/suspicious_patterns.yaml
│   ├── secrets_scanner.py    rules/sensitive_paths.yaml + rules/secret_patterns.yaml
│   ├── network_scanner.py    rules/network_patterns.yaml + destination inventory
│   ├── dependency_scanner.py npm / Python manifests and lockfiles
│   ├── permission_scanner.py effective capability profile vs requested permissions (runs last)
│   └── external.py           Semgrep, Gitleaks, Trivy, OSV-Scanner wrappers (optional)
├── analysis/
│   ├── pipeline.py           ordered scanner execution, correlation rule, assessment document
│   ├── risk_classifier.py    dedup, deterministic numbering, completeness, allowed decisions
│   ├── diff_analyzer.py      approved vs candidate comparison, change prioritisation
│   └── evidence_collector.py JSON writing, SHA-256 evidence manifest and verification
├── reporting/
│   ├── report_generator.py   Markdown + JSON reports with inert rendering of untrusted content
│   └── issue_publisher.py    GitHub issues through the gh CLI
└── registry/
    ├── registry_manager.py   per-plugin YAML store, state machine, drift detection
    └── schemas/              registry entry, rule file and config JSON schemas
```

## Data flow

### Initial assessment

1. `intake` validates inputs (URL allowlist, slug name, git ref), clones into `work_dir/intake-*` with the hardened
   `GitClient`, resolves the requested version to a commit (`refs/tags/<v>`, `refs/tags/v<v>`, then
   `refs/remotes/origin/<v>`, or a SHA), checks it out in a worktree, records `git ls-files -s` modes and builds the
   inventory. It writes `reviews/<plugin>/<sha12>-initial/intake.json` and creates the registry entry (`PENDING_REVIEW`).
   The workspace is deleted.
2. `scan` re-clones, checks out **the recorded SHA** (never the possibly-moved tag), runs the pipeline and writes
   `report.md`, `report.json` and `evidence-manifest.json`. Status becomes `UNDER_REVIEW`.
3. `decide` (human) verifies evidence integrity and policy, then writes the approval record.

### Scanner pipeline

Scanners run in a fixed order because later scanners use earlier facts:

| Order | Scanner | Produces |
|---|---|---|
| 1 | manifest | hooks, MCP servers, components, **auto-executed files**, declared commands |
| 2 | script | shell/filesystem/obfuscation/prompt-injection findings |
| 3 | secrets | credential-access and hard-coded secret findings |
| 4 | network | network findings and destination inventory |
| 5 | dependency | dependency inventory, install scripts |
| 6 | permissions | effective capabilities, undeclared capabilities |
| 7 | external | Semgrep / Gitleaks / Trivy / OSV-Scanner results (optional) |

After the scanners: correlation rule `CORR-001`, the vulnerability-lookup coverage check, deduplication, numbering
and risk classification (`risk_classifier.METHODOLOGY`).

Every scanner returns a `ScannerResult` with `status`, `findings` and `facts`. A crashing mandatory scanner is recorded
as `FAILED` with a `NOT_ASSESSED` finding, and the assessment becomes `INCOMPLETE` (approval impossible).

### Update review

`review-update` clones once, checks out the approved commit and the candidate commit into separate worktrees, and
runs the **same pipeline with the same rules on both**. A finding diff therefore reflects code changes, not rule
changes. `diff_analyzer.analyze` compares inventories (SHA-256), facts and findings (by fingerprint, which excludes
line numbers). The report contains the full candidate assessment plus a "Changes since the last approved version"
section. Status becomes `UPDATE_PENDING`. The approved and installed records are untouched.

### Monitoring

`monitor` runs `git ls-remote` (no clone) for each monitored plugin:
- approved tag moved → `approved_tag_moved` (CRITICAL);
- highest semver release tag (or tracked branch head) differs from the approved commit and was not rejected →
  `review_update` → `update_review_created`;
- otherwise, if OSV-Scanner/Trivy are available, re-scans the approved commit and compares known-vulnerability
  findings with the approval report → `new_dependency_vulnerabilities`;
- errors → `monitor_error` (exit code 1).

## Storage layout

```text
registry/plugins/<plugin>.yaml              one file per plugin (schema: auditor/registry/schemas/registry_entry.schema.json)
reviews/<plugin>/<sha12>-initial/            intake.json, report.md, report.json, evidence-manifest.json
reviews/<plugin>/update-<old12>-to-<new12>/  baseline-assessment.json, report.md, report.json, evidence-manifest.json
reviews/<plugin>/<sha12>-dependency-recheck-<date>/
.work/                                       temporary workspaces (deleted after each operation; git-ignored)
```

## Lifecycle state machine

```text
(new) ─intake─► PENDING_REVIEW ─scan─► UNDER_REVIEW ─decide─► APPROVED / CONDITIONALLY_APPROVED / REJECTED
                                                                   │
                         monitor / review-update ◄─────────────────┘
                                   ▼
                            UPDATE_PENDING ─decide APPROVED──► APPROVED (new commit)
                                   └──────decide REJECTED─► back to previous approval (commit added to rejected_commits)

any approved/pending state ─suspend─► SUSPENDED ─► UNDER_REVIEW (re-scan) / REJECTED / DEPRECATED
```

Allowed transitions are listed in `registry_manager.ALLOWED_TRANSITIONS`. Every change appends a history record with
actor, timestamp, from/to status, commit and note.

## Configuration

`auditor.yaml` (optional, see `auditor.yaml.example`), validated by `schemas/config.schema.json`. Relative directory
paths are resolved against the config file's directory.

## Design decisions

See [adr/](adr/).
