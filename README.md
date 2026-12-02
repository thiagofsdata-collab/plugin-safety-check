# Plugin Security Lifecycle Auditor

A lightweight security assessment and governance tool for third-party **Claude Code plugins, skills,
agents, hooks, commands and MCP servers**.

It produces repeatable static assessments with evidence, tracks every plugin through a human-approved
lifecycle, and monitors approved plugins for changes. It does **not** guarantee that a plugin is safe. It
gives reviewers the evidence and controls they need to make an informed, recorded decision.

> The auditor never installs, updates or executes plugin code. Approval and installation records are
> written only by explicit human commands.

## What it answers

| Question | Command |
|---|---|
| What plugins are installed, and which versions were approved? | `auditor registry list` |
| Which exact commit was approved, by whom, and why? | `auditor registry show --plugin <name>` |
| What permissions and capabilities does a plugin have? | `auditor report --plugin <name>` (section 2) |
| What changed since the last review? | `auditor review-update ...` / update report |
| Which updates are awaiting approval? | `auditor registry list --status UPDATE_PENDING` |
| What security risks remain? | report sections 5–7 (findings, risk, unassessed areas) |
| Does the installed copy match what was approved? | `auditor verify-install` / `auditor registry verify` |
| Can I proceed with this update under policy? | `auditor decide` enforces [SECURITY_POLICY.md](SECURITY_POLICY.md) |

## Architecture

```text
            intake ──► clone (hardened git, isolated workspace) ──► pin commit SHA ──► inventory
                                                                                     │
  rules/*.yaml ──► scanners: manifest · script · secrets · network · dependency · permissions
                   (+ optional Semgrep, Gitleaks, Trivy, OSV-Scanner)
                                                                                     │
                   correlation + risk classification (documented, no numeric score)
                                                                                     │
          reviews/<plugin>/<sha>/report.{md,json} + evidence-manifest.json (SHA-256)
                                                                                     │
          registry/plugins/<plugin>.yaml (schema-validated lifecycle + history)
                                                                                     │
          human: decide · record-install · suspend      monitor (scheduled) ──► update review ──► GitHub issue
```

Details: [docs/architecture.md](docs/architecture.md).

| Component | Location |
|---|---|
| CLI | `auditor/cli.py` |
| Orchestration (intake, scan, update review, decide, monitor) | `auditor/operations.py` |
| Intake: URL/ref validation, hardened git, inventory | `auditor/intake/` |
| Scanners | `auditor/scanners/` |
| Detection rules (reviewable YAML) | `rules/` |
| Risk classification, diff analysis, evidence | `auditor/analysis/` |
| Reports (Markdown + JSON), GitHub issue publishing | `auditor/reporting/` |
| Registry, lifecycle state machine, JSON schemas | `auditor/registry/` |
| Registry data | `registry/plugins/` |
| Review evidence | `reviews/` |
| Scheduled monitoring | `.github/workflows/plugin-monitor.yml` |

## Prerequisites

- Python 3.12+
- git 2.30+
- Optional, recommended: `osv-scanner` or `trivy` (dependency vulnerabilities), `gitleaks`, `semgrep`.
  When missing, the report lists them as unavailable, and missing vulnerability lookups become `NOT_ASSESSED`.
- Optional: `gh` CLI (only for `publish-issues`).

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                               # 121 tests, synthetic fixtures only

# 1. register a plugin version (clones to an isolated temp dir, pins the SHA, builds an inventory)
auditor intake --repo https://github.com/vendor/plugin --version 1.2.0 \
  --name vendor-plugin --publisher "Vendor Inc." \
  --expected-functionality "Formats SQL files" \
  --requested-permission Read --requested-permission Edit

# 2. static analysis of the pinned commit
auditor scan --plugin vendor-plugin
auditor report --plugin vendor-plugin            # Markdown; --format json for JSON

# 3. human decision bound to the exact commit (policy-enforced)
auditor decide --plugin vendor-plugin --commit <full-sha> --decision APPROVED \
  --reviewer "jane.doe" --justification "Instruction-only skill; no hooks/MCP/network."

# 4. after a human installs that exact commit
auditor verify-install --plugin vendor-plugin --path <installed plugin dir>
auditor record-install --plugin vendor-plugin --commit <full-sha> --actor "platform-admin"

# 5. ongoing
auditor monitor                                  # new releases, moved tags, new dependency CVEs
auditor registry list
```

A complete worked example with real output is in [examples/](examples/README.md).

## CLI commands

| Command | Who | Effect |
|---|---|---|
| `inspect-repo --repo URL --version V` / `--path DIR` `[--scan]` | anyone | Inventory (and optionally scan) without touching the registry |
| `intake` | requester | Register a version → `PENDING_REVIEW` |
| `scan --plugin P` | reviewer/CI | Static analysis of the candidate commit → `UNDER_REVIEW` |
| `review-update --plugin P --candidate-version V [--candidate-commit SHA]` | reviewer/CI | Diff + full scan of a candidate vs the approved commit → `UPDATE_PENDING` |
| `report --plugin P [--format md\|json] [--output F]` | anyone | Render the latest report with current approval status |
| `decide --plugin P --commit SHA --decision ... --reviewer R --justification J` | **human** | Approve / conditionally approve / reject (policy-enforced) |
| `record-install --plugin P --commit SHA --actor A` | **human** | Record installation; refuses non-approved commits |
| `verify-install --plugin P --path DIR` | anyone | Compare installed files with the approved commit (SHA-256) |
| `record-uninstall`, `suspend`, `deprecate` | **human** | Incident response and retirement |
| `monitor [--dry-run]` | CI | Check approved plugins; create update reviews; emit alerts |
| `publish-issues --summary-file F` | CI | Open/update GitHub issues from a monitor summary |
| `registry list\|show\|validate\|verify` | anyone | Query and integrity-check the registry |

Exit codes: `0` success, `1` error (including monitoring errors), `2` usage error, `3` refused by policy.

## Security boundaries

- **No plugin code execution.** Repositories are cloned with hooks disabled, submodules and LFS not fetched,
  symlinks checked out as plain files, NTFS/HFS path protections on, and only `https` (plus `file` when
  explicitly enabled) protocols allowed.
- **No credential exposure.** git runs with a scrubbed environment (no tokens, no user/system git config,
  no credential helpers). External scanners receive a minimal environment.
- **Untrusted content handling.** Evidence is sanitised (invisible Unicode made visible, secrets redacted,
  length bounded). Markdown output renders plugin content inertly (code spans, escaped HTML, neutralised `@` mentions).
- **Integrity.** Each review directory has an `evidence-manifest.json` of SHA-256 hashes, verified before decisions.
- **Least-privilege CI.** The monitoring job has a read-only token. A separate job with `issues: write`
  only publishes the generated reports.

See [docs/security-model.md](docs/security-model.md).

## Current limitations

- Static, pattern-based analysis: it detects indicators, not intent. Obfuscated or runtime-fetched behaviour can evade it.
- Instruction files (skills, agents, commands) are checked for injection patterns only. A human must read them.
- Dependency parsing covers npm (`package.json`, `package-lock.json` v2/v3) and Python (`requirements*.txt`,
  `pyproject.toml`, `uv.lock`, `poetry.lock`). Other ecosystems are inventoried but not parsed.
- Known-vulnerability lookup requires OSV-Scanner or Trivy. Without them it is reported as `NOT_ASSESSED`.
- Monitoring discovers releases from **git tags** (semver) or a tracked branch. GitHub Release objects are not queried.
- Private repositories are not supported out of the box: the auditor deliberately does not forward credentials to git.
- The CI workflow does not commit registry changes. Reviewers persist `UPDATE_PENDING` by running `review-update`
  locally (see [ADR-0003](docs/adr/0003-ci-read-only-registry.md)).
- Dynamic analysis is a documented manual procedure, not automated ([docs/dynamic-analysis.md](docs/dynamic-analysis.md)).
- The auditor cannot see what is actually installed on endpoints unless someone runs `verify-install` there.

## Privacy note

Every registry change records an actor. When `--actor` is omitted, the auditor uses `$AUDITOR_ACTOR`, or else the OS
user name. If the registry is shared or public, set `AUDITOR_ACTOR` to a role or handle (e.g. `export AUDITOR_ACTOR=security-team`).

## Documentation

- [SECURITY_POLICY.md](SECURITY_POLICY.md): policy and decision rules
- [docs/architecture.md](docs/architecture.md)
- [docs/security-model.md](docs/security-model.md): threat model, trust boundaries, limitations
- [docs/installation-process.md](docs/installation-process.md): installing the auditor and approved plugins
- [docs/initial-assessment.md](docs/initial-assessment.md): assessing a new plugin
- [docs/update-review-process.md](docs/update-review-process.md): reviewing updates, rollback
- [docs/incident-response.md](docs/incident-response.md)
- [docs/operating-guide.md](docs/operating-guide.md): examples and troubleshooting
- [docs/dynamic-analysis.md](docs/dynamic-analysis.md): sandbox requirements and manual procedure
- [docs/adr/](docs/adr/): architecture decisions
- [CONTRIBUTING.md](CONTRIBUTING.md): adding rules, development setup

## License

[MIT](LICENSE). Provided "as is", without warranty: the auditor supports human security decisions and does not
guarantee that any plugin is safe.
