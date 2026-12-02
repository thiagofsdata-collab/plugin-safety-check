# Operating Guide

Day-to-day use, examples and troubleshooting. Commands assume an activated virtualenv with the auditor installed.

## Daily / weekly routine

| When | What | Command |
|---|---|---|
| Daily (CI) | Monitoring runs, issues are opened for alerts | `.github/workflows/plugin-monitor.yml` |
| On each issue | Persist and review the update | `auditor review-update ...` then `auditor decide ...` |
| Weekly | Check drift and evidence integrity | `auditor registry verify` |
| Weekly | Updates awaiting decisions | `auditor registry list --status UPDATE_PENDING` |
| Quarterly | Re-review conditional approvals | `auditor registry list --status CONDITIONALLY_APPROVED` |

## Common questions

**What plugins are installed and which versions were approved?**
```bash
auditor registry list
```
```text
PLUGIN         STATUS          APPROVED                         INSTALLED             PENDING                LAST_ASSESSMENT     DRIFT
sql-formatter  UPDATE_PENDING  1.0.0 @ 03cf2c1b70ef (APPROVED)  1.0.0 @ 03cf2c1b70ef  v1.1.0 @ 2f5da897b4bb  CRITICAL / PARTIAL  -
```
`LAST_ASSESSMENT` refers to the most recent assessment (here: the pending v1.1.0 candidate), not the approved version.

**Who approved what, when and why?**
```bash
auditor registry show --plugin sql-formatter      # approval block + full history
```

**What permissions does the plugin have?**
`auditor report --plugin <name>`, section 2 "Effective capabilities" (observed vs requested vs undeclared),
"Skills, agents and commands" (declared tools), "Hooks" and "MCP servers".

**What changed since the last review?** The update report's "Changes since the last approved version" section.

**Can I proceed with the update?** Try the decision. `auditor decide` refuses anything the policy does not allow, and
says why. A successful decision is necessary but not sufficient: the reviewer must have read the evidence.

## Examples

Inspect a repository without registering it:
```bash
auditor inspect-repo --repo https://github.com/vendor/plugin --version v2.0.0 --scan
auditor inspect-repo --path ./some-local-checkout --scan --no-external
```

Machine-readable output for scripting:
```bash
auditor --json registry list | jq '.[] | select(.drift != "-")'
auditor report --plugin sql-formatter --format json | jq '.risk'
```

Track a branch instead of releases (for plugins without tags): edit the registry entry
`monitoring.track_branch: main` (through a reviewed pull request). Every new head commit then creates an update review.

Disable monitoring for a deprecated plugin: `auditor deprecate --plugin <name> --actor <id> --reason "..."`.

Air-gapped operation: in `auditor.yaml`, set `external_tools: {osv-scanner: {enabled: false}, trivy: {enabled: false}, semgrep: {enabled: false}}`.
Reports will mark vulnerability lookup as `NOT_ASSESSED`.

## Adding or tuning a detection rule

1. Edit the relevant file in `rules/`. Rules are validated against `auditor/registry/schemas/rules.schema.json` at
   load time, and an invalid rule file stops every scan (fail closed).
2. Keep regexes linear (no nested quantifiers). Lines are capped at 4000 characters.
3. Add a synthetic test case in `tests/` and run `pytest`.
4. Rule file hashes are recorded in every evidence manifest, so a report shows which rule version produced it.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `error: repository host 'x' is not in the allowlist` | Host not in `allowed_hosts` | Add the host in `auditor.yaml` after confirming it is a legitimate source |
| `error: only https:// repository URLs are accepted` | SSH or http URL | Use the https URL |
| `error: version 'x' not found as tag, branch or commit` | Tag missing, typo, or not fetched | `git ls-remote --tags <url>`. Use the exact tag or a full SHA |
| `error: git clone failed: ... fsck ...` | `transfer.fsckObjects` rejected malformed objects | Treat as suspicious. Investigate the repository before proceeding |
| `error: repository exceeds size limit` | Repo larger than `max_repo_bytes` | Raise the limit consciously, or investigate why a plugin is that large |
| `refused: the given commit is not the commit that was assessed` | `--commit` differs from the candidate | Use the full SHA from the current report. Run `scan`/`review-update` if a new candidate is intended |
| `refused: policy does not permit APPROVED ...` | Assessment PARTIAL or CRITICAL findings | Resolve gaps (install OSV-Scanner, assess manually), or use CONDITIONALLY_APPROVED with conditions, or reject |
| `refused: evidence integrity check failed` | Files in the review folder changed after the scan | Find out who changed them and why (`git log`). Re-run the scan to regenerate evidence |
| `refused: plugin ... is already registered with status APPROVED` | `intake` used for an update | Use `review-update` |
| Report says `NA-VULNERABILITY-LOOKUP` | OSV-Scanner/Trivy not installed or disabled | Install one, then re-run `scan` / `review-update` |
| Many `CRED-001`/`NET-001` LOW findings | Generic environment/HTTP usage | Expected. Focus on correlated (`CORR-001`) and auto-executed findings |
| `monitor` exits 1 | A plugin could not be checked (`monitor_error`) or a registry file is invalid | Read the summary. Missing checks are failures, not passes |
| `registry validate` reports invalid entries | Manual edit violated the schema (e.g. `automatic_update: true`) | Revert the edit. Policy fields are constants |
| Windows: `PermissionError` deleting workspaces | Read-only git objects | Handled automatically. If it persists, delete `.work/` manually |
| `dependency_monitoring_unavailable` alert | No vulnerability scanner in CI | Add OSV-Scanner to the workflow (commented step) |

## Logs

Logs are JSON lines on stderr (`--log-level INFO` for more detail), e.g.
`{"ts": "...", "level": "WARNING", "logger": "auditor.operations", "msg": "tag moved", "plugin": "...", ...}`.
