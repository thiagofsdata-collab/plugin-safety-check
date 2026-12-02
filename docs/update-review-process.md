# Update Review Process

What happens when an approved plugin publishes a new version. A worked example is in
[examples/](../examples/README.md) (`update-…` review folder).

Principles: a new release **never inherits approval**; installed plugins are **never updated automatically**;
approval is bound to a commit SHA; tags are not trusted to be immutable.

## 1. Detect a new release or commit

Automatically, via the scheduled workflow (`.github/workflows/plugin-monitor.yml`) or manually:

```bash
auditor monitor                 # all monitored plugins
auditor monitor --dry-run       # detect only
```

For each plugin in `APPROVED`, `CONDITIONALLY_APPROVED` or `UPDATE_PENDING` with monitoring enabled, the auditor runs
`git ls-remote` and:
- selects the highest semver release tag without a pre-release suffix (or the head of `monitoring.track_branch`);
- ignores it if it equals the approved commit, was already rejected, or is already the pending candidate;
- checks whether the **approved** tag still points to the approved commit (`approved_tag_moved`, CRITICAL).

In CI, alerts become GitHub issues titled `[plugin-review] <plugin>: <alert type>` with the report attached.
CI does **not** commit registry changes (see [ADR-0003](adr/0003-ci-read-only-registry.md)). A reviewer persists the
review locally in step 2.

## 2. Record candidate version and SHA

```bash
auditor review-update --plugin sql-formatter --candidate-version v1.1.0 \
  --candidate-commit <SHA from the issue>     # optional but recommended: fails if the tag now points elsewhere
```

The candidate version and resolved SHA are stored in `candidate`, and status becomes `UPDATE_PENDING`. The `approval`
and `installation` records are unchanged: the old version remains the approved and installed one.

## 3. Compare against the approved version

`review-update` checks out both commits and runs the full pipeline with the same rules on both. The report
(`reviews/<plugin>/update-<old12>-to-<new12>/report.md`) starts with **Changes since the last approved version**:

- change severity and the reasons behind it;
- added / removed / modified files, sorted by security sensitivity, with auto-executed files flagged;
- dependency, hook, MCP server and install-script changes;
- capability (permission) changes and new network destinations;
- new executable scripts;
- new and resolved findings;
- unified diffs of security-sensitive files.

Prioritisation: manifest, hooks, MCP, settings, install scripts, symlinks, submodules, binaries → HIGH; scripts,
dependencies, instruction files, CI → MEDIUM; documentation → INFO. A manifest change limited to the `version` field
is INFO. A change consisting only of documentation is marked `documentation_only`.

## 4. Inspect security-sensitive changes

Read every HIGH/MEDIUM-priority change in the diff section and the files they touch. In particular: any new or
changed hook, MCP server, permission, network destination, credential reference or install-time script.
Ask: does the new behaviour match the declared functionality? Was it announced in the changelog?

## 5. Re-run scanners

Already done by `review-update` (full candidate assessment). To re-run after installing an optional tool:

```bash
auditor review-update --plugin sql-formatter --candidate-version v1.1.0 --candidate-commit <SHA>
```

## 6. Assess dependencies

Review the "Dependencies" diff section and dependency findings (`DEP-*`, OSV/Trivy). New dependencies are new
third-party code: check their maintainers, install scripts (`DEP-001`, `DEP-006`) and sources (`DEP-002`, `DEP-007`).

## 7. Generate the update report

Produced by `review-update`. View it with the current approval status:

```bash
auditor report --plugin sql-formatter
```

## 8. Obtain human approval

```bash
auditor decide --plugin sql-formatter --commit <candidate SHA> --decision APPROVED \
  --reviewer "security-reviewer@example.com" --justification "..."
```

Same policy matrix as initial assessments. On `REJECTED`, the plugin returns to its previous approval status, the
candidate is cleared and the commit is added to `rejected_commits`, so monitoring will not re-flag it.

## 9. Update the plugin

A human updates the installation to the newly approved commit using the same method as
[installation-process.md](installation-process.md). Keep the previous approved commit available for rollback.

## 10. Verify installed version

```bash
auditor verify-install --plugin sql-formatter --path <installed plugin directory>
```

## 11. Record the new approved state

```bash
auditor record-install --plugin sql-formatter --commit <new approved SHA> --actor "platform-admin@example.com"
auditor registry verify      # must report 0 problems
```

Until `record-install` runs, `registry list` and `registry verify` show drift
("installed commit … differs from approved commit …"). This is expected during a rollout.

---

## Rollback procedure

Use when an approved update misbehaves (functional or security issue) and the previous version was approved.

1. Identify the previous approved commit in the registry history:
   `auditor registry show --plugin <name>` → `history` entries with event `approved`.
2. Reinstall that exact commit on affected machines (same method as installation).
3. `auditor verify-install --plugin <name> --path <dir>` will fail, because it compares against the *current* approval.
   Compare against the previous review folder manually instead, or:
4. If the newer version must not be used again, suspend the plugin, then re-review the previous commit:
   ```bash
   auditor suspend --plugin <name> --actor <you> --reason "rollback: <issue>"
   ```
   A suspended plugin can go back to `UPDATE_PENDING` via
   `review-update --candidate-version <previous version> --candidate-commit <previous SHA>`, then
   `decide` re-approves the previous commit with a justification referencing the rollback. Then run `record-install`
   for that commit.
5. Record the incident and the reason in the decision justification.

## If an installed version becomes compromised

Examples: the publisher's account is taken over, a dependency is found to be malicious, a tag was moved to a
malicious commit (`approved_tag_moved`), or a critical vulnerability is published (`new_dependency_vulnerabilities`).

Follow [incident-response.md](incident-response.md). In short: `auditor suspend` immediately, remove the plugin from
all machines, rotate any credentials the plugin could reach, preserve evidence, then decide between rollback to an
earlier approved commit (after re-review) and permanent rejection.
