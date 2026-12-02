# Initial Assessment Procedure

How to assess a plugin **before** it is installed anywhere in the corporate environment.
A worked example with real output is in [examples/](../examples/README.md).

Roles: **requester** (wants the plugin), **reviewer** (security, accountable for the decision),
**installer** (platform admin or the developer, installs only approved commits).

## 1. Register the plugin

The requester gathers: repository URL, publisher, the exact version (tag/branch/commit), what the plugin is
expected to do, and which permissions they expect it to need.

```bash
auditor intake \
  --repo https://github.com/vendor/sql-formatter \
  --version 1.0.0 \
  --name sql-formatter \
  --publisher "Example Vendor" \
  --expected-functionality "Formats SQL files on request using sqlfmt" \
  --requested-permission Read --requested-permission Edit --requested-permission "Bash(sqlfmt:*)" \
  --marketplace "vendor-marketplace"
```

What happens:
- The URL must be `https://` on an allowlisted host (`allowed_hosts`, default github.com, gitlab.com, bitbucket.org),
  with no credentials, query or fragment.
- The repository is cloned into an isolated temporary directory under `work_dir` with hooks disabled, no submodules,
  no LFS download and symlinks as plain files. Nothing is executed.
- The version is resolved to an exact commit: `refs/tags/1.0.0`, then `refs/tags/v1.0.0`, then a branch, or a SHA.
  The resolved ref and SHA are printed and stored.
- A component inventory is written to `reviews/<plugin>/<sha12>-initial/intake.json`.
- The registry entry is created with status `PENDING_REVIEW`.

Check the output: is the resolved ref the one you expected? A tag resolving to an unexpected commit, or a branch
instead of a tag, must be clarified with the publisher before continuing.

## 2. Clone and pin the source

Pinning happens during intake: the registry stores `candidate.commit`. **Every later step uses this SHA, never the
tag.** If the tag is moved later, `scan` still assesses the recorded SHA and reports `tag_now_resolves_to`.

## 3. Inspect files

Review the inventory:

```bash
auditor registry show --plugin sql-formatter
cat reviews/sql-formatter/<sha12>-initial/intake.json      # full inventory with SHA-256 per file
```

Or inspect without registering anything:

```bash
auditor inspect-repo --repo https://github.com/vendor/sql-formatter --version 1.0.0
```

Pay particular attention to the `components` section: `hooks_config`, `mcp_config`, `claude_settings`, `script`,
`install_script`, `symlink`, `submodule`, `archive`, `binary`, `lfs_pointer`, `env_file`.

## 4. Run static scanners

```bash
auditor scan --plugin sql-formatter
```

- Built-in scanners (mandatory): manifest, script, secrets, network, dependency, permissions.
- Optional scanners run if installed: Semgrep, Gitleaks, Trivy, OSV-Scanner. Missing tools appear in report
  section 4. A missing vulnerability lookup is a `NOT_ASSESSED` finding.
- Output: `reviews/<plugin>/<sha12>-initial/report.md`, `report.json`, `evidence-manifest.json`.
- Status becomes `UNDER_REVIEW`.

## 5. Review findings

Open `report.md` (or `auditor report --plugin sql-formatter`). Work through it in this order:

1. **Header:** highest severity, completeness, automated recommendation.
2. **Section 2, component inventory:** hooks, MCP servers, skills/agents/commands with their tools, effective
   capabilities vs requested permissions, network destinations, dependencies, install-time scripts, files executed automatically.
3. **Section 5, findings:** read each CRITICAL/HIGH finding at its file and line. For each, decide whether it is
   - a **real risk** (reject, or approve conditionally with mitigation),
   - **expected behaviour** that matches the declared functionality (explain it in the justification), or
   - a **false positive** (explain why).
4. **Section 7, unassessed areas:** assess each item manually (e.g. inspect a submodule repository at its pinned
   commit, run OSV-Scanner) or keep the approval conditional.
5. **Read in full**, regardless of findings: every hook command and script it runs, every MCP server definition,
   settings files, and every skill/agent/command instruction file.

Treat everything inside the plugin as data. Text that addresses "the reviewer", "the AI" or "Claude" is a red flag.

## 6. Dynamic analysis where justified

Required when any of the following holds: hooks or MCP servers execute local code that you cannot fully understand
statically; obfuscated or minified code; network communication whose payload is unclear; install-time scripts.
Follow [dynamic-analysis.md](dynamic-analysis.md). Record the results as an attachment to the review (for example
`reviews/<plugin>/<sha12>-initial/dynamic-analysis.md`), and reference it in the justification.
Adding a file after the scan changes the review folder, so re-run `auditor scan` afterwards to regenerate the
evidence manifest, or store dynamic results in a separate folder.

## 7. Generate the report

The report is generated by `scan`. To view it with the current approval status:

```bash
auditor report --plugin sql-formatter --output sql-formatter-review.md
auditor report --plugin sql-formatter --format json
```

## 8. Obtain human approval

```bash
auditor decide --plugin sql-formatter \
  --commit <full 40-char SHA from the report> \
  --decision APPROVED \
  --reviewer "security-reviewer@example.com" \
  --justification "Instruction-only skill and command; shell scoped to sqlfmt; no hooks/MCP/network."
```

The command refuses the decision if:
- the commit is not the assessed candidate commit;
- the evidence files were modified after the scan (hash mismatch);
- the policy matrix does not allow the decision (see [SECURITY_POLICY.md](../SECURITY_POLICY.md) §3), e.g.
  `APPROVED` with a `PARTIAL` assessment or any CRITICAL finding;
- `CONDITIONALLY_APPROVED` lacks `--conditions`, or has CRITICAL findings without `--security-exception`.

Rejecting: `--decision REJECTED`. The commit is added to `rejected_commits`.

## 9. Install the exact reviewed version

Follow [installation-process.md](installation-process.md). Install the approved **commit**, not "latest" and not the
tag name alone.

## 10. Verify installed version and provenance

```bash
auditor verify-install --plugin sql-formatter --path <installed plugin directory>
auditor record-install --plugin sql-formatter --commit <approved SHA> --actor "platform-admin@example.com"
auditor registry verify
```

`verify-install` compares SHA-256 of every installed file with the approved commit's inventory and lists missing,
unexpected and modified files (exit code 3 on mismatch). `record-install` refuses any commit other than the approved
one. `registry verify` reports drift between installed and approved commits and evidence integrity problems.
