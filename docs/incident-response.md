# Incident Response: Compromised or Suspicious Plugin

Triggers:
- monitoring alert `approved_tag_moved` (CRITICAL) or `new_dependency_vulnerabilities` with HIGH/CRITICAL severity;
- a vendor or public advisory about the plugin, its publisher or a dependency;
- unexpected behaviour reported by users (unexpected network traffic, files changed, prompts asking for secrets);
- `auditor verify-install` reports modified or unexpected files on a machine.

## 1. Contain (first hour)

1. Suspend the plugin in the registry:
   ```bash
   auditor suspend --plugin <name> --actor <your id> --reason "<ticket>: <short description>"
   ```
   While suspended, `record-install` is refused and `registry verify` reports any recorded installation as a problem.
2. Remove the plugin from all machines (endpoint management / managed settings / internal marketplace mirror).
   Disable its MCP servers and hooks first if removal is delayed.
3. Record the removal:
   ```bash
   auditor record-uninstall --plugin <name> --actor <your id> --reason "<ticket>"
   ```

## 2. Assess exposure

Use the approval report (`auditor registry show` → `approval.report_path`) to determine what the plugin could reach:
- **Section 2 "Effective capabilities"**: shell, file write, network, MCP servers, hooks.
- **Credential inputs**: MCP `env`/`headers` keys, credential variable references (`CRED-002`), credential file references.
- **Network destinations**: the hosts it talks to. Check proxy/DNS logs for traffic to them and to unknown hosts.
- **Files executed automatically**: which hooks ran on which events.

Rotate every credential that was available in sessions where the plugin was active. Prioritise GitHub tokens,
Databricks tokens, cloud credentials and SSH keys.

## 3. Preserve evidence

- Keep the `reviews/<plugin>/` folders (they are hashed in `evidence-manifest.json`; run `auditor registry verify`).
- Capture the current state of the upstream repository: `auditor inspect-repo --repo <url> --version <tag> --scan --json > incident-<date>.json`
  (static only, nothing executed).
- If a tag moved, record both commits (approved and current) from the monitoring summary.
- Collect endpoint artefacts per the corporate incident procedure (outside this tool).

## 4. Decide

- **Permanent rejection:** `auditor decide --plugin <name> --commit <approved SHA> --decision REJECTED --reviewer <id> --justification "<ticket>"`.
- **Rollback to an earlier, uncompromised commit:** only after confirming that commit was not affected (e.g. compromise
  limited to a later release). Re-review it via `review-update --candidate-version <version> --candidate-commit <sha>`,
  then `decide`, reinstall,
  `verify-install`, `record-install`.
- **Deprecate** if the plugin is no longer needed: `auditor deprecate --plugin <name> --actor <id> --reason "..."`.

## 5. Learn

- Add a detection rule to `rules/*.yaml` for the indicator that was missed, with a synthetic test in `tests/`.
- Document the incident reference in the registry decision justification.
- Review whether the requested permissions and credentials were least-privilege.
