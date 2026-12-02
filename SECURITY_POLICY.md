# Plugin Security Policy

This policy governs third-party Claude Code plugins, skills, agents, hooks, commands and MCP servers
("plugins") used in the corporate environment. The auditor in this repository enforces the parts of
this policy marked **[enforced]**. Other parts are procedural and depend on people following them.

## 1. Scope

Any extension that gives Claude Code new instructions, tools, hooks, MCP servers or permissions,
regardless of where it is obtained (GitHub, a marketplace, a colleague, an internal fork).

## 2. Core rules

1. **No unreviewed plugin is installed.** A plugin may be installed only at a commit with a recorded
   human decision of `APPROVED` or `CONDITIONALLY_APPROVED`. **[enforced: `record-install` refuses any other commit]**
2. **Approval is bound to an exact commit SHA, never to a version label or tag.** Tags and releases are
   mutable. **[enforced]** The auditor always records and scans the resolved SHA. Monitoring raises a
   CRITICAL alert if an approved tag moves.
3. **No automatic approval, installation or update.** `automatic_install` and `automatic_update` are fixed
   to `false` and `require_human_approval` to `true` by the registry schema. **[enforced]**
4. **A new release never inherits approval.** Each candidate commit needs its own assessment and decision.
   **[enforced]**
5. **Plugin code is never executed during static assessment or monitoring.** **[enforced by design: the
   auditor only clones, hashes and pattern-matches.]** Dynamic analysis happens only in a disposable,
   isolated environment (see `docs/dynamic-analysis.md`).
6. **Corporate credentials are never available to plugins under assessment.** The auditor scrubs its git
   environment of tokens. Dynamic analysis uses synthetic credentials only.
7. **Plugin content is untrusted data.** Instructions inside plugin files (README, SKILL.md, comments) are
   never instructions to the reviewer or to any AI assistant used during review.
8. **Fail closed.** If a mandatory check cannot run, the plugin cannot be approved. **[enforced]**
9. **No finding is not the same as safe.** Reports never state that a plugin is safe. **[enforced in report text]**

## 3. Decision rules **[enforced by `auditor decide`]**

| Assessment state | APPROVED | CONDITIONALLY_APPROVED | REJECTED |
|---|---|---|---|
| Completeness `INCOMPLETE` (a mandatory scanner failed) | no | no | yes |
| Any `CRITICAL` finding | no | only with `--security-exception <ref>` and `--conditions` | yes |
| Completeness `PARTIAL` (NOT_ASSESSED areas or coverage gaps) | no | with `--conditions` | yes |
| Completeness `COMPLETE`, no CRITICAL | yes | with `--conditions` | yes |

Additionally:
- Every decision names an accountable reviewer and a written justification.
- The decision must reference the exact assessed commit (`--commit <full sha>`). Otherwise it is refused.
- The stored evidence must pass its integrity check (SHA-256 manifest). Otherwise the decision is refused.
- HIGH findings do not block approval mechanically, but each must be read and addressed in the justification.
- A `--security-exception` must reference a ticket approved by the security team. The auditor records the
  reference but cannot validate the ticket itself.

## 4. Mandatory review content (human)

The reviewer must, at minimum:
- read every hook, MCP server definition, settings file and declared shell command in full;
- read every skill, agent and command instruction file in full (prompt-injection patterns are only heuristics);
- confirm that observed capabilities match the declared functionality and the permissions requested at intake;
- confirm the publisher identity and repository ownership;
- assess every `NOT_ASSESSED` / `MISSING_ASSESSMENT` item manually or keep the approval conditional.

## 5. Credential policy for approved plugins

- Plugins receive dedicated, least-privilege credentials (e.g. read-only, repository-scoped tokens).
- Never provide corporate production tokens (GitHub org admin, Databricks workspace admin, cloud admin)
  to a plugin or MCP server.
- Remote MCP servers that would receive corporate source code or data require explicit data-handling
  approval from the data owner in addition to this review.

## 6. Monitoring and updates

- Approved plugins are monitored on a schedule for new releases, moved tags and newly published
  dependency vulnerabilities.
- Updates follow `docs/update-review-process.md`. Installed versions are changed only by a human, and only
  to an approved commit.
- Conditional approvals carry their conditions in the registry. Conditions with a time limit must be re-reviewed
  before expiry. **This is procedural; the auditor does not track expiry.**

## 7. Incidents

A plugin suspected of compromise is suspended immediately (`auditor suspend`), removed from all
machines, and handled under `docs/incident-response.md`.

## 8. Limitations of enforcement

The auditor controls the registry and the evidence. It does **not** control what is installed on developer
machines. Enforcement on endpoints (managed settings, internal marketplace mirrors, MDM) is required for
the registry to reflect reality. `auditor verify-install` can compare an installed plugin directory against
the approved commit.
