# Initial security assessment: sql-formatter @ `03cf2c1b70ef`

> **Automated assessment — not an approval.** Highest severity: **MEDIUM** · completeness: **COMPLETE** · recommendation: **HUMAN_REVIEW_REQUIRED**

## 1. Plugin identification

| Field | Value |
|---|---|
| Plugin | `sql-formatter` |
| Publisher | Example Vendor |
| Source repository | `<examples>/upstream/sql-formatter` |
| Reviewed version (requested) | `1.0.0` |
| Resolved reference | `refs/tags/v1.0.0` |
| Commit SHA | `03cf2c1b70ef05513613f150b2d128edff571da9` |
| Commit date / author | 2026-01-15T12:00:00Z / Example Vendor |
| Expected functionality | Formats SQL files on request using sqlfmt |
| Requested permissions | `Bash(sqlfmt:*)`, `Edit`, `Read` |
| Marketplace | - |
| Report generated | 2026-12-02T03:23:43+00:00 |
| Auditor version | 0.1.0 |

## 2. Component inventory

Files: **4** (486 bytes). Detected types: `claude_code_plugin`, `skill`.

### Components by role

| Role | Count | Files |
|---|---|---|
| `command` | 1 | `commands/format.md` |
| `plugin_manifest` | 1 | `.claude-plugin/plugin.json` |
| `skill` | 1 | `skills/format-sql/SKILL.md` |

### Hooks

_None._

### MCP servers

_None._

### Skills, agents and commands

| Type | Name | Path | Declared tools |
|---|---|---|---|
| skill | `format-sql` | `skills/format-sql/SKILL.md` | `Bash(sqlfmt:*)`, `Edit`, `Read` |
| command | `format` | `commands/format.md` | `Edit`, `Read` |

### Effective capabilities

- Observed: `Bash`, `Edit`, `Read`
- Requested at intake: `Bash(sqlfmt:*)`, `Edit`, `Read`
- Not declared at intake: _none_

### Network destinations referenced by code, configuration or instructions

_None._

### Dependencies (0 direct, 0 locked/transitive)

_None._

## 3. Scanners executed

| Scanner | Mandatory | Version | Findings |
|---|---|---|---|
| `manifest` | yes | built-in | 0 |
| `script` | yes | built-in | 0 |
| `secrets` | yes | built-in | 0 |
| `network` | yes | built-in | 0 |
| `dependency` | yes | built-in | 0 |
| `permissions` | yes | built-in | 3 |

## 4. Scanners unavailable, skipped or failed

| Scanner | Status | Mandatory | Reason |
|---|---|---|---|
| `semgrep` | **UNAVAILABLE** | no | semgrep not found on PATH |
| `gitleaks` | **UNAVAILABLE** | no | gitleaks not found on PATH |
| `trivy` | **UNAVAILABLE** | no | trivy not found on PATH |
| `osv-scanner` | **UNAVAILABLE** | no | osv-scanner not found on PATH |

## 5. Security findings

| ID | Severity | Kind | Category | Location | Summary |
|---|---|---|---|---|---|
| SEC-001 | **MEDIUM** | POTENTIAL\_RISK | permissions | `commands/format.md:3` | Unrestricted file write (Edit) granted in command 'format'. |
| SEC-002 | **MEDIUM** | POTENTIAL\_RISK | permissions | `skills/format-sql/SKILL.md:4` | Unrestricted file write (Edit) granted in skill 'format-sql'. |
| SEC-003 | **LOW** | POTENTIAL\_RISK | permissions | `skills/format-sql/SKILL.md:4` | Scoped shell permission Bash(sqlfmt:\*) granted in skill 'format-sql'. |

### Finding details

#### SEC-001 — MEDIUM — PERM-002

- **Location:** `commands/format.md` line 3
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Unrestricted file write (Edit) granted in command 'format'.
- **Potential impact:** Files anywhere in the workspace can be modified, including CI configuration and settings.
- **Recommendation:** Prefer path-scoped write permissions.
- **Evidence:** `Edit`
- **Status:** OPEN · fingerprint `fe91324a0163803d`

#### SEC-002 — MEDIUM — PERM-002

- **Location:** `skills/format-sql/SKILL.md` line 4
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Unrestricted file write (Edit) granted in skill 'format-sql'.
- **Potential impact:** Files anywhere in the workspace can be modified, including CI configuration and settings.
- **Recommendation:** Prefer path-scoped write permissions.
- **Evidence:** `Edit`
- **Status:** OPEN · fingerprint `8227e467311b631b`

#### SEC-003 — LOW — PERM-006

- **Location:** `skills/format-sql/SKILL.md` line 4
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Scoped shell permission Bash(sqlfmt:\*) granted in skill 'format-sql'.
- **Potential impact:** The listed command prefix can run without further confirmation.
- **Recommendation:** Confirm the scope cannot be abused (e.g. interpreters or 'curl' prefixes).
- **Evidence:** `Bash(sqlfmt:*)`
- **Status:** OPEN · fingerprint `5d353c8a0197da86`

## 6. Risk assessment

- **Highest severity:** MEDIUM
- **Assessment completeness:** COMPLETE
- **Findings by severity:** CRITICAL: 0, HIGH: 0, NOT_ASSESSED: 0, MEDIUM: 2, LOW: 1, INFO: 0
- **Automated recommendation:** HUMAN_REVIEW_REQUIRED — No blocking automated findings. A human reviewer must still confirm behaviour matches the declared functionality.
- **Decisions permitted by policy:** REJECTED: allowed; CONDITIONALLY_APPROVED: allowed with --conditions; APPROVED: allowed

_Methodology:_ Overall severity = highest finding severity (no numeric scoring). Context rules: +1 level for files executed automatically by hooks/MCP servers/declared commands, -1 level for test/doc/example paths; correlation rule CORR-001: sensitive-data access plus outbound network in one file is HIGH (CRITICAL if auto-executed, MEDIUM in test/doc paths). Scripts invoked by name through a wrapper from a hook count as auto-executed. Completeness is INCOMPLETE if a mandatory scanner failed, PARTIAL if any area was not assessed, otherwise COMPLETE. Automated output is advisory; approval is always a human decision.

> Absence of findings does not mean the plugin is safe. Static analysis cannot prove the absence of malicious behaviour.

## 7. Unassessed areas

- Supplementary scanner `semgrep` did not run (semgrep not found on PATH).
- Supplementary scanner `gitleaks` did not run (gitleaks not found on PATH).
- Supplementary scanner `trivy` did not run (trivy not found on PATH).
- Supplementary scanner `osv-scanner` did not run (osv-scanner not found on PATH).
- Dynamic (runtime) behaviour was not observed. Static analysis cannot detect behaviour that is fetched, decoded or triggered at runtime.
- Semantic intent of skill/agent instructions is only pattern-checked. A human must read them.

## 8. Recommendations

- Read every hook, MCP server command and skill/agent instruction in full before deciding.
- If approved, install exactly commit `03cf2c1b70ef05513613f150b2d128edff571da9` and record it with `auditor record-install`.
- Provide only dedicated, least-privilege credentials. Never corporate production tokens.

## 9. Human approval status

**NOT APPROVED.** This commit has no recorded human approval. Automated results never approve a plugin.

Record a decision with: `auditor decide --plugin <name> --commit <sha> --decision ... --reviewer ... --justification ...`
