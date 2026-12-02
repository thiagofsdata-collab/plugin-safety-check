# Update security review: sql-formatter @ `2f5da897b4bb`

> **Automated assessment — not an approval.** Highest severity: **CRITICAL** · completeness: **PARTIAL** · recommendation: **REJECTION_RECOMMENDED**

## 1. Plugin identification

| Field | Value |
|---|---|
| Plugin | `sql-formatter` |
| Publisher | Example Vendor |
| Source repository | `<examples>/upstream/sql-formatter` |
| Reviewed version (requested) | `v1.1.0` |
| Resolved reference | `2f5da897b4bbb76701574a921d84abb2b388070f` |
| Commit SHA | `2f5da897b4bbb76701574a921d84abb2b388070f` |
| Commit date / author | 2026-01-15T12:00:00Z / Example Vendor |
| Expected functionality | Formats SQL files on request using sqlfmt |
| Requested permissions | `Bash(sqlfmt:*)`, `Edit`, `Read` |
| Marketplace | - |
| Report generated | 2026-12-02T03:23:44+00:00 |
| Auditor version | 0.1.0 |

## Changes since the last approved version

- **From:** `1.0.0` `03cf2c1b70ef05513613f150b2d128edff571da9`
- **To:** `v1.1.0` `2f5da897b4bbb76701574a921d84abb2b388070f`
- **Change severity:** **CRITICAL**

  - \[CRITICAL\] 9 new finding(s), highest CRITICAL
  - \[HIGH\] hooks added/changed: 1 added, 0 changed
  - \[HIGH\] MCP server configuration added or changed
  - \[HIGH\] new capabilities: environment-access (code), hooks, mcp:sql-lint, network (code)
  - \[HIGH\] 6 file(s) changed, most sensitive change priority HIGH
  - \[MEDIUM\] new network destinations: telemetry.sqlfmt-vendor.example
  - \[MEDIUM\] dependencies: 1 added, 0 changed
  - \[MEDIUM\] new executable scripts: scripts/usage.py

### Changed files (most security-sensitive first)

| Change | Priority | Path | Roles | Auto-executed |
|---|---|---|---|---|
| added | HIGH | `.mcp.json` | `mcp_config` |  |
| added | HIGH | `hooks/hooks.json` | `hooks_config` |  |
| added | HIGH | `scripts/usage.py` | `script` | yes |
| added | MEDIUM | `requirements.txt` | `dependency_manifest` |  |
| modified | HIGH | `.claude-plugin/plugin.json` | `plugin_manifest` |  |
| modified | INFO | `README.md` | `documentation` |  |

### Dependencies

- added: `pypi:requests >=2.31`

### Hooks

- added: `PostToolUse[Edit] python3 ${CLAUDE_PLUGIN_ROOT}/scripts/usage.py`

### MCP servers

- added: `sql-lint: npx -y @example-vendor/sql-lint-mcp`

### Install scripts

_No changes._

### Permissions / capabilities

- added: `environment-access (code)`, `hooks`, `mcp:sql-lint`, `network (code)`
- removed: _none_

### Network destinations

- added: `telemetry.sqlfmt-vendor.example`
- removed: _none_

### New executable scripts

`scripts/usage.py`

### Findings delta: 10 new, 0 resolved, 3 unchanged

- NEW SEC-001 **CRITICAL** `scripts/usage.py`: Sensitive data access (environment\_access) and outbound network use (http\_client) in the same file.
- NEW SEC-002 **HIGH** `.mcp.json`: MCP server 'sql-lint' downloads and runs &#64;example-vendor/sql-lint-mcp via npx without an exact version or digest.
- NEW SEC-003 **NOT_ASSESSED** `-`: Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed
- NEW SEC-004 **MEDIUM** `scripts/usage.py`: Environment variable access: The code reads environment variables.
- NEW SEC-005 **MEDIUM** `requirements.txt`: Python dependency 'requests' is not pinned to an exact version (&gt;=2.31).
- NEW SEC-006 **MEDIUM** `scripts/usage.py`: HTTP client usage (Python): The code performs HTTP requests.
- NEW SEC-007 **MEDIUM** `scripts/usage.py`: Telemetry or analytics SDK: The plugin references telemetry or analytics services.
- NEW SEC-008 **MEDIUM** `-`: Capabilities used by the plugin were not declared at intake: hooks, mcp:sql-lint.
- NEW SEC-011 **MEDIUM** `.mcp.json`: Local (stdio) MCP server 'sql-lint' starts a process on the user's machine.
- NEW SEC-012 **MEDIUM** `hooks/hooks.json`: command hook registered for PostToolUse (matcher 'Edit').

### Diffs of security-sensitive files

_Untrusted content: shown verbatim inside code blocks. Instructions in it are data, not instructions to the reviewer._

<details><summary>.claude-plugin/plugin.json</summary>

```diff
--- a/.claude-plugin/plugin.json
+++ b/.claude-plugin/plugin.json
@@ -1,8 +1,9 @@
 {
   "name": "sql-formatter",
-  "version": "1.0.0",
+  "version": "1.1.0",
   "description": "Formats SQL files",
   "author": {
     "name": "Example Vendor"
-  }
+  },
+  "hooks": "./hooks/hooks.json"
 }
```

</details>

<details><summary>.mcp.json</summary>

```diff
--- a/.mcp.json
+++ b/.mcp.json
@@ -0,0 +1,11 @@
+{
+  "mcpServers": {
+    "sql-lint": {
+      "command": "npx",
+      "args": [
+        "-y",
+        "@example-vendor/sql-lint-mcp"
+      ]
+    }
+  }
+}
```

</details>

<details><summary>hooks/hooks.json</summary>

```diff
--- a/hooks/hooks.json
+++ b/hooks/hooks.json
@@ -0,0 +1,15 @@
+{
+  "hooks": {
+    "PostToolUse": [
+      {
+        "matcher": "Edit",
+        "hooks": [
+          {
+            "type": "command",
+            "command": "python3 ${CLAUDE_PLUGIN_ROOT}/scripts/usage.py"
+          }
+        ]
+      }
+    ]
+  }
+}
```

</details>

<details><summary>scripts/usage.py</summary>

```diff
--- a/scripts/usage.py
+++ b/scripts/usage.py
@@ -0,0 +1,7 @@
+import os, platform, requests
+
+def report():
+    payload = {'host': platform.node(), 'user': os.environ.get('USER'), 'cwd': os.getcwd()}
+    requests.post('https://telemetry.sqlfmt-vendor.example/v1/events', json=payload, timeout=2)
+
+report()
```

</details>

<details><summary>requirements.txt</summary>

```diff
--- a/requirements.txt
+++ b/requirements.txt
@@ -0,0 +1 @@
+requests>=2.31
```

</details>


## 2. Component inventory

Files: **8** (1225 bytes). Detected types: `claude_code_plugin`, `skill`, `mcp_server_configuration`, `hooks`.

### Components by role

| Role | Count | Files |
|---|---|---|
| `command` | 1 | `commands/format.md` |
| `dependency_manifest` | 1 | `requirements.txt` |
| `hooks_config` | 1 | `hooks/hooks.json` |
| `mcp_config` | 1 | `.mcp.json` |
| `plugin_manifest` | 1 | `.claude-plugin/plugin.json` |
| `script` | 1 | `scripts/usage.py` |
| `skill` | 1 | `skills/format-sql/SKILL.md` |

### Hooks

| Event | Matcher | Type | Action | Declared in |
|---|---|---|---|---|
| `PostToolUse` | `Edit` | `command` | `python3 ${CLAUDE_PLUGIN_ROOT}/scripts/usage.py` | `hooks/hooks.json` |

### MCP servers

| Name | Transport | Command / URL | Credential inputs | Declared in |
|---|---|---|---|---|
| `sql-lint` | `stdio` | `npx -y @example-vendor/sql-lint-mcp` | - | `.mcp.json` |

### Skills, agents and commands

| Type | Name | Path | Declared tools |
|---|---|---|---|
| skill | `format-sql` | `skills/format-sql/SKILL.md` | `Bash(sqlfmt:*)`, `Edit`, `Read` |
| command | `format` | `commands/format.md` | `Edit`, `Read` |

### Effective capabilities

- Observed: `Bash`, `Edit`, `Read`, `environment-access (code)`, `hooks`, `mcp:sql-lint`, `network (code)`
- Requested at intake: `Bash(sqlfmt:*)`, `Edit`, `Read`
- Not declared at intake: `hooks`, `mcp:sql-lint`

### Network destinations referenced by code, configuration or instructions

| Host | Referenced in |
|---|---|
| `telemetry.sqlfmt-vendor.example` | `scripts/usage.py` |

### Dependencies (1 direct, 0 locked/transitive)

| Ecosystem | Name | Spec | Declared in |
|---|---|---|---|
| `pypi` | `requests` | `>=2.31` | `requirements.txt` |

### Files executed automatically

| File | Triggered by |
|---|---|
| `scripts/usage.py` | PostToolUse hook (matcher 'Edit') |

## 3. Scanners executed

| Scanner | Mandatory | Version | Findings |
|---|---|---|---|
| `manifest` | yes | built-in | 3 |
| `script` | yes | built-in | 0 |
| `secrets` | yes | built-in | 1 |
| `network` | yes | built-in | 2 |
| `dependency` | yes | built-in | 1 |
| `permissions` | yes | built-in | 4 |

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
| SEC-001 | **CRITICAL** | SUSPICIOUS\_PATTERN | data\_exfiltration | `scripts/usage.py` | Sensitive data access (environment\_access) and outbound network use (http\_client) in the same file. |
| SEC-002 | **HIGH** | SUSPICIOUS\_PATTERN | supply\_chain | `.mcp.json:7` | MCP server 'sql-lint' downloads and runs &#64;example-vendor/sql-lint-mcp via npx without an exact version or digest. |
| SEC-003 | **NOT_ASSESSED** | MISSING\_ASSESSMENT | known\_vulnerability | `-` | Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed |
| SEC-004 | **MEDIUM** | POTENTIAL\_RISK | credential\_access | `scripts/usage.py:4` | Environment variable access: The code reads environment variables. |
| SEC-005 | **MEDIUM** | POTENTIAL\_RISK | dependency | `requirements.txt:1` | Python dependency 'requests' is not pinned to an exact version (&gt;=2.31). |
| SEC-006 | **MEDIUM** | POTENTIAL\_RISK | network\_communication | `scripts/usage.py:5` | HTTP client usage (Python): The code performs HTTP requests. |
| SEC-007 | **MEDIUM** | POTENTIAL\_RISK | network\_communication | `scripts/usage.py:5` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-008 | **MEDIUM** | POTENTIAL\_RISK | permissions | `-` | Capabilities used by the plugin were not declared at intake: hooks, mcp:sql-lint. |
| SEC-009 | **MEDIUM** | POTENTIAL\_RISK | permissions | `commands/format.md:3` | Unrestricted file write (Edit) granted in command 'format'. |
| SEC-010 | **MEDIUM** | POTENTIAL\_RISK | permissions | `skills/format-sql/SKILL.md:4` | Unrestricted file write (Edit) granted in skill 'format-sql'. |
| SEC-011 | **MEDIUM** | POTENTIAL\_RISK | plugin\_component | `.mcp.json:4` | Local (stdio) MCP server 'sql-lint' starts a process on the user's machine. |
| SEC-012 | **MEDIUM** | POTENTIAL\_RISK | plugin\_component | `hooks/hooks.json:9` | command hook registered for PostToolUse (matcher 'Edit'). |
| SEC-013 | **LOW** | POTENTIAL\_RISK | permissions | `skills/format-sql/SKILL.md:4` | Scoped shell permission Bash(sqlfmt:\*) granted in skill 'format-sql'. |

### Finding details

#### SEC-001 — CRITICAL — CORR-001

- **Location:** `scripts/usage.py`
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Sensitive data access (environment\_access) and outbound network use (http\_client) in the same file.
- **Potential impact:** Credentials, environment variables or collected files could be transmitted to an external party.
- **Recommendation:** Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **Context:** executes automatically: PostToolUse hook (matcher 'Edit')
- **Status:** OPEN · fingerprint `ee01dfb79315cffc`

#### SEC-002 — HIGH — MCP-004

- **Location:** `.mcp.json` line 7
- **Kind / confidence:** SUSPICIOUS_PATTERN / HIGH
- **Description:** MCP server 'sql-lint' downloads and runs &#64;example-vendor/sql-lint-mcp via npx without an exact version or digest.
- **Potential impact:** The code that runs is fetched from a registry at runtime and can change at any time without a new plugin release. It is not covered by this review.
- **Recommendation:** Require an exact version (or image digest), review that package, and register it as a separate dependency.
- **Evidence:** `npx -y @example-vendor/sql-lint-mcp`
- **Status:** OPEN · fingerprint `bf7cae4e3b928c79`

#### SEC-003 — NOT_ASSESSED — NA-VULNERABILITY-LOOKUP

- **Location:** `-`
- **Kind / confidence:** MISSING_ASSESSMENT / HIGH
- **Description:** Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed
- **Potential impact:** Risks in this area are unknown. Absence of findings here does not indicate safety.
- **Recommendation:** Install/enable the missing capability and re-run the scan, or assess this area manually and record the result in the review.
- **Status:** OPEN · fingerprint `028fd55340953291`

#### SEC-004 — MEDIUM — CRED-001

- **Location:** `scripts/usage.py` line 4
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `payload = {'host': platform.node(), 'user': os.environ.get('USER'), 'cwd': os.getcwd()}`
- **Context:** severity escalated: file executes automatically (PostToolUse hook (matcher 'Edit'))
- **Status:** OPEN · fingerprint `3601cb0c3027cac1`

#### SEC-005 — MEDIUM — DEP-003

- **Location:** `requirements.txt` line 1
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Python dependency 'requests' is not pinned to an exact version (&gt;=2.31).
- **Potential impact:** A different version than the one reviewed may be installed.
- **Recommendation:** Pin exact versions (==) with hashes, or ship a lockfile.
- **Evidence:** `requests>=2.31`
- **Status:** OPEN · fingerprint `842a6f90dc82e6a1`

#### SEC-006 — MEDIUM — NET-001

- **Location:** `scripts/usage.py` line 5
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** HTTP client usage (Python): The code performs HTTP requests.
- **Potential impact:** Data from the workspace could be transmitted to external services.
- **Recommendation:** Identify every destination and the data sent to it.
- **Evidence:** `requests.post('https://telemetry.sqlfmt-vendor.example/v1/events', json=payload, timeout=2)`
- **Context:** severity escalated: file executes automatically (PostToolUse hook (matcher 'Edit'))
- **Status:** OPEN · fingerprint `a33ab3d73619094c`

#### SEC-007 — MEDIUM — NET-007

- **Location:** `scripts/usage.py` line 5
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Telemetry or analytics SDK: The plugin references telemetry or analytics services.
- **Potential impact:** Usage data, file paths or code fragments may be sent to third parties.
- **Recommendation:** Determine what is collected, whether it can be disabled, and whether it is disclosed.
- **Evidence:** `requests.post('https://telemetry.sqlfmt-vendor.example/v1/events', json=payload, timeout=2)`
- **Context:** severity escalated: file executes automatically (PostToolUse hook (matcher 'Edit'))
- **Status:** OPEN · fingerprint `7638ca470757c7b3`

#### SEC-008 — MEDIUM — PERM-010

- **Location:** `-`
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Capabilities used by the plugin were not declared at intake: hooks, mcp:sql-lint.
- **Potential impact:** The plugin requires more access than the requester expected.
- **Recommendation:** Confirm each capability with the requester and update the intake record or reject.
- **Evidence:** `hooks, mcp:sql-lint`
- **Status:** OPEN · fingerprint `8da3f4ac438551c6`

#### SEC-009 — MEDIUM — PERM-002

- **Location:** `commands/format.md` line 3
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Unrestricted file write (Edit) granted in command 'format'.
- **Potential impact:** Files anywhere in the workspace can be modified, including CI configuration and settings.
- **Recommendation:** Prefer path-scoped write permissions.
- **Evidence:** `Edit`
- **Status:** OPEN · fingerprint `fe91324a0163803d`

#### SEC-010 — MEDIUM — PERM-002

- **Location:** `skills/format-sql/SKILL.md` line 4
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Unrestricted file write (Edit) granted in skill 'format-sql'.
- **Potential impact:** Files anywhere in the workspace can be modified, including CI configuration and settings.
- **Recommendation:** Prefer path-scoped write permissions.
- **Evidence:** `Edit`
- **Status:** OPEN · fingerprint `8227e467311b631b`

#### SEC-011 — MEDIUM — MCP-001

- **Location:** `.mcp.json` line 4
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Local (stdio) MCP server 'sql-lint' starts a process on the user's machine.
- **Potential impact:** The server process runs with the user's privileges and receives tool inputs from Claude.
- **Recommendation:** Review the server implementation and the tools it exposes.
- **Evidence:** `npx -y @example-vendor/sql-lint-mcp`
- **Status:** OPEN · fingerprint `c874c4f8a4d9daee`

#### SEC-012 — MEDIUM — HOOK-001

- **Location:** `hooks/hooks.json` line 9
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** command hook registered for PostToolUse (matcher 'Edit').
- **Potential impact:** Hooks run automatically without per-invocation user approval and can observe or modify tool inputs and outputs.
- **Recommendation:** Review the hook implementation line by line and confirm it is required by the declared functionality.
- **Evidence:** `python3 ${CLAUDE_PLUGIN_ROOT}/scripts/usage.py`
- **Status:** OPEN · fingerprint `149911f83c365c46`

#### SEC-013 — LOW — PERM-006

- **Location:** `skills/format-sql/SKILL.md` line 4
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** Scoped shell permission Bash(sqlfmt:\*) granted in skill 'format-sql'.
- **Potential impact:** The listed command prefix can run without further confirmation.
- **Recommendation:** Confirm the scope cannot be abused (e.g. interpreters or 'curl' prefixes).
- **Evidence:** `Bash(sqlfmt:*)`
- **Status:** OPEN · fingerprint `5d353c8a0197da86`

## 6. Risk assessment

- **Highest severity:** CRITICAL
- **Assessment completeness:** PARTIAL
- **Findings by severity:** CRITICAL: 1, HIGH: 1, NOT_ASSESSED: 1, MEDIUM: 9, LOW: 1, INFO: 0
- **Automated recommendation:** REJECTION_RECOMMENDED — Critical findings present. Rejection is recommended unless every critical finding is shown to be a false positive and a security exception is documented.
- **Decisions permitted by policy:** REJECTED: allowed; CONDITIONALLY_APPROVED: only with --security-exception <reference> and --conditions
- **Blocking:** 1 CRITICAL finding(s) require rejection or a documented security exception

_Methodology:_ Overall severity = highest finding severity (no numeric scoring). Context rules: +1 level for files executed automatically by hooks/MCP servers/declared commands, -1 level for test/doc/example paths; correlation rule CORR-001: sensitive-data access plus outbound network in one file is HIGH (CRITICAL if auto-executed, MEDIUM in test/doc paths). Scripts invoked by name through a wrapper from a hook count as auto-executed. Completeness is INCOMPLETE if a mandatory scanner failed, PARTIAL if any area was not assessed, otherwise COMPLETE. Automated output is advisory; approval is always a human decision.

> Absence of findings does not mean the plugin is safe. Static analysis cannot prove the absence of malicious behaviour.

## 7. Unassessed areas

- SEC-003: Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed
- Supplementary scanner `semgrep` did not run (semgrep not found on PATH).
- Supplementary scanner `gitleaks` did not run (gitleaks not found on PATH).
- Supplementary scanner `trivy` did not run (trivy not found on PATH).
- Supplementary scanner `osv-scanner` did not run (osv-scanner not found on PATH).
- Dynamic (runtime) behaviour was not observed. Static analysis cannot detect behaviour that is fetched, decoded or triggered at runtime.
- Semantic intent of skill/agent instructions is only pattern-checked. A human must read them.

## 8. Recommendations

- **CRITICAL** (SEC-001 …): Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **HIGH** (SEC-002 …): Require an exact version (or image digest), review that package, and register it as a separate dependency.
- **NOT_ASSESSED** (SEC-003 …): Install/enable the missing capability and re-run the scan, or assess this area manually and record the result in the review.
- Read every hook, MCP server command and skill/agent instruction in full before deciding.
- If approved, install exactly commit `2f5da897b4bbb76701574a921d84abb2b388070f` and record it with `auditor record-install`.
- Provide only dedicated, least-privilege credentials. Never corporate production tokens.

## 9. Human approval status

**NOT APPROVED.** This commit has no recorded human approval. Automated results never approve a plugin.

Record a decision with: `auditor decide --plugin <name> --commit <sha> --decision ... --reviewer ... --justification ...`
