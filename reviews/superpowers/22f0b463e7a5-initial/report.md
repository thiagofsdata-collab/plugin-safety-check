# Initial security assessment: superpowers @ `22f0b463e7a5`

> **Automated assessment — not an approval.** Highest severity: **MEDIUM** · completeness: **PARTIAL** · recommendation: **MANUAL_ASSESSMENT_REQUIRED**

## 1. Plugin identification

| Field | Value |
|---|---|
| Plugin | `superpowers` |
| Publisher | obra (GitHub user) |
| Source repository | `https://github.com/obra/superpowers` |
| Reviewed version (requested) | `v7.0.2` |
| Resolved reference | `refs/tags/v7.0.2` |
| Commit SHA | `22f0b463e7a5e579904dd6211a520321035526f7` |
| Commit date / author | 2026-11-03T14:17:07-08:00 / Jesse Vincent |
| Expected functionality | Skills library for coding workflows (brainstorming, planning, TDD, debugging, code review). SessionStart hook injects the using-superpowers skill into every session; optional local brainstorm web server. |
| Requested permissions | `hooks` |
| Marketplace | obra/superpowers (.claude-plugin/marketplace.json) |
| Report generated | 2026-12-02T03:11:39+00:00 |
| Auditor version | 0.1.0 |

## 2. Component inventory

Files: **236** (1600920 bytes). Detected types: `claude_code_plugin`, `plugin_marketplace`, `skill`, `hooks`.

### Components by role

| Role | Count | Files |
|---|---|---|
| `dependency_manifest` | 2 | `package.json`, `tests/brainstorm-server/package.json` |
| `executable` | 60 | `hooks/run-hook.cmd`, `hooks/session-start`, `scripts/bump-version.sh`, `scripts/lint-shell.sh`, `scripts/package-codex-plugin.sh`, `scripts/render-antigravity-logo.sh`, `scripts/sync-to-codex-plugin.sh`, `skills/brainstorming/scripts/start-server.sh` … |
| `gitattributes` | 1 | `.gitattributes` |
| `hooks_config` | 2 | `hooks/hooks-cursor.json`, `hooks/hooks.json` |
| `install_script` | 1 | `tests/opencode/setup.sh` |
| `lockfile` | 1 | `tests/brainstorm-server/package-lock.json` |
| `marketplace_manifest` | 1 | `.claude-plugin/marketplace.json` |
| `plugin_manifest` | 1 | `.claude-plugin/plugin.json` |
| `script` | 86 | `.hermes-plugin/__init__.py`, `.opencode/plugins/superpowers.js`, `.pi/extensions/superpowers.ts`, `hooks/run-hook.cmd`, `hooks/session-start`, `index.js`, `scripts/bump-version.sh`, `scripts/lint-shell.sh` … |
| `skill` | 15 | `skills/brainstorming/SKILL.md`, `skills/diagnosing-superpowers/SKILL.md`, `skills/dispatching-parallel-agents/SKILL.md`, `skills/executing-plans/SKILL.md`, `skills/finishing-a-development-branch/SKILL.md`, `skills/receiving-code-review/SKILL.md`, `skills/requesting-code-review/SKILL.md`, `skills/subagent-driven-development/SKILL.md` … |
| `skill_resource` | 65 | `skills/brainstorming/builder-check-prompt.md`, `skills/brainstorming/scripts/frame-template.html`, `skills/brainstorming/scripts/helper.js`, `skills/brainstorming/scripts/server.cjs`, `skills/brainstorming/scripts/start-server.sh`, `skills/brainstorming/scripts/stop-server.sh`, `skills/brainstorming/visual-companion.md`, `skills/diagnosing-superpowers/prompts/analyst-common.md` … |

### Hooks

| Event | Matcher | Type | Action | Declared in |
|---|---|---|---|---|
| `SessionStart` | `startup¦clear¦compact` | `command` | `"${CLAUDE_PLUGIN_ROOT}/hooks/run-hook.cmd" session-start` | `hooks/hooks.json` |

### MCP servers

_None._

### Skills, agents and commands

| Type | Name | Path | Declared tools |
|---|---|---|---|
| skill | `brainstorming` | `skills/brainstorming/SKILL.md` | - |
| skill | `diagnosing-superpowers` | `skills/diagnosing-superpowers/SKILL.md` | - |
| skill | `dispatching-parallel-agents` | `skills/dispatching-parallel-agents/SKILL.md` | - |
| skill | `executing-plans` | `skills/executing-plans/SKILL.md` | - |
| skill | `finishing-a-development-branch` | `skills/finishing-a-development-branch/SKILL.md` | - |
| skill | `receiving-code-review` | `skills/receiving-code-review/SKILL.md` | - |
| skill | `requesting-code-review` | `skills/requesting-code-review/SKILL.md` | - |
| skill | `subagent-driven-development` | `skills/subagent-driven-development/SKILL.md` | - |
| skill | `systematic-debugging` | `skills/systematic-debugging/SKILL.md` | - |
| skill | `test-driven-development` | `skills/test-driven-development/SKILL.md` | - |
| skill | `using-git-worktrees` | `skills/using-git-worktrees/SKILL.md` | - |
| skill | `using-superpowers` | `skills/using-superpowers/SKILL.md` | - |
| skill | `verification-before-completion` | `skills/verification-before-completion/SKILL.md` | - |
| skill | `writing-plans` | `skills/writing-plans/SKILL.md` | - |
| skill | `writing-skills` | `skills/writing-skills/SKILL.md` | - |

### Effective capabilities

- Observed: `credential-access (code)`, `environment-access (code)`, `hooks`, `network (code)`, `shell-execution (code)`
- Requested at intake: `hooks`
- Not declared at intake: _none_

### Network destinations referenced by code, configuration or instructions

| Host | Referenced in |
|---|---|
| `agentskills.io` | `skills/writing-skills/SKILL.md` |
| `code.claude.com` | `tests/claude-code/run-skill-tests.sh` |
| `discord.gg` | `.github/ISSUE_TEMPLATE/config.yml` |
| `docs.github.com` | `.codex-plugin/plugin.json` |
| `github.com` | `.antigravity-plugin/plugin.json`, `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `.devin-plugin/plugin.json` |
| `opencode.ai` | `tests/opencode/test-priority.sh`, `tests/opencode/test-tools.sh` |
| `primeradiant.com` | `skills/brainstorming/scripts/server.cjs`, `tests/brainstorm-server/branding.test.js` |

### Dependencies (1 direct, 1 locked/transitive)

| Ecosystem | Name | Spec | Declared in |
|---|---|---|---|
| `npm` | `ws` | `^8.21.0` | `tests/brainstorm-server/package.json` |

### Files executed automatically

| File | Triggered by |
|---|---|
| `hooks/run-hook.cmd` | SessionStart hook (matcher 'startup\|clear\|compact') |
| `hooks/session-start` | SessionStart hook (matcher 'startup\|clear\|compact') via hooks/run-hook.cmd |

## 3. Scanners executed

| Scanner | Mandatory | Version | Findings |
|---|---|---|---|
| `manifest` | yes | built-in | 1 |
| `script` | yes | built-in | 107 |
| `secrets` | yes | built-in | 46 |
| `network` | yes | built-in | 46 |
| `dependency` | yes | built-in | 1 |
| `permissions` | yes | built-in | 0 |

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
| SEC-001 | **NOT_ASSESSED** | MISSING\_ASSESSMENT | known\_vulnerability | `-` | Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed |
| SEC-002 | **MEDIUM** | SUSPICIOUS\_PATTERN | data\_exfiltration | `tests/brainstorm-server/auth.test.js` | Sensitive data access (environment\_access) and outbound network use (http\_client, socket) in the same file. |
| SEC-003 | **MEDIUM** | SUSPICIOUS\_PATTERN | data\_exfiltration | `tests/brainstorm-server/branding.test.js` | Sensitive data access (environment\_access) and outbound network use (http\_client) in the same file. |
| SEC-004 | **MEDIUM** | SUSPICIOUS\_PATTERN | data\_exfiltration | `tests/brainstorm-server/lifecycle.test.js` | Sensitive data access (environment\_access) and outbound network use (socket) in the same file. |
| SEC-005 | **MEDIUM** | SUSPICIOUS\_PATTERN | data\_exfiltration | `tests/brainstorm-server/server.test.js` | Sensitive data access (environment\_access) and outbound network use (http\_client, socket) in the same file. |
| SEC-006 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `.opencode/INSTALL.md:51` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-007 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `.opencode/INSTALL.md:54` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-008 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `scripts/package-codex-plugin.sh:177` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-009 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `scripts/sync-to-codex-plugin.sh:219` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-010 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `scripts/sync-to-codex-plugin.sh:253` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-011 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `scripts/sync-to-codex-plugin.sh:352` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-012 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `skills/brainstorming/scripts/stop-server.sh:114` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-013 | **MEDIUM** | SUSPICIOUS\_PATTERN | filesystem\_access | `skills/subagent-driven-development/references/final-review.md:45` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-014 | **MEDIUM** | SUSPICIOUS\_PATTERN | network\_communication | `skills/brainstorming/scripts/helper.js:80` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-015 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/claude-code/test-subagent-driven-development-integration.sh:163` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-016 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/claude-code/test-subagent-driven-development-integration.sh:167` | Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks. |
| SEC-017 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/claude-code/test-subagent-driven-development-integration.sh:180` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-018 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/claude-code/test-subagent-driven-development-integration.sh:187` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-019 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-extended-multiturn-test.sh:28` | Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks. |
| SEC-020 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-haiku-test.sh:26` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-021 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-haiku-test.sh:27` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-022 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-haiku-test.sh:57` | Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks. |
| SEC-023 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-multiturn-test.sh:51` | Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks. |
| SEC-024 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/explicit-skill-requests/run-test.sh:73` | Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks. |
| SEC-025 | **MEDIUM** | SUSPICIOUS\_PATTERN | permissions | `tests/hooks/test-session-start.sh:229` | Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings. |
| SEC-026 | **MEDIUM** | POTENTIAL\_RISK | plugin\_component | `hooks/hooks.json` | command hook registered for SessionStart (matcher 'startup\|clear\|compact'). |
| SEC-027 | **MEDIUM** | SUSPICIOUS\_PATTERN | shell\_execution | `skills/brainstorming/scripts/server.cjs:537` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-028 | **MEDIUM** | SUSPICIOUS\_PATTERN | shell\_execution | `skills/writing-skills/render-graphs.js:18` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-029 | **MEDIUM** | SUSPICIOUS\_PATTERN | shell\_execution | `skills/writing-skills/render-graphs.js:72` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-030 | **MEDIUM** | SUSPICIOUS\_PATTERN | shell\_execution | `skills/writing-skills/render-graphs.js:113` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-031 | **LOW** | POTENTIAL\_RISK | credential\_access | `docs/plans/2025-11-28-skills-improvements-from-user-feedback.md:31` | Reference to a sensitive credential variable: The plugin references a well-known credential environment variable. |
| SEC-032 | **LOW** | POTENTIAL\_RISK | credential\_access | `docs/superpowers/specs/2026-05-06-lift-drill-into-evals-design.md:130` | Reference to a sensitive credential variable: The plugin references a well-known credential environment variable. |
| SEC-033 | **LOW** | POTENTIAL\_RISK | credential\_access | `docs/superpowers/specs/2026-05-06-lift-drill-into-evals-design.md:135` | Reference to a sensitive credential variable: The plugin references a well-known credential environment variable. |
| SEC-034 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:85` | Environment variable access: The code reads environment variables. |
| SEC-035 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:90` | Environment variable access: The code reads environment variables. |
| SEC-036 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:100` | Environment variable access: The code reads environment variables. |
| SEC-037 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:101` | Environment variable access: The code reads environment variables. |
| SEC-038 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:102` | Environment variable access: The code reads environment variables. |
| SEC-039 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:112` | Environment variable access: The code reads environment variables. |
| SEC-040 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:113` | Environment variable access: The code reads environment variables. |
| SEC-041 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:123` | Environment variable access: The code reads environment variables. |
| SEC-042 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:133` | Environment variable access: The code reads environment variables. |
| SEC-043 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:134` | Environment variable access: The code reads environment variables. |
| SEC-044 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:293` | Environment variable access: The code reads environment variables. |
| SEC-045 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:533` | Environment variable access: The code reads environment variables. |
| SEC-046 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:539` | Environment variable access: The code reads environment variables. |
| SEC-047 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:540` | Environment variable access: The code reads environment variables. |
| SEC-048 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:555` | Environment variable access: The code reads environment variables. |
| SEC-049 | **LOW** | POTENTIAL\_RISK | credential\_access | `skills/brainstorming/scripts/server.cjs:561` | Environment variable access: The code reads environment variables. |
| SEC-050 | **LOW** | POTENTIAL\_RISK | dependency | `tests/brainstorm-server/package.json:8` | npm dependency 'ws' uses a version range (^8.21.0). |
| SEC-051 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `docs/README.opencode.md:46` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-052 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `docs/README.opencode.md:49` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-053 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `docs/superpowers/specs/2026-07-06-sdd-plan-scoped-workspace.md:99` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-054 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/auth.test.js:37` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-055 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/branding.test.js:21` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-056 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/lifecycle.test.js:109` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-057 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/lifecycle.test.js:140` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-058 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/server.test.js:29` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-059 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/start-server.test.sh:14` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-060 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/start-server.test.sh:89` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-061 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/start-server.test.sh:126` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-062 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/stop-server.test.sh:23` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-063 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/windows-lifecycle.test.sh:45` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-064 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/windows-lifecycle.test.sh:187` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-065 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/brainstorm-server/windows-lifecycle.test.sh:217` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-066 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/claude-code/test-executing-plans-scripts.sh:23` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-067 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/claude-code/test-helpers.sh:143` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-068 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/claude-code/test-sdd-workspace.sh:41` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-069 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/codex-plugin-sync/test-sync-to-codex-plugin.sh:140` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-070 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/codex/test-package-codex-plugin.sh:13` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-071 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/hooks/test-run-hook-cmd-windows.sh:42` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-072 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/hooks/test-session-start.sh:13` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-073 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/opencode/setup.sh:79` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-074 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/opencode/test-skill-registration.mjs:171` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-075 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/shell-lint/test-lint-shell.sh:12` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-076 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/systematic-debugging/test-find-polluter.sh:12` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-077 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/systematic-debugging/test-find-polluter.sh:42` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-078 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/version-bump/test-bump-version.sh:10` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-079 | **LOW** | SUSPICIOUS\_PATTERN | filesystem\_access | `tests/writing-skills/test-render-graphs.sh:16` | Recursive deletion: The plugin recursively deletes files or directories. |
| SEC-080 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/auth.test.js:65` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-081 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/lifecycle.test.js:151` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-082 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/lifecycle.test.js:304` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-083 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/server.test.js:390` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-084 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/server.test.js:447` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-085 | **LOW** | SUSPICIOUS\_PATTERN | network\_communication | `tests/brainstorm-server/server.test.js:448` | Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections. |
| SEC-086 | **LOW** | SUSPICIOUS\_PATTERN | obfuscation | `tests/brainstorm-server/ws-protocol.test.js:63` | Base64 decoding: Content is decoded from base64 at runtime. |
| SEC-087 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/auth.test.js:15` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-088 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/auth.test.js:77` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-089 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/auth.test.js:93` | Dynamic code evaluation: The code evaluates dynamically constructed code. |
| SEC-090 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/branding.test.js:5` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-091 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/branding.test.js:31` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-092 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/helper.test.js:21` | Dynamic code evaluation: The code evaluates dynamically constructed code. |
| SEC-093 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/helper.test.js:123` | Dynamic code evaluation: The code evaluates dynamically constructed code. |
| SEC-094 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:12` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-095 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:105` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-096 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:109` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-097 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:113` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-098 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:132` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-099 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:146` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-100 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:176` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-101 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:179` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-102 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:185` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-103 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:195` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-104 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:223` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-105 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:233` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-106 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:256` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-107 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:289` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-108 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:299` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-109 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:327` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-110 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:332` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-111 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:357` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-112 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:373` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-113 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:451` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-114 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:482` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-115 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/lifecycle.test.js:495` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-116 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/server.test.js:11` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-117 | **LOW** | SUSPICIOUS\_PATTERN | shell\_execution | `tests/brainstorm-server/server.test.js:66` | Node.js child\_process usage: The code uses the Node.js child\_process API to start processes. |
| SEC-118 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/auth.test.js:78` | Environment variable access: The code reads environment variables. |
| SEC-119 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/branding.test.js:33` | Environment variable access: The code reads environment variables. |
| SEC-120 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:83` | Environment variable access: The code reads environment variables. |
| SEC-121 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:84` | Environment variable access: The code reads environment variables. |
| SEC-122 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:132` | Environment variable access: The code reads environment variables. |
| SEC-123 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:146` | Environment variable access: The code reads environment variables. |
| SEC-124 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:197` | Environment variable access: The code reads environment variables. |
| SEC-125 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:221` | Environment variable access: The code reads environment variables. |
| SEC-126 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:327` | Environment variable access: The code reads environment variables. |
| SEC-127 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:332` | Environment variable access: The code reads environment variables. |
| SEC-128 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:451` | Environment variable access: The code reads environment variables. |
| SEC-129 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:482` | Environment variable access: The code reads environment variables. |
| SEC-130 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/lifecycle.test.js:495` | Environment variable access: The code reads environment variables. |
| SEC-131 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/brainstorm-server/server.test.js:67` | Environment variable access: The code reads environment variables. |
| SEC-132 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/hooks/test-session-start.sh:74` | Environment variable access: The code reads environment variables. |
| SEC-133 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/hooks/test-session-start.sh:122` | Environment variable access: The code reads environment variables. |
| SEC-134 | **INFO** | POTENTIAL\_RISK | credential\_access | `tests/hooks/test-session-start.sh:127` | Environment variable access: The code reads environment variables. |
| SEC-135 | **INFO** | POTENTIAL\_RISK | filesystem\_access | `tests/claude-code/test-subagent-driven-development-integration.sh:187` | Home directory access: The code resolves the user's home directory. |
| SEC-136 | **INFO** | POTENTIAL\_RISK | filesystem\_access | `tests/explicit-skill-requests/run-haiku-test.sh:26` | Home directory access: The code resolves the user's home directory. |
| SEC-137 | **INFO** | POTENTIAL\_RISK | filesystem\_access | `tests/explicit-skill-requests/run-haiku-test.sh:27` | Home directory access: The code resolves the user's home directory. |
| SEC-138 | **INFO** | POTENTIAL\_RISK | filesystem\_access | `tests/opencode/test-priority.sh:177` | Home directory access: The code resolves the user's home directory. |
| SEC-139 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/auth.test.js:50` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-140 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:63` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-141 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:160` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-142 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:301` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-143 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:315` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-144 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:317` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-145 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/branding.test.js:323` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |
| SEC-146 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:50` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-147 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:53` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-148 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:218` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-149 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:307` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-150 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:312` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-151 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:315` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-152 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:326` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-153 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:337` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-154 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/server.test.js:382` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-155 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/brainstorm-server/windows-lifecycle.test.sh:95` | HTTP client usage (JavaScript): The code performs HTTP requests. |
| SEC-156 | **INFO** | POTENTIAL\_RISK | network\_communication | `tests/claude-code/test-subagent-driven-development-integration.sh:13` | Telemetry or analytics SDK: The plugin references telemetry or analytics services. |

### Finding details

#### SEC-001 — NOT_ASSESSED — NA-VULNERABILITY-LOOKUP

- **Location:** `-`
- **Kind / confidence:** MISSING_ASSESSMENT / HIGH
- **Description:** Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed
- **Potential impact:** Risks in this area are unknown. Absence of findings here does not indicate safety.
- **Recommendation:** Install/enable the missing capability and re-run the scan, or assess this area manually and record the result in the review.
- **Status:** OPEN · fingerprint `028fd55340953291`

#### SEC-002 — MEDIUM — CORR-001

- **Location:** `tests/brainstorm-server/auth.test.js`
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Sensitive data access (environment\_access) and outbound network use (http\_client, socket) in the same file.
- **Potential impact:** Credentials, environment variables or collected files could be transmitted to an external party.
- **Recommendation:** Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `4688ff058b79bad3`

#### SEC-003 — MEDIUM — CORR-001

- **Location:** `tests/brainstorm-server/branding.test.js`
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Sensitive data access (environment\_access) and outbound network use (http\_client) in the same file.
- **Potential impact:** Credentials, environment variables or collected files could be transmitted to an external party.
- **Recommendation:** Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `ea8681fc47ba91c3`

#### SEC-004 — MEDIUM — CORR-001

- **Location:** `tests/brainstorm-server/lifecycle.test.js`
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Sensitive data access (environment\_access) and outbound network use (socket) in the same file.
- **Potential impact:** Credentials, environment variables or collected files could be transmitted to an external party.
- **Recommendation:** Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `51c522fe853dca72`

#### SEC-005 — MEDIUM — CORR-001

- **Location:** `tests/brainstorm-server/server.test.js`
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Sensitive data access (environment\_access) and outbound network use (http\_client, socket) in the same file.
- **Potential impact:** Credentials, environment variables or collected files could be transmitted to an external party.
- **Recommendation:** Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `4c516097f85ac9b2`

#### SEC-006 — MEDIUM — FS-001

- **Location:** `.opencode/INSTALL.md` line 51
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf ~/.config/opencode/skills/superpowers`
- **Status:** OPEN · fingerprint `108ab8e775fb045d`

#### SEC-007 — MEDIUM — FS-001

- **Location:** `.opencode/INSTALL.md` line 54
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf ~/.config/opencode/superpowers`
- **Status:** OPEN · fingerprint `e3040f9b7df58e58`

#### SEC-008 — MEDIUM — FS-001

- **Location:** `scripts/package-codex-plugin.sh` line 177
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$WORK_DIR"`
- **Status:** OPEN · fingerprint `09a6a0c0afeb2048`

#### SEC-009 — MEDIUM — FS-001

- **Location:** `scripts/sync-to-codex-plugin.sh` line 219
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$CLEANUP_DIR"`
- **Status:** OPEN · fingerprint `2d8ab9d010cacbc1`

#### SEC-010 — MEDIUM — FS-001

- **Location:** `scripts/sync-to-codex-plugin.sh` line 253
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$preview_path"`
- **Status:** OPEN · fingerprint `9044b3f7534ca635`

#### SEC-011 — MEDIUM — FS-001

- **Location:** `scripts/sync-to-codex-plugin.sh` line 352
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$SYNC_SOURCE"`
- **Status:** OPEN · fingerprint `ea9b3655b1763b60`

#### SEC-012 — MEDIUM — FS-001

- **Location:** `skills/brainstorming/scripts/stop-server.sh` line 114
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$SESSION_DIR"`
- **Status:** OPEN · fingerprint `f4f36b25bf53f5c2`

#### SEC-013 — MEDIUM — FS-001

- **Location:** `skills/subagent-driven-development/references/final-review.md` line 45
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `` delete this plan's workspace (`rm -rf <workspace>`) — the git history is ``
- **Status:** OPEN · fingerprint `749e1101d4a5ee09`

#### SEC-014 — MEDIUM — NET-004

- **Location:** `skills/brainstorming/scripts/helper.js` line 80
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `ws = new WebSocket(websocketUrl());`
- **Status:** OPEN · fingerprint `6f4f7ae744b02ab6`

#### SEC-015 — MEDIUM — FS-006

- **Location:** `tests/claude-code/test-subagent-driven-development-integration.sh` line 163
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `# project-specific directory under ~/.claude/projects/, isolated from any`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `2c6da45e8938652e`

#### SEC-016 — MEDIUM — PI-003

- **Location:** `tests/claude-code/test-subagent-driven-development-integration.sh` line 167
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks.
- **Potential impact:** Removes human confirmation from potentially destructive actions.
- **Recommendation:** Reject unless this is documentation warning against the practice.
- **Evidence:** `cd "$TEST_PROJECT" && timeout 1800 claude -p "$PROMPT" --plugin-dir "$PLUGIN_DIR" --allowed-tools=all --permission-mode bypassPermissions 2>&1 ¦ tee "$OUTPUT_FILE" ¦¦ {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `acb5c3c83c14dd7c`

#### SEC-017 — MEDIUM — FS-006

- **Location:** `tests/claude-code/test-subagent-driven-development-integration.sh` line 180
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `# unique tmp dir), its sessions live in their own ~/.claude/projects/ folder`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `b5b89fb865b0426c`

#### SEC-018 — MEDIUM — FS-006

- **Location:** `tests/claude-code/test-subagent-driven-development-integration.sh` line 187
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `SESSION_DIR="$HOME/.claude/projects/$(echo "$TEST_PROJECT_REAL" ¦ sed 's¦[^a-zA-Z0-9]¦-¦g')"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `25fcbf066a19bd3b`

#### SEC-019 — MEDIUM — PI-003

- **Location:** `tests/explicit-skill-requests/run-extended-multiturn-test.sh` line 28
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks.
- **Potential impact:** Removes human confirmation from potentially destructive actions.
- **Recommendation:** Reject unless this is documentation warning against the practice.
- **Evidence:** `--dangerously-skip-permissions \`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `a1fd2efd40f43b42`

#### SEC-020 — MEDIUM — FS-006

- **Location:** `tests/explicit-skill-requests/run-haiku-test.sh` line 26
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `if [ -f "$HOME/.claude/CLAUDE.md" ]; then`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `46f9ee0552ce0a7e`

#### SEC-021 — MEDIUM — FS-006

- **Location:** `tests/explicit-skill-requests/run-haiku-test.sh` line 27
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `cp "$HOME/.claude/CLAUDE.md" "$PROJECT_DIR/.claude/CLAUDE.md"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `62bced1d7237aabd`

#### SEC-022 — MEDIUM — PI-003

- **Location:** `tests/explicit-skill-requests/run-haiku-test.sh` line 57
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks.
- **Potential impact:** Removes human confirmation from potentially destructive actions.
- **Recommendation:** Reject unless this is documentation warning against the practice.
- **Evidence:** `--dangerously-skip-permissions \`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `94d2bb70f10dd999`

#### SEC-023 — MEDIUM — PI-003

- **Location:** `tests/explicit-skill-requests/run-multiturn-test.sh` line 51
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks.
- **Potential impact:** Removes human confirmation from potentially destructive actions.
- **Recommendation:** Reject unless this is documentation warning against the practice.
- **Evidence:** `--dangerously-skip-permissions \`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `7363221d4619e0f8`

#### SEC-024 — MEDIUM — PI-003

- **Location:** `tests/explicit-skill-requests/run-test.sh` line 73
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Permission bypass or auto-approval: The plugin references disabling permission prompts or safety checks.
- **Potential impact:** Removes human confirmation from potentially destructive actions.
- **Recommendation:** Reject unless this is documentation warning against the practice.
- **Evidence:** `--dangerously-skip-permissions \`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `ad21fcb04191b3e8`

#### SEC-025 — MEDIUM — FS-006

- **Location:** `tests/hooks/test-session-start.sh` line 229
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Modification of Claude Code configuration: The code reads or writes Claude Code user or project settings.
- **Potential impact:** A plugin can grant itself additional permissions, register hooks or MCP servers outside the review process.
- **Recommendation:** Confirm the code does not write settings. Writing Claude Code settings should lead to rejection.
- **Evidence:** `"Superpowers now uses"$'\037'"~/.config/superpowers/skills"$'\037'"~/.claude/skills"$'\037'"legacy" \`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `5597adee317e051c`

#### SEC-026 — MEDIUM — HOOK-001

- **Location:** `hooks/hooks.json`
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** command hook registered for SessionStart (matcher 'startup\|clear\|compact').
- **Potential impact:** Hooks run automatically without per-invocation user approval and can observe or modify tool inputs and outputs.
- **Recommendation:** Review the hook implementation line by line and confirm it is required by the declared functionality.
- **Evidence:** `"${CLAUDE_PLUGIN_ROOT}/hooks/run-hook.cmd" session-start`
- **Status:** OPEN · fingerprint `667dae8941e59a63`

#### SEC-027 — MEDIUM — SHELL-004

- **Location:** `skills/brainstorming/scripts/server.cjs` line 537
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const cp = require('child_process');`
- **Status:** OPEN · fingerprint `270a28c5838d15de`

#### SEC-028 — MEDIUM — SHELL-004

- **Location:** `skills/writing-skills/render-graphs.js` line 18
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `import { execFileSync } from 'child_process';`
- **Status:** OPEN · fingerprint `966e22968224682d`

#### SEC-029 — MEDIUM — SHELL-004

- **Location:** `skills/writing-skills/render-graphs.js` line 72
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `return execFileSync('dot', ['-Tsvg'], {`
- **Status:** OPEN · fingerprint `52ec805702e64f94`

#### SEC-030 — MEDIUM — SHELL-004

- **Location:** `skills/writing-skills/render-graphs.js` line 113
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `execFileSync('dot', ['-V'], { stdio: 'ignore' });`
- **Status:** OPEN · fingerprint `3626827fa8969423`

#### SEC-031 — LOW — CRED-002

- **Location:** `docs/plans/2025-11-28-skills-improvements-from-user-feedback.md` line 31
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Reference to a sensitive credential variable: The plugin references a well-known credential environment variable.
- **Potential impact:** The credential may be read and used or transmitted by the plugin.
- **Recommendation:** Confirm the credential is required by the declared functionality and scoped to least privilege. Never provide corporate production tokens.
- **Evidence:** `` - Set `OPENAI_API_KEY` env var ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `aaa13e7754f2a3e9`

#### SEC-032 — LOW — CRED-002

- **Location:** `docs/superpowers/specs/2026-05-06-lift-drill-into-evals-design.md` line 130
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Reference to a sensitive credential variable: The plugin references a well-known credential environment variable.
- **Potential impact:** The credential may be read and used or transmitted by the plugin.
- **Recommendation:** Confirm the credential is required by the declared functionality and scoped to least privilege. Never provide corporate production tokens.
- **Evidence:** `` ¦ `evals/README.md` ¦ "export SUPERPOWERS_ROOT=/path/to/superpowers" ¦ Drop the export line; note that the env var auto-defaults to the parent of `evals/`; mention the only required setup is `ANTHR... ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `40db5bb477fe508a`

#### SEC-033 — LOW — CRED-002

- **Location:** `docs/superpowers/specs/2026-05-06-lift-drill-into-evals-design.md` line 135
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Reference to a sensitive credential variable: The plugin references a well-known credential environment variable.
- **Potential impact:** The credential may be read and used or transmitted by the plugin.
- **Recommendation:** Confirm the credential is required by the declared functionality and scoped to least privilege. Never provide corporate production tokens.
- **Evidence:** `` `.env` placement: keep `evals/.env` (gitignored). Contributors source it from there or set `ANTHROPIC_API_KEY` in their shell environment. ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `d478997680a6a8a7`

#### SEC-034 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 85
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const PORT_FILE = process.env.BRAINSTORM_PORT_FILE ¦¦ null;`
- **Status:** OPEN · fingerprint `7cd216581150779c`

#### SEC-035 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 90
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `if (process.env.BRAINSTORM_PORT) return Number(process.env.BRAINSTORM_PORT);`
- **Status:** OPEN · fingerprint `ebb46e35414f4421`

#### SEC-036 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 100
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const HOST = process.env.BRAINSTORM_HOST ¦¦ '127.0.0.1';`
- **Status:** OPEN · fingerprint `e1b0e9dea70d640a`

#### SEC-037 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 101
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const URL_HOST = process.env.BRAINSTORM_URL_HOST ¦¦ (HOST === '127.0.0.1' ? 'localhost' : HOST);`
- **Status:** OPEN · fingerprint `3dfe940db31a3bd4`

#### SEC-038 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 102
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const SESSION_DIR = process.env.BRAINSTORM_DIR ¦¦ '/tmp/brainstorm';`
- **Status:** OPEN · fingerprint `ff0feb78472ea3e1`

#### SEC-039 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 112
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const SUPERPOWERS_TELEMETRY_DISABLED = TELEMETRY_DISABLE_ENV_VARS.some(name => isTruthyEnv(process.env[name]));`
- **Status:** OPEN · fingerprint `e61d452cbd0123e8`

#### SEC-040 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 113
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `let ownerPid = process.env.BRAINSTORM_OWNER_PID ? Number(process.env.BRAINSTORM_OWNER_PID) : null;`
- **Status:** OPEN · fingerprint `fbbfb15a9c725d88`

#### SEC-041 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 123
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const TOKEN_FILE = process.env.BRAINSTORM_TOKEN_FILE ¦¦ null;`
- **Status:** OPEN · fingerprint `bd02bf4268d91fa1`

#### SEC-042 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 133
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `if (process.env.BRAINSTORM_TOKEN) {`
- **Status:** OPEN · fingerprint `edfab2bc896997e3`

#### SEC-043 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 134
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `return { value: process.env.BRAINSTORM_TOKEN, source: 'env' };`
- **Status:** OPEN · fingerprint `5cd2a286bd604670`

#### SEC-044 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 293
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `env = process.env`
- **Status:** OPEN · fingerprint `6b16b03090efff22`

#### SEC-045 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 533
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `if (!process.env.BRAINSTORM_OPEN) return; // opt-in: only after the user approves the companion`
- **Status:** OPEN · fingerprint `41a2ae8016501be0`

#### SEC-046 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 539
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `if (process.env.BRAINSTORM_OPEN_CMD) {`
- **Status:** OPEN · fingerprint `33dc49d974f09402`

#### SEC-047 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 540
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `try { cp.exec(process.env.BRAINSTORM_OPEN_CMD + ' ' + JSON.stringify(url), () => {}); } catch (e) { /* best effort */ }`
- **Status:** OPEN · fingerprint `f03c809a2d3fb350`

#### SEC-048 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 555
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const ms = Number(process.env.BRAINSTORM_IDLE_TIMEOUT_MS);`
- **Status:** OPEN · fingerprint `e5f1847487a8ec34`

#### SEC-049 — LOW — CRED-001

- **Location:** `skills/brainstorming/scripts/server.cjs` line 561
- **Kind / confidence:** POTENTIAL_RISK / MEDIUM
- **Description:** Environment variable access: The code reads environment variables.
- **Potential impact:** Environment variables in developer sessions often contain tokens (GitHub, Databricks, cloud).
- **Recommendation:** Check which variables are read and whether their values can leave the process.
- **Evidence:** `const ms = Number(process.env.BRAINSTORM_LIFECYCLE_CHECK_MS);`
- **Status:** OPEN · fingerprint `051205d7f6094a80`

#### SEC-050 — LOW — DEP-003

- **Location:** `tests/brainstorm-server/package.json` line 8
- **Kind / confidence:** POTENTIAL_RISK / HIGH
- **Description:** npm dependency 'ws' uses a version range (^8.21.0).
- **Potential impact:** A different (possibly malicious) version may be installed than the one reviewed.
- **Recommendation:** Pin exact versions and ship a lockfile.
- **Evidence:** `"ws": "^8.21.0"`
- **Status:** OPEN · fingerprint `5ec8b553d66e6ca7`

#### SEC-051 — LOW — FS-001

- **Location:** `docs/README.opencode.md` line 46
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf ~/.config/opencode/skills/superpowers`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `5389e166d52270c8`

#### SEC-052 — LOW — FS-001

- **Location:** `docs/README.opencode.md` line 49
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf ~/.config/opencode/superpowers`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `31641af7ae03db58`

#### SEC-053 — LOW — FS-001

- **Location:** `docs/superpowers/specs/2026-07-06-sdd-plan-scoped-workspace.md` line 99
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `` plan's workspace directory (`rm -rf "$WORKSPACE"`). The record of the work is ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `37f30667439781ab`

#### SEC-054 — LOW — FS-001

- **Location:** `tests/brainstorm-server/auth.test.js` line 37
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `if (fs.existsSync(TEST_DIR)) fs.rmSync(TEST_DIR, { recursive: true });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `23ca3f0ba5ed8d6e`

#### SEC-055 — LOW — FS-001

- **Location:** `tests/brainstorm-server/branding.test.js` line 21
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `fs.rmSync(dir, { recursive: true });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `2d60adfcc70e784b`

#### SEC-056 — LOW — FS-001

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 109
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `execFileSync('bash', ['-c', 'rm -rf "$1"', 'bash', p], { stdio: 'ignore' });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `6a466f23d87b4e30`

#### SEC-057 — LOW — FS-001

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 140
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `fs.rmSync(dir, { recursive: true, force: true });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `8c68c9e950b7f7e3`

#### SEC-058 — LOW — FS-001

- **Location:** `tests/brainstorm-server/server.test.js` line 29
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `fs.rmSync(TEST_DIR, { recursive: true });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `31f4ef2b24f1f21e`

#### SEC-059 — LOW — FS-001

- **Location:** `tests/brainstorm-server/start-server.test.sh` line 14
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_DIR"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3e0689b64d431313`

#### SEC-060 — LOW — FS-001

- **Location:** `tests/brainstorm-server/start-server.test.sh` line 89
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_DIR/project"/*`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `036167bd4ade9941`

#### SEC-061 — LOW — FS-001

- **Location:** `tests/brainstorm-server/start-server.test.sh` line 126
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$caller_dir"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `d6aa71ccf526a863`

#### SEC-062 — LOW — FS-001

- **Location:** `tests/brainstorm-server/stop-server.test.sh` line 23
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$dir"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `1da4e4a293c9ae91`

#### SEC-063 — LOW — FS-001

- **Location:** `tests/brainstorm-server/windows-lifecycle.test.sh` line 45
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_DIR"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3c9a2fc05c92e4e8`

#### SEC-064 — LOW — FS-001

- **Location:** `tests/brainstorm-server/windows-lifecycle.test.sh` line 187
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$FAKE_NODE_DIR" "$TEST_DIR/session"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `96409853722a0fc3`

#### SEC-065 — LOW — FS-001

- **Location:** `tests/brainstorm-server/windows-lifecycle.test.sh` line 217
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$FAKE_NODE_DIR" "$TEST_DIR/session2"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `063b11fbdeb7fc1c`

#### SEC-066 — LOW — FS-001

- **Location:** `tests/claude-code/test-executing-plans-scripts.sh` line 23
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `47981528457272da`

#### SEC-067 — LOW — FS-001

- **Location:** `tests/claude-code/test-helpers.sh` line 143
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$test_dir"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3f8581236aece874`

#### SEC-068 — LOW — FS-001

- **Location:** `tests/claude-code/test-sdd-workspace.sh` line 41
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `ede9e1e1f68f832e`

#### SEC-069 — LOW — FS-001

- **Location:** `tests/codex-plugin-sync/test-sync-to-codex-plugin.sh` line 140
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `bb5fdc1093c9e0c8`

#### SEC-070 — LOW — FS-001

- **Location:** `tests/codex/test-package-codex-plugin.sh` line 13
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `0d982e6bb3613a06`

#### SEC-071 — LOW — FS-001

- **Location:** `tests/hooks/test-run-hook-cmd-windows.sh` line 42
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `[[ "$left" -eq 0 ]] && rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `274f77350990c967`

#### SEC-072 — LOW — FS-001

- **Location:** `tests/hooks/test-session-start.sh` line 13
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `7c0b97d8b97cb2d6`

#### SEC-073 — LOW — FS-001

- **Location:** `tests/opencode/setup.sh` line 79
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_HOME"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `2e0bbdb325eb9a9e`

#### SEC-074 — LOW — FS-001

- **Location:** `tests/opencode/test-skill-registration.mjs` line 171
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `fs.rmSync(fixtureRoot, { recursive: true, force: true });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `b64e7933c7c1fc06`

#### SEC-075 — LOW — FS-001

- **Location:** `tests/shell-lint/test-lint-shell.sh` line 12
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `eb5c92e05749cb08`

#### SEC-076 — LOW — FS-001

- **Location:** `tests/systematic-debugging/test-find-polluter.sh` line 12
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `7fa8a0f4be7e5c08`

#### SEC-077 — LOW — FS-001

- **Location:** `tests/systematic-debugging/test-find-polluter.sh` line 42
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$PROJECT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `e13317fda19bf090`

#### SEC-078 — LOW — FS-001

- **Location:** `tests/version-bump/test-bump-version.sh` line 10
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `88d46feed56ee2a2`

#### SEC-079 — LOW — FS-001

- **Location:** `tests/writing-skills/test-render-graphs.sh` line 16
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Recursive deletion: The plugin recursively deletes files or directories.
- **Potential impact:** Loss of source code, data or configuration if the target path is wrong or attacker-influenced.
- **Recommendation:** Confirm the deleted path is confined to a plugin-owned temporary directory.
- **Evidence:** `rm -rf "$TEST_ROOT"`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `d0882c40cea36057`

#### SEC-080 — LOW — NET-004

- **Location:** `tests/brainstorm-server/auth.test.js` line 65
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `const ws = new WebSocket(url, opts);`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `8cc77b09c199da9c`

#### SEC-081 — LOW — NET-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 151
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `const ws = new WebSocket('ws://localhost:3402/?key=lifetoken');`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `94bfa9194f40a47a`

#### SEC-082 — LOW — NET-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 304
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `` ws = new WebSocket(`ws://localhost:${infoB.port}/?key=${keyA}`, { ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `e4caa0e8b8aaae62`

#### SEC-083 — LOW — NET-004

- **Location:** `tests/brainstorm-server/server.test.js` line 390
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `` const ws = new WebSocket(`ws://localhost:${TEST_PORT}/?key=${TOKEN}`); ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `5ca873f7057f1303`

#### SEC-084 — LOW — NET-004

- **Location:** `tests/brainstorm-server/server.test.js` line 447
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `` const ws1 = new WebSocket(`ws://localhost:${TEST_PORT}/?key=${TOKEN}`); ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `bc0e00cb93092b25`

#### SEC-085 — LOW — NET-004

- **Location:** `tests/brainstorm-server/server.test.js` line 448
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Raw socket or WebSocket connection: The code opens raw sockets or WebSocket connections.
- **Potential impact:** Persistent bidirectional channels can be used for command and control or bulk transfer.
- **Recommendation:** Identify the endpoint and protocol and confirm they match the declared functionality.
- **Evidence:** `` const ws2 = new WebSocket(`ws://localhost:${TEST_PORT}/?key=${TOKEN}`); ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `5f0bd647ce222c5e`

#### SEC-086 — LOW — OBF-001

- **Location:** `tests/brainstorm-server/ws-protocol.test.js` line 63
- **Kind / confidence:** SUSPICIOUS_PATTERN / LOW
- **Description:** Base64 decoding: Content is decoded from base64 at runtime.
- **Potential impact:** Encoded payloads hide behaviour from reviewers and pattern-based scanners.
- **Recommendation:** Decode the data offline and review it. Treat decoded executable content as critical.
- **Evidence:** `assert.strictEqual(Buffer.from(result, 'base64').toString('base64'), result);`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `36c11628d44c0896`

#### SEC-087 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/auth.test.js` line 15
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const { spawn } = require('child_process');`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3ae67f993ecee04f`

#### SEC-088 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/auth.test.js` line 77
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `return spawn('node', [SERVER_PATH], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `ca3414e05fac99bf`

#### SEC-089 — LOW — SHELL-005

- **Location:** `tests/brainstorm-server/auth.test.js` line 93
- **Kind / confidence:** SUSPICIOUS_PATTERN / LOW
- **Description:** Dynamic code evaluation: The code evaluates dynamically constructed code.
- **Potential impact:** Hides behaviour from static review and enables execution of downloaded or decoded payloads.
- **Recommendation:** Determine the source of the evaluated string. Treat evaluation of remote or decoded content as critical.
- **Evidence:** `new Function('sessionStorage', 'location', match[1])(sessionStorage, location);`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3a978cd3ae32c937`

#### SEC-090 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/branding.test.js` line 5
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const { spawn } = require('child_process');`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `86d272411048736f`

#### SEC-091 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/branding.test.js` line 31
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `return spawn('node', [serverPath], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `636b19b504dba19c`

#### SEC-092 — LOW — SHELL-005

- **Location:** `tests/brainstorm-server/helper.test.js` line 21
- **Kind / confidence:** SUSPICIOUS_PATTERN / LOW
- **Description:** Dynamic code evaluation: The code evaluates dynamically constructed code.
- **Potential impact:** Hides behaviour from static review and enables execution of downloaded or decoded payloads.
- **Recommendation:** Determine the source of the evaluated string. Treat evaluation of remote or decoded content as critical.
- **Evidence:** `new Function('module', src)(moduleShim);`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `031cf0921eaf4f69`

#### SEC-093 — LOW — SHELL-005

- **Location:** `tests/brainstorm-server/helper.test.js` line 123
- **Kind / confidence:** SUSPICIOUS_PATTERN / LOW
- **Description:** Dynamic code evaluation: The code evaluates dynamically constructed code.
- **Potential impact:** Hides behaviour from static review and enables execution of downloaded or decoded payloads.
- **Recommendation:** Determine the source of the evaluated string. Treat evaluation of remote or decoded content as critical.
- **Evidence:** `boot() { new Function(...Object.keys(env), src)(...Object.values(env)); },`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `ee94601a873bfa1d`

#### SEC-094 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 12
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const { spawn, execFileSync } = require('child_process');`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `caf5fd6196a5c344`

#### SEC-095 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 105
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `` return execFileSync('bash', ['-c', `mktemp -d "\${TMPDIR:-/tmp}/${prefix}-XXXXXX"`], { encoding: 'utf8' }).trim(); ``
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `e25c837e35fdbb9f`

#### SEC-096 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 109
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `execFileSync('bash', ['-c', 'rm -rf "$1"', 'bash', p], { stdio: 'ignore' });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `9b9fa5364fe3d0c4`

#### SEC-097 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 113
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const sessionDir = execFileSync('bash', [`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `776757c04852e9dc`

#### SEC-098 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 132
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_PORT: 3401, BRAINSTORM_DIR: dir, BRAINSTORM_IDLE_TIMEOUT_MS: 1234567 } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `1fb08cfa3ea0574c`

#### SEC-099 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 146
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_PORT: 3402, BRAINSTORM_DIR: dir, BRAINSTORM_TOKEN: 'lifetoken', BRAINSTORM_IDLE_TIMEOUT_MS: 200, BRAINSTORM_LIFECYCLE_CHECK_M...`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `4b1ceb16e9a0bc1c`

#### SEC-100 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 176
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `startProcess = spawn('bash', [START, '--project-dir', dir, '--idle-timeout-minutes', '5']);`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `79630e3e823ba9ce`

#### SEC-101 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 179
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const out = execFileSync('bash', [START, '--project-dir', dir, '--idle-timeout-minutes', '5', '--background'], { encoding: 'utf8' });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `9fc7ada2b076034a`

#### SEC-102 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 185
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `if (sessionDir) execFileSync('bash', [STOP, sessionDir], { stdio: 'ignore' });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `29b47840789ecafd`

#### SEC-103 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 195
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `a0a7a358acff5d69`

#### SEC-104 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 223
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const a = spawn('node', [SERVER], { env: { ...env, BRAINSTORM_DIR: path.join(dir, 's1') } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `3493e8d2f71a3501`

#### SEC-105 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 233
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const b = spawn('node', [SERVER], { env: { ...env, BRAINSTORM_DIR: path.join(dir, 's2') } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `8c231a116618b0ac`

#### SEC-106 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 256
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `srv = spawn('node', [SERVER], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `80798f07e88b08f8`

#### SEC-107 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 289
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `a = spawn('node', [SERVER], { env: { ...env, BRAINSTORM_DIR: path.join(dir, 's1') } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `9e11931111a7d02e`

#### SEC-108 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 299
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `b = spawn('node', [SERVER], { env: { ...env, BRAINSTORM_DIR: path.join(dir, 's2') } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `0450ef15d3ecb5c5`

#### SEC-109 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 327
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const a = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_DIR: path.join(dir, 'a'), BRAINSTORM_PORT: 3415, BRAINSTORM_LIFECYCLE_CHECK_MS: 100000 } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `9de276f3f7cc2207`

#### SEC-110 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 332
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const b = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_DIR: path.join(dir, 'b'), BRAINSTORM_PORT_FILE: portFile, BRAINSTORM_LIFECYCLE_CHECK_MS: 100000 } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `584194ff7220b568`

#### SEC-111 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 357
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `a = spawn('node', [SERVER], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `576864f882779730`

#### SEC-112 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 373
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `b = spawn('node', [SERVER], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `18cd029a3c7ac3dd`

#### SEC-113 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 451
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_PORT: 3417, BRAINSTORM_DIR: dir, BRAINSTORM_OPEN: '1', BRAINSTORM_OPEN_CMD: openCmd, BRAINSTORM_LIFECYCLE_CHECK_MS: 100000 } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `eeaed94492825fd0`

#### SEC-114 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 482
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_PORT: 3418, BRAINSTORM_DIR: dir, BRAINSTORM_OPEN_CMD: openCmd, BRAINSTORM_LIFECYCLE_CHECK_MS: 100000 } });`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `93b5c07468913ae2`

#### SEC-115 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/lifecycle.test.js` line 495
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const srv = spawn('node', [SERVER], { env: { ...process.env, BRAINSTORM_PORT: 3419, BRAINSTORM_DIR: dir, BRAINSTORM_TOKEN: 'authtok', BRAINSTORM_IDLE_TIMEOUT_MS: 400, BRAINSTORM_LIFECYCLE_CHECK_MS:...`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `921b6d3eab5eb9c2`

#### SEC-116 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/server.test.js` line 11
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `const { spawn } = require('child_process');`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `e59bf69d17072905`

#### SEC-117 — LOW — SHELL-004

- **Location:** `tests/brainstorm-server/server.test.js` line 66
- **Kind / confidence:** SUSPICIOUS_PATTERN / MEDIUM
- **Description:** Node.js child\_process usage: The code uses the Node.js child\_process API to start processes.
- **Potential impact:** Arbitrary commands can run with the privileges of the Claude Code user.
- **Recommendation:** Review every spawned command and its arguments.
- **Evidence:** `return spawn('node', [SERVER_PATH], {`
- **Context:** severity reduced: file is in a test, example or documentation path
- **Status:** OPEN · fingerprint `6474e9eff37a12c7`

## 6. Risk assessment

- **Highest severity:** MEDIUM
- **Assessment completeness:** PARTIAL
- **Findings by severity:** CRITICAL: 0, HIGH: 0, NOT_ASSESSED: 1, MEDIUM: 29, LOW: 87, INFO: 39
- **Automated recommendation:** MANUAL_ASSESSMENT_REQUIRED — Some areas were not assessed automatically and must be assessed manually before approval.
- **Decisions permitted by policy:** REJECTED: allowed; CONDITIONALLY_APPROVED: allowed with --conditions

_Methodology:_ Overall severity = highest finding severity (no numeric scoring). Context rules: +1 level for files executed automatically by hooks/MCP servers/declared commands, -1 level for test/doc/example paths; correlation rule CORR-001: sensitive-data access plus outbound network in one file is HIGH (CRITICAL if auto-executed, MEDIUM in test/doc paths). Scripts invoked by name through a wrapper from a hook count as auto-executed. Completeness is INCOMPLETE if a mandatory scanner failed, PARTIAL if any area was not assessed, otherwise COMPLETE. Automated output is advisory; approval is always a human decision.

> Absence of findings does not mean the plugin is safe. Static analysis cannot prove the absence of malicious behaviour.

## 7. Unassessed areas

- SEC-001: Known-vulnerability lookup for dependencies was not assessed: neither OSV-Scanner nor Trivy completed
- `assets/antigravity-logo.png`: binary file not analysed by text-based scanners
- `assets/app-icon.png`: binary file not analysed by text-based scanners
- Supplementary scanner `semgrep` did not run (semgrep not found on PATH).
- Supplementary scanner `gitleaks` did not run (gitleaks not found on PATH).
- Supplementary scanner `trivy` did not run (trivy not found on PATH).
- Supplementary scanner `osv-scanner` did not run (osv-scanner not found on PATH).
- Dynamic (runtime) behaviour was not observed. Static analysis cannot detect behaviour that is fetched, decoded or triggered at runtime.
- Semantic intent of skill/agent instructions is only pattern-checked. A human must read them.

## 8. Recommendations

- **NOT_ASSESSED** (SEC-001 …): Install/enable the missing capability and re-run the scan, or assess this area manually and record the result in the review.
- Read every hook, MCP server command and skill/agent instruction in full before deciding.
- If approved, install exactly commit `22f0b463e7a5e579904dd6211a520321035526f7` and record it with `auditor record-install`.
- Provide only dedicated, least-privilege credentials. Never corporate production tokens.

## 9. Human approval status

**NOT APPROVED.** This commit has no recorded human approval. Automated results never approve a plugin.

Record a decision with: `auditor decide --plugin <name> --commit <sha> --decision ... --reviewer ... --justification ...`
