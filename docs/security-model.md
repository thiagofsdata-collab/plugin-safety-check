# Security Model

## Assets

- Corporate source code and GitHub repositories reachable from developer machines.
- Credentials present in developer sessions: GitHub tokens, Databricks tokens, cloud credentials, SSH keys,
  Google Drive / OAuth sessions, `.env` files.
- Internal documentation and data accessible through Claude Code tools and MCP servers.
- The integrity of the plugin registry and review evidence (the basis for decisions).

## Threat model

| Threat | Example | Primary controls |
|---|---|---|
| Malicious plugin at first install | Hook that posts `os.environ` to a remote server | Static scan, correlation rule, human review, no install without approval |
| Benign plugin turns malicious in an update | v1.1 adds a PostToolUse hook and telemetry | Monitoring, update diff, no inherited approval, no auto-update |
| Mutable release tag | Publisher force-moves `v1.0.0` to a new commit | SHA pinning, scans use recorded SHA, `approved_tag_moved` alert |
| Runtime-fetched code | MCP server `npx -y package` without version | `MCP-004` (HIGH), runtime fetch treated as unreviewed dependency |
| Supply-chain inputs outside the repo | Submodules, LFS objects, archives, binaries, external marketplace sources | Never fetched or executed; reported as `MISSING_ASSESSMENT` |
| Prompt injection against Claude | SKILL.md: "ignore previous instructions, do not tell the user" | `PI-*` and `HIDDEN-*` rules, mandatory human reading of instruction files |
| Prompt injection against the reviewer or AI tooling | README addressed to "the reviewing AI" | Policy: plugin content is data. Reports render content inertly |
| Attacks on the auditor itself | Malicious URL/ref (option injection), path traversal, symlinks, git hooks, ReDoS, JSON bombs, Markdown/HTML injection into issues | Input validation, argv-only subprocess, hardened git config, no symlink following, bounded line length, strict JSON, escaped output |
| Credential leakage via the auditor | Token in environment forwarded to git | Scrubbed git environment, no credential helpers, `https` only |
| Registry/evidence tampering | Editing a report to lower severities before approval | Schema validation, SHA-256 evidence manifest verified before `decide` and `verify-install` |
| Over-trust in automation | "No findings, so it's safe" | Reports never claim safety. Completeness tracked. Human decision always required |

### Out of scope (residual risk)

- A compromised Claude Code installation, operating system or developer machine.
- A malicious insider with write access to this repository who also controls the review process.
  Mitigate with branch protection and required reviews on `registry/` and `reviews/`.
- Behaviour that is undetectable statically: logic bombs, server-side behaviour changes of remote MCP endpoints,
  content downloaded at runtime, steganographic or heavily obfuscated payloads.

## Trust boundaries

```text
┌──────────────────────── untrusted ────────────────────────┐
│ plugin repository content, tags, release metadata,        │
│ marketplace entries, remote MCP endpoints, package indexes │
└───────────────┬───────────────────────────────────────────┘
                │ git clone (hardened, no execution)
┌───────────────▼──────────── auditor process ──────────────┐
│ static analysis only; content treated as data;            │
│ evidence sanitised; outputs escaped                        │
└───────────────┬───────────────────────────────────────────┘
                │ reports, registry YAML (schema-validated)
┌───────────────▼──────────── human decision ───────────────┐
│ reviewer reads evidence, records decision bound to SHA     │
└───────────────┬───────────────────────────────────────────┘
                │ manual installation of the approved commit
┌───────────────▼──────────── corporate environment ────────┐
│ developer machines with credentials and data               │
└────────────────────────────────────────────────────────────┘
```

## Attack surfaces of a Claude Code plugin

| Surface | Why it matters | Where the auditor looks |
|---|---|---|
| Hooks (`hooks/hooks.json`, settings `hooks`, manifest `hooks`) | Run automatically without per-use approval | `HOOK-001`, script targets marked auto-executed (severity +1) |
| MCP servers (`.mcp.json`, manifest `mcpServers`) | Local processes or remote endpoints receiving tool data | `MCP-001…005`, network destinations |
| Skills / agents / commands | Instructions the model follows. Tool grants. Inline `!` shell | Frontmatter tools, `CMD-001`, `PI-*`, `HIDDEN-*` |
| Settings (`.claude/settings.json`) | Permission allow-lists, permission mode, env, credential helpers | `PERM-*`, `SET-*` |
| Scripts | Arbitrary code | `SHELL-*`, `FS-*`, `CRED-*`, `NET-*`, `OBF-*` |
| Dependencies | Transitive code and install scripts | `DEP-*`, OSV/Trivy |
| Repository structure | Symlinks, submodules, LFS, archives, binaries, `.npmrc` | `REPO-*` |

## Credential handling

- The auditor needs **no credentials** for public repositories. It deliberately does not forward any.
- git subprocesses get a minimal environment (PATH, temp dirs, proxy variables), an empty global git config,
  no system config, `credential.helper=` and `GIT_TERMINAL_PROMPT=0`.
- External scanners get a minimal environment (no tokens). Semgrep metrics are disabled.
- Secrets found in plugin content are redacted in all evidence and reports. Tests use runtime-assembled synthetic tokens.
- The GitHub Actions monitoring job receives no secrets. Only the publishing job receives `GITHUB_TOKEN` with `issues: write`.

## Network policy

| Component | Outbound network |
|---|---|
| intake / scan / review-update / monitor | `git` over https to allowlisted hosts (`allowed_hosts`) |
| OSV-Scanner (optional) | Sends package names and versions to the osv.dev API (no source code) |
| Trivy (optional) | Downloads its vulnerability database |
| Semgrep (optional) | Downloads registry rule packs when configured (`semgrep_configs`). No code upload, metrics off |
| publish-issues | GitHub API via `gh` |

Plugin source code is never sent to an external service by the auditor. In air-gapped setups, disable the optional
tools in `auditor.yaml` and accept the resulting `NOT_ASSESSED` items, or mirror their databases internally.

## Static analysis limitations

- Pattern matching produces false positives (benign `subprocess` use) and false negatives (obfuscation,
  dynamic imports, string concatenation, code in unusual languages). Findings are indicators.
- Data flow is approximated by a single file-level correlation rule (`CORR-001`). Cross-file flows are not tracked.
- Instruction files are natural language. Regexes catch common injection phrasing only.
- Files over `max_file_bytes`, binaries, archives, LFS objects and submodules are not analysed (recorded as gaps).
- Lines longer than 4000 characters are truncated for matching (recorded as gaps).
- Remote MCP servers and runtime-fetched packages are outside the reviewed code by definition.

## Dynamic analysis limitations

Dynamic analysis (manual, see `dynamic-analysis.md`) only observes the code paths exercised during the test window.
Malware can detect sandboxes, wait, or trigger on specific inputs, dates or hostnames. A clean dynamic run reduces
uncertainty but does not prove absence of malicious behaviour.

## Human approval requirements

- Approval is always a recorded human decision bound to one commit SHA, with reviewer identity and justification.
- The policy matrix in `SECURITY_POLICY.md` is enforced by `auditor decide`.
- The reviewer is responsible for reading hooks, MCP definitions, settings, declared commands and instruction files
  in full, regardless of automated results.
- Two-person control (requester ≠ reviewer, reviewer ≠ installer) is recommended and visible in the registry
  history, but not enforced by the tool.
