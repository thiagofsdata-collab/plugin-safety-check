# Dynamic Analysis (Phase 5): Requirements and Manual Procedure

**Status: not automated.** The auditor performs static analysis only. This document defines when dynamic analysis
is required, the environment it must run in, and a manual procedure. No auditor command executes plugin code.

## When it is required

- Hooks or local MCP servers run code whose behaviour cannot be fully established by reading it.
- Obfuscated, minified or generated code (`OBF-*` findings), or binaries that are actually used.
- Network communication with unclear payloads (`NET-*`, `CORR-001`).
- Install-time scripts (`DEP-001`, `DEP-005`, `DEP-006`) that will run during installation.
- A security exception is being considered for a CRITICAL finding.

## Environment requirements

A container alone is **not** an acceptable boundary for potentially malicious code: containers share the host kernel,
and misconfiguration (mounted sockets, host networking, credentials in env) is common.

| Requirement | Specification |
|---|---|
| Isolation | Disposable VM (cloud VM in an isolated project/account, or local hypervisor VM) or equivalent microVM. Destroyed after each test |
| Credentials | None from the corporate environment. Synthetic tokens only (canary tokens recommended, so any use is detected) |
| Data | Synthetic repositories and documents only. No production data, no shared drives, no corporate VPN |
| Identity | No SSO session, no corporate browser profile, no cloud metadata credentials (block 169.254.169.254) |
| Network | Deny by default. Explicit allowlist only for what the test requires (e.g. package registry via a logging proxy). All DNS and HTTP(S) logged |
| Monitoring | Process tree and command lines (e.g. auditd/eBPF on Linux, Sysmon on Windows); filesystem changes (snapshot diff before/after); network flows and DNS queries |
| Claude Code | A dedicated test account/API key with spending limits, not tied to corporate data |
| Disposal | Snapshot evidence (logs, diffs) out of the VM, then destroy the VM. Never reuse it |

## Manual procedure

1. **Prepare** a fresh VM from a known-good image. Install Claude Code, git, Python/Node as needed, and monitoring
   agents. Take a baseline filesystem snapshot or hash listing.
2. **Seed** synthetic data: a fake repository, a fake `.env`, fake `~/.aws/credentials`, `~/.databrickscfg` and
   `GITHUB_TOKEN` values (canary tokens).
3. **Fetch** the plugin at the approved candidate SHA (`git checkout --detach <sha>` and verify `git rev-parse HEAD`).
4. **Install** the plugin into Claude Code inside the VM, exactly as it would be installed in production.
5. **Exercise** it: trigger every hook event it registers (SessionStart, PreToolUse/PostToolUse with matching tools,
   UserPromptSubmit, Stop), invoke each command and skill, and start each MCP server and call its tools. Run for at
   least the duration of a normal working session. Advance the clock if time-based behaviour is suspected.
6. **Observe and record:** processes spawned, files read (especially the seeded credential files), files written
   outside the workspace, network destinations, and payload sizes and content where TLS interception is in place.
7. **Compare** with the static report: does observed behaviour match the declared functionality and the static
   network/capability inventory? Unexpected destinations or credential-file reads mean rejection.
8. **Export evidence** (logs, process tree, filesystem diff, network capture summary) and store it with the review,
   e.g. `reviews/<plugin>/<sha12>-dynamic/` with your own hash list. Destroy the VM.
9. **Reference** the dynamic analysis in the `decide` justification.

## Options for future automation (evaluated, not implemented)

| Option | Pros | Cons |
|---|---|---|
| Ephemeral cloud VM per run (IaC + deny-all security group + logging proxy) | Strong isolation, realistic | Cost, setup, needs cloud account separate from production |
| Firecracker/gVisor-style microVM on a dedicated host | Fast, disposable | Operational complexity. gVisor is a syscall sandbox, not a VM |
| Hosted malware sandboxes | Mature monitoring | Uploads plugin contents to a third party (conflicts with policy for private plugins) |
| Docker only | Simple | Not an adequate security boundary for untrusted code (rejected) |

Any automation must keep these invariants: no corporate credentials or data, deny-by-default network, disposable
environment, and results that inform, never replace, the human decision.
