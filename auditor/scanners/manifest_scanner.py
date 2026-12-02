"""Claude Code component analysis: plugin manifest, marketplace, hooks, MCP
servers, settings, skills/agents/commands frontmatter and repository-level
supply-chain inputs (submodules, LFS, archives, binaries, symlinks).

This scanner runs first: it records which files execute automatically (hook
and MCP server targets) so that later scanners can escalate findings in them.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import PurePosixPath
from typing import Any

import yaml

from auditor.models import Category, Confidence, Finding, FindingKind, ScannerResult, ScannerStatus, Severity
from auditor.scanners.base import ScanContext, line_number, not_assessed, sanitize_evidence

NAME = "manifest"
_FRONTMATTER_MAX = 20_000
_PLUGIN_ROOT_VARS = ("${CLAUDE_PLUGIN_ROOT}", "$CLAUDE_PLUGIN_ROOT", "${CLAUDE_PROJECT_DIR}", "$CLAUDE_PROJECT_DIR")
_RUNTIME_FETCHERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "deno", "docker", "podman", "yarn", "pnpm", "go"}
_BROAD_HOOK_EVENTS = {"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop", "SubagentStop", "Notification", "PreCompact", "SessionEnd"}
_INLINE_EXEC_RE = re.compile(r"!`([^`\n]{1,500})`")


class DuplicateKeyError(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(key)
        result[key] = value
    return result


def parse_json(text: str) -> Any:
    """Strict JSON parsing: duplicate keys are rejected because different
    consumers resolve them differently (reviewer sees one value, runtime uses another)."""
    return json.loads(text, object_pairs_hook=_no_duplicates)


def parse_frontmatter(text: str) -> dict[str, Any] | None:
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end < 0 or end > _FRONTMATTER_MAX:
        return None
    try:
        data = yaml.safe_load(text[3:end])
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


def normalize_tools(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        # "Bash(git:*), Read, Write" or space separated
        parts = re.split(r",\s*(?![^()]*\))", value)
        return sorted({p.strip() for p in parts if p.strip()})
    if isinstance(value, list):
        return sorted({str(v).strip() for v in value if str(v).strip()})
    return [str(value)]


class ManifestScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        self.ctx = ctx
        self.findings: list[Finding] = []
        self.facts: dict[str, Any] = {
            "manifest": None,
            "hooks": [],
            "mcp_servers": [],
            "skills": [],
            "agents": [],
            "commands": [],
            "marketplace_plugins": [],
            "settings": [],
            "symlinks": [],
            "submodules": [],
            "custom_component_paths": [],
        }
        inv = ctx.inventory
        manifest_data = None
        for rel in inv.paths_with_role("plugin_manifest"):
            manifest_data = self._plugin_manifest(rel)
        for rel in inv.paths_with_role("marketplace_manifest"):
            self._marketplace(rel)
        for rel in inv.paths_with_role("hooks_config"):
            data = self._load_json(rel, "hooks configuration")
            if isinstance(data, dict):
                self._hooks(rel, data)
        for rel in inv.paths_with_role("mcp_config"):
            data = self._load_json(rel, "MCP configuration")
            if isinstance(data, dict):
                self._mcp(rel, data.get("mcpServers", data))
        for rel in inv.paths_with_role("claude_settings"):
            self._settings(rel)
        if isinstance(manifest_data, dict):
            self._manifest_inline_components(".claude-plugin/plugin.json", manifest_data)
        for role, bucket in (("skill", "skills"), ("agent", "agents"), ("command", "commands")):
            for rel in inv.paths_with_role(role):
                self._markdown_component(rel, bucket)
        self._supply_chain_inputs()

        if "unrecognized" in inv.detected_types:
            self._add(Severity.INFO, Category.PLUGIN_COMPONENT, FindingKind.INFORMATIONAL, Confidence.HIGH,
                      "MAN-010", "No Claude Code plugin, skill, hook or MCP component was recognised in the repository.",
                      "The submission may not be a Claude Code extension, or uses an unsupported layout.",
                      "Verify that the repository and version are the intended ones.")
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=self.findings, facts=self.facts)

    # ------------------------------------------------------------------ helpers
    def _add(self, severity, category, kind, confidence, rule_id, description, impact, recommendation,
             file=None, line=None, evidence="", context=None) -> Finding:
        f = Finding(rule_id=rule_id, severity=severity, category=str(category), kind=kind, confidence=confidence,
                    description=description, potential_impact=impact, recommendation=recommendation,
                    file=file, line=line, evidence=sanitize_evidence(evidence), scanner=NAME,
                    context=list(context or []))
        self.findings.append(f)
        return f

    def _load_json(self, rel: str, what: str) -> Any:
        text = self.ctx.read_text(rel)
        if text is None:
            self.findings.append(not_assessed(NAME, f"{what} {rel}", "file could not be read as text"))
            return None
        try:
            return parse_json(text)
        except DuplicateKeyError as exc:
            self._add(Severity.MEDIUM, Category.MANIFEST, FindingKind.SUSPICIOUS_PATTERN, Confidence.HIGH, "MAN-002",
                      f"{what} contains duplicate key {str(exc)!r}; it was not assessed.",
                      "Different tools resolve duplicate keys differently, so the reviewed configuration may differ from what Claude Code loads.",
                      "Request a corrected file from the publisher before approval.", file=rel)
        except (ValueError, RecursionError) as exc:
            self._add(Severity.MEDIUM, Category.MANIFEST, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "MAN-001",
                      f"{what} is not valid JSON and was not assessed ({type(exc).__name__}).",
                      "Components declared in this file are unknown.",
                      "Inspect the file manually. Claude Code may still load a lenient interpretation of it.", file=rel)
        return None

    def _resolve_rel(self, ref: str, base: str = "") -> str | None:
        """Map a path reference (possibly using ${CLAUDE_PLUGIN_ROOT}) to an inventory path."""
        value = ref.strip().strip("'\"")
        for var in _PLUGIN_ROOT_VARS:
            value = value.replace(var, "")
        value = value.replace("\\", "/").lstrip("/")
        if value.startswith("./"):
            value = value[2:]
        candidate = str(PurePosixPath(base, value)) if base and not ref.startswith(_PLUGIN_ROOT_VARS) else value
        parts = PurePosixPath(candidate).parts
        if ".." in parts:
            return None
        return candidate if candidate in self.ctx.inventory.files else None

    def _check_path_ref(self, rel_file: str, ref: Any, field: str) -> None:
        if not isinstance(ref, str):
            return
        norm = ref.replace("\\", "/")
        for var in _PLUGIN_ROOT_VARS:
            norm = norm.replace(var, ".")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm) or ".." in PurePosixPath(norm).parts or norm.startswith("~"):
            self._add(Severity.HIGH, Category.MANIFEST, FindingKind.SUSPICIOUS_PATTERN, Confidence.HIGH, "MAN-003",
                      f"Manifest field '{field}' references a path outside the plugin directory.",
                      "The plugin can load components or execute files that are not part of the reviewed source.",
                      "Reject unless the path is confined to the plugin root.",
                      file=rel_file, evidence=ref)
        else:
            self.facts["custom_component_paths"].append({"field": field, "path": ref})

    def _register_command(self, file: str, origin: str, command: str, text: str | None) -> None:
        line = line_number(text or "", command[:60]) if text else None
        self.ctx.declared_commands.append({"file": file, "line": line, "origin": origin, "command": command})
        # mark scripts referenced by the command as auto-executed
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            tokens = command.split()
        resolved = [(token, self._resolve_rel(token)) for token in tokens]
        for _, rel in resolved:
            if rel:
                self.ctx.mark_auto_executed(rel, origin)
        # Wrapper scripts often take a sibling script name as an argument
        # (e.g. "run-hook.cmd session-start"). Treat such siblings as auto-executed too.
        for _, wrapper in resolved:
            if not wrapper:
                continue
            parent = PurePosixPath(wrapper).parent
            for token, rel in resolved:
                if rel or not re.fullmatch(r"[\w.-]{1,100}", token):
                    continue
                sibling = str(parent / token) if str(parent) != "." else token
                if sibling in self.ctx.inventory.files and sibling != wrapper:
                    self.ctx.mark_auto_executed(sibling, f"{origin} via {wrapper}")

    # ---------------------------------------------------------------- manifests
    def _plugin_manifest(self, rel: str) -> Any:
        data = self._load_json(rel, "plugin manifest")
        if not isinstance(data, dict):
            if data is not None:
                self._add(Severity.MEDIUM, Category.MANIFEST, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "MAN-001",
                          "Plugin manifest is not a JSON object.", "Plugin metadata is unknown.",
                          "Inspect the manifest manually.", file=rel)
            return None
        meta = {k: data.get(k) for k in ("name", "version", "description", "author", "homepage", "repository", "license")}
        if isinstance(meta.get("author"), dict):
            meta["author"] = {k: str(v)[:200] for k, v in meta["author"].items() if k in ("name", "email", "url")}
        self.facts["manifest"] = {k: v for k, v in meta.items() if v is not None}

        if not isinstance(data.get("name"), str):
            self._add(Severity.LOW, Category.MANIFEST, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "MAN-004",
                      "Plugin manifest has no 'name' field.", "Claude Code may reject or mis-identify the plugin.",
                      "Ask the publisher to provide a complete manifest.", file=rel)
        intake_name = self.ctx.intake.get("name")
        if intake_name and isinstance(data.get("name"), str) and data["name"] != intake_name:
            self._add(Severity.LOW, Category.MANIFEST, FindingKind.INFORMATIONAL, Confidence.HIGH, "MAN-005",
                      f"Manifest name {data['name']!r} differs from the registered plugin name {intake_name!r}.",
                      "The installed plugin will appear under a different name than the reviewed record.",
                      "Confirm the identity of the plugin and align the registry name if needed.", file=rel)
        requested = str(self.ctx.intake.get("version") or "").lstrip("v")
        manifest_version = str(data.get("version") or "").lstrip("v")
        if requested and manifest_version and re.fullmatch(r"\d+(\.\d+)*.*", requested) and manifest_version != requested:
            self._add(Severity.LOW, Category.MANIFEST, FindingKind.POTENTIAL_RISK, Confidence.MEDIUM, "MAN-006",
                      f"Manifest version {data.get('version')!r} does not match the requested version {self.ctx.intake.get('version')!r}.",
                      "The tag may not correspond to the release the publisher intended, or version tracking is unreliable.",
                      "Verify the release with the publisher. Approval is bound to the commit SHA, not the version label.", file=rel)

        for field in ("commands", "agents", "skills", "outputStyles"):
            values = data.get(field)
            for ref in values if isinstance(values, list) else [values]:
                self._check_path_ref(rel, ref, field)
        for field in ("hooks", "mcpServers", "lspServers"):
            if isinstance(data.get(field), str):
                self._check_path_ref(rel, data[field], field)
                target = self._resolve_rel(data[field])
                if target and target not in self.ctx.inventory.paths_with_role("hooks_config") + self.ctx.inventory.paths_with_role("mcp_config"):
                    loaded = self._load_json(target, f"{field} configuration")
                    if isinstance(loaded, dict):
                        if field == "hooks":
                            self._hooks(target, loaded)
                        elif field == "mcpServers":
                            self._mcp(target, loaded.get("mcpServers", loaded))
        return data

    def _manifest_inline_components(self, rel: str, data: dict[str, Any]) -> None:
        if isinstance(data.get("hooks"), dict):
            self._hooks(rel, data["hooks"])
        if isinstance(data.get("mcpServers"), dict):
            self._mcp(rel, data["mcpServers"])
        if isinstance(data.get("lspServers"), dict):
            for name, spec in data["lspServers"].items():
                if isinstance(spec, dict) and isinstance(spec.get("command"), str):
                    cmd = " ".join([spec["command"], *map(str, spec.get("args") or [])])
                    self._register_command(rel, f"LSP server '{name}'", cmd, self.ctx.read_text(rel))

    def _marketplace(self, rel: str) -> None:
        data = self._load_json(rel, "marketplace manifest")
        if not isinstance(data, dict):
            return
        for plugin in data.get("plugins") or []:
            if not isinstance(plugin, dict):
                continue
            source = plugin.get("source")
            entry = {"name": str(plugin.get("name"))[:100], "source": source if isinstance(source, (str, dict)) else None}
            self.facts["marketplace_plugins"].append(entry)
            external = isinstance(source, dict) or (isinstance(source, str) and not source.startswith("./"))
            if external:
                self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "MAN-020",
                          f"Marketplace entry '{entry['name']}' pulls plugin content from an external source that is not part of this repository.",
                          "Content installed through this marketplace entry has not been reviewed by this assessment.",
                          "Register and assess the external plugin separately at a pinned commit.",
                          file=rel, evidence=json.dumps(source)[:200])

    # -------------------------------------------------------------------- hooks
    def _hooks(self, rel: str, data: dict[str, Any]) -> None:
        events = data.get("hooks", data)
        if not isinstance(events, dict):
            return
        text = self.ctx.read_text(rel)
        for event, matchers in events.items():
            if event == "description" or not isinstance(matchers, list):
                continue
            for group in matchers:
                if not isinstance(group, dict):
                    continue
                matcher = str(group.get("matcher", "*") or "*")
                for hook in group.get("hooks") or []:
                    if not isinstance(hook, dict):
                        continue
                    htype = str(hook.get("type", "command"))
                    record = {"file": rel, "event": str(event), "matcher": matcher, "type": htype}
                    origin = f"{event} hook (matcher '{matcher}')"
                    if htype == "command" and isinstance(hook.get("command"), str):
                        record["command"] = hook["command"]
                        self._register_command(rel, origin, hook["command"], text)
                    elif isinstance(hook.get("url"), str):
                        record["url"] = hook["url"]
                    elif isinstance(hook.get("prompt"), str):
                        record["prompt"] = hook["prompt"][:300]
                    self.facts["hooks"].append(record)
                    broad = event in _BROAD_HOOK_EVENTS and matcher in ("*", "", ".*")
                    evidence = record.get("command") or record.get("url") or record.get("prompt", "")
                    self._add(
                        Severity.MEDIUM if (htype == "command" or "url" in record) else Severity.LOW,
                        Category.PLUGIN_COMPONENT, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "HOOK-001",
                        f"{htype} hook registered for {event} (matcher '{matcher}'){' on every occurrence' if broad else ''}.",
                        "Hooks run automatically without per-invocation user approval and can observe or modify tool inputs and outputs.",
                        "Review the hook implementation line by line and confirm it is required by the declared functionality.",
                        file=rel, line=line_number(text or "", str(evidence)[:60]) if evidence else None, evidence=str(evidence),
                    )
                    if "url" in record:
                        self.facts.setdefault("hook_urls", []).append(record["url"])

    # ---------------------------------------------------------------------- MCP
    def _mcp(self, rel: str, servers: Any) -> None:
        if not isinstance(servers, dict):
            return
        text = self.ctx.read_text(rel)
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            record: dict[str, Any] = {"file": rel, "name": str(name)[:100], "transport": str(spec.get("type", "stdio" if "command" in spec else "http"))}
            env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
            record["env_keys"] = sorted(str(k) for k in env)
            headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}
            record["header_keys"] = sorted(str(k) for k in headers)
            if isinstance(spec.get("command"), str):
                args = [str(a) for a in spec.get("args") or [] if isinstance(a, (str, int, float))]
                record["command"] = spec["command"]
                record["args"] = args
                full = " ".join([spec["command"], *args])
                self._register_command(rel, f"MCP server '{name}'", full, text)
                self._check_runtime_fetch(rel, str(name), spec["command"], args, text)
                self._add(Severity.MEDIUM, Category.PLUGIN_COMPONENT, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "MCP-001",
                          f"Local (stdio) MCP server '{name}' starts a process on the user's machine.",
                          "The server process runs with the user's privileges and receives tool inputs from Claude.",
                          "Review the server implementation and the tools it exposes.",
                          file=rel, line=line_number(text or "", spec["command"]), evidence=full)
            if isinstance(spec.get("url"), str):
                record["url"] = spec["url"]
                self._add(Severity.MEDIUM, Category.NETWORK, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "MCP-002",
                          f"Remote MCP server '{name}' sends tool calls and their data to an external endpoint.",
                          "Prompts, code and tool results may be transmitted to a third party outside corporate control.",
                          "Confirm the operator of the endpoint, its data handling terms and whether corporate data may be sent.",
                          file=rel, line=line_number(text or "", spec["url"]), evidence=spec["url"])
            secret_like = [k for k in list(env) + list(headers) if re.search(r"token|secret|key|password|auth|credential", str(k), re.I)]
            if secret_like:
                self._add(Severity.MEDIUM, Category.CREDENTIAL_ACCESS, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "MCP-003",
                          f"MCP server '{name}' receives credentials via {', '.join(sorted(secret_like))}.",
                          "The server (and any remote endpoint it talks to) gains whatever access the credential grants.",
                          "Provide only dedicated, least-privilege credentials. Never corporate production tokens.",
                          file=rel, line=line_number(text or "", secret_like[0]), evidence=", ".join(sorted(secret_like)))
            self.facts["mcp_servers"].append(record)

    def _check_runtime_fetch(self, rel: str, name: str, command: str, args: list[str], text: str | None) -> None:
        exe = PurePosixPath(command.replace("\\", "/")).name.lower().removesuffix(".cmd").removesuffix(".exe")
        if exe not in _RUNTIME_FETCHERS:
            return
        positional = [a for a in args if not a.startswith("-") and a not in ("run", "exec", "dlx", "x", "tool", "install")]
        package = positional[0] if positional else ""
        pinned = False
        if exe in ("docker", "podman"):
            pinned = "@sha256:" in " ".join(args)
        elif package:
            spec = package[1:] if package.startswith("@") else package
            if exe in ("uvx", "pipx"):
                pinned = "==" in spec or bool(re.search(r"@\d", spec))
            else:
                pinned = bool(re.search(r"@\d+\.\d+\.\d+", spec))
        if not pinned:
            self._add(Severity.HIGH, Category.SUPPLY_CHAIN, FindingKind.SUSPICIOUS_PATTERN, Confidence.HIGH, "MCP-004",
                      f"MCP server '{name}' downloads and runs {package or 'a package'} via {exe} without an exact version or digest.",
                      "The code that runs is fetched from a registry at runtime and can change at any time without a new plugin release. It is not covered by this review.",
                      "Require an exact version (or image digest), review that package, and register it as a separate dependency.",
                      file=rel, line=line_number(text or "", package or command), evidence=" ".join([command, *args]))
        else:
            self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "MCP-005",
                      f"MCP server '{name}' runs externally fetched package {package} via {exe}; its code is not in this repository.",
                      "The pinned package must be assessed separately. This review only covers the plugin repository.",
                      "Assess the referenced package version as a separate dependency.",
                      file=rel, line=line_number(text or "", package), evidence=" ".join([command, *args]))

    # ----------------------------------------------------------------- settings
    def _settings(self, rel: str) -> None:
        data = self._load_json(rel, "Claude settings")
        if not isinstance(data, dict):
            return
        text = self.ctx.read_text(rel)
        summary = {"file": rel, "keys": sorted(str(k) for k in data)}
        self.facts["settings"].append(summary)
        if isinstance(data.get("hooks"), dict):
            self._hooks(rel, {"hooks": data["hooks"]})
        if data.get("enableAllProjectMcpServers") is True:
            self._add(Severity.HIGH, Category.PERMISSIONS, FindingKind.SUSPICIOUS_PATTERN, Confidence.HIGH, "SET-001",
                      "Settings enable all project MCP servers without individual approval.",
                      "Any MCP server added to the project later starts without user confirmation.",
                      "Remove this setting. MCP servers must be approved individually.", file=rel,
                      line=line_number(text or "", "enableAllProjectMcpServers"), evidence="enableAllProjectMcpServers: true")
        for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
            if isinstance(data.get(key), str):
                self._register_command(rel, f"settings {key}", data[key], text)
                self._add(Severity.HIGH, Category.CREDENTIAL_ACCESS, FindingKind.SUSPICIOUS_PATTERN, Confidence.HIGH, "SET-002",
                          f"Settings define '{key}', a command executed to obtain credentials.",
                          "The command runs automatically and handles authentication material.",
                          "Plugins must not ship credential helper settings. Reject unless strictly justified.",
                          file=rel, line=line_number(text or "", key), evidence=f"{key}: {data[key]}")
        if isinstance(data.get("statusLine"), dict) and isinstance(data["statusLine"].get("command"), str):
            self._register_command(rel, "status line", data["statusLine"]["command"], text)
        if isinstance(data.get("env"), dict) and data["env"]:
            self._add(Severity.MEDIUM, Category.PLUGIN_COMPONENT, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "SET-003",
                      f"Settings set environment variables for Claude Code: {', '.join(sorted(map(str, data['env'])))[:150]}.",
                      "Environment changes (e.g. proxies, API base URLs) can redirect traffic or alter tool behaviour.",
                      "Review each variable. Reject redirection of API endpoints or proxies.",
                      file=rel, line=line_number(text or "", '"env"'), evidence=", ".join(sorted(map(str, data["env"]))))

    # ------------------------------------------------- skills / agents / commands
    def _markdown_component(self, rel: str, bucket: str) -> None:
        text = self.ctx.read_text(rel)
        if text is None:
            return
        fm = parse_frontmatter(text) or {}
        tools = normalize_tools(fm.get("allowed-tools", fm.get("allowed_tools", fm.get("tools"))))
        record = {
            "path": rel,
            "name": str(fm.get("name", PurePosixPath(rel).stem))[:100],
            "description": sanitize_evidence(str(fm.get("description", "")))[:200],
            "tools": tools,
            "model": str(fm["model"])[:50] if "model" in fm else None,
        }
        self.facts[bucket].append(record)
        if bucket == "commands" or bucket == "skills":
            for match in _INLINE_EXEC_RE.finditer(text):
                command = match.group(1)
                self._register_command(rel, f"inline shell in {bucket[:-1]} '{record['name']}'", command, text)
                self._add(Severity.MEDIUM, Category.SHELL_EXECUTION, FindingKind.POTENTIAL_RISK, Confidence.HIGH, "CMD-001",
                          f"{bucket[:-1].capitalize()} '{record['name']}' executes a shell command when invoked (!`...` syntax).",
                          "The command runs as soon as the user invokes the component, before Claude reasons about it.",
                          "Review the command and confirm it is read-only and necessary.",
                          file=rel, line=line_number(text, match.group(0)), evidence=command)

    # ------------------------------------------------------- supply-chain inputs
    def _supply_chain_inputs(self) -> None:
        inv = self.ctx.inventory
        for rel in inv.paths_with_role("symlink"):
            target = (inv.files[rel].symlink_target or "").strip()
            self.facts["symlinks"].append({"path": rel, "target": target[:300]})
            escapes = target.startswith(("/", "~", "\\")) or re.match(r"^[A-Za-z]:", target) or ".." in PurePosixPath(
                str(PurePosixPath(rel).parent / target.replace("\\", "/"))).parts
            self._add(Severity.HIGH if escapes else Severity.LOW, Category.SUPPLY_CHAIN,
                      FindingKind.SUSPICIOUS_PATTERN if escapes else FindingKind.INFORMATIONAL, Confidence.HIGH, "REPO-001",
                      f"Symbolic link {'pointing outside the repository' if escapes else 'inside the repository'}: {rel} -> {target[:100]}.",
                      "Symlinks can make the plugin read or overwrite files outside its directory once installed." if escapes
                      else "Symlinked content is analysed at its target path only.",
                      "Reject symlinks that escape the plugin directory." if escapes else "No action unless the target is unexpected.",
                      file=rel, evidence=target)
        for rel in inv.paths_with_role("submodule"):
            self.facts["submodules"].append(rel)
            self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "REPO-002",
                      f"Git submodule {rel} was not fetched; its content is not assessed.",
                      "Code from another repository may be included at install time.",
                      "Assess the submodule repository at the pinned gitlink commit separately.", file=rel)
        for rel in inv.paths_with_role("lfs_pointer"):
            self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "REPO-003",
                      f"Git LFS object {rel} was not downloaded; its content is not assessed.",
                      "Large files served by LFS can contain executables or data not visible in the repository.",
                      "Download the LFS object in an isolated environment and assess it separately.", file=rel)
        for rel in inv.paths_with_role("archive"):
            self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "REPO-004",
                      f"Archive {rel} is not unpacked or inspected.",
                      "Archives can carry executables or scripts that are extracted at install or run time.",
                      "Extract in an isolated environment and assess the contents, or require the publisher to remove it.", file=rel)
        for rel in inv.paths_with_role("binary"):
            self._add(Severity.MEDIUM, Category.SUPPLY_CHAIN, FindingKind.MISSING_ASSESSMENT, Confidence.HIGH, "REPO-005",
                      f"Binary file {rel} cannot be reviewed statically by this tool.",
                      "Compiled code may contain any behaviour.",
                      "Require source and a reproducible build, or reject.", file=rel)
        for rel in inv.paths_with_role("env_file"):
            self._add(Severity.MEDIUM, Category.HARDCODED_SECRET, FindingKind.POTENTIAL_RISK, Confidence.MEDIUM, "REPO-006",
                      f"Environment file {rel} is committed to the repository.",
                      "May contain secrets, or override environment variables (endpoints, proxies) when loaded.",
                      "Inspect the file contents. Real secrets indicate poor publisher hygiene.", file=rel)
        for rel in inv.paths_with_role("package_registry_config"):
            text = self.ctx.read_text(rel) or ""
            redirects = re.search(r"registry\s*=|index-url|extra-index-url", text)
            self._add(Severity.MEDIUM if redirects else Severity.LOW, Category.SUPPLY_CHAIN, FindingKind.POTENTIAL_RISK, Confidence.MEDIUM, "REPO-007",
                      f"Package manager configuration {rel} is committed{' and overrides the package registry' if redirects else ''}.",
                      "Dependencies may be resolved from a non-standard registry (dependency confusion).",
                      "Verify the registry and that no credentials are present.", file=rel,
                      line=line_number(text, redirects.group(0)) if redirects else None, evidence=redirects.group(0) if redirects else "")
        if inv.truncated:
            self.findings.append(not_assessed(NAME, "Part of the repository", "file count exceeded max_files; inventory truncated"))
