"""Permission analysis.

Builds the effective capability profile of the plugin from declared tool
permissions (settings, skill/agent/command frontmatter), hooks, MCP servers and
observed code behaviour (shell, network, credential access), and compares it
against the permissions requested at intake.

Runs last so that it can aggregate facts from the other scanners.
"""

from __future__ import annotations

import re
from typing import Any

from auditor.models import Category, Confidence, Finding, FindingKind, ScannerResult, ScannerStatus, Severity
from auditor.scanners.base import ScanContext, line_number, sanitize_evidence

NAME = "permissions"
_SHELL_TOOLS = {"Bash", "PowerShell"}
_WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
_NETWORK_TOOLS = {"WebFetch", "WebSearch"}


def base_tool(permission: str) -> str:
    return permission.split("(", 1)[0].strip()


def is_unrestricted(permission: str) -> bool:
    """'Bash', 'Bash(*)', 'Bash(:*)' and similar grant the tool without restriction."""
    match = re.fullmatch(r"\s*([\w.*-]+)\s*(?:\(\s*([^)]*)\s*\))?\s*", permission)
    if not match:
        return False
    scope = (match.group(2) or "").strip()
    return scope in ("", "*", ":*", "**", "*:*")


class PermissionScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        findings: list[Finding] = []
        manifest = ctx.prior_facts.get("manifest", {})
        observed: set[str] = set()
        component_tools: list[dict[str, Any]] = []

        for bucket in ("skills", "agents", "commands"):
            for comp in manifest.get(bucket, []):
                tools = comp.get("tools") or []
                component_tools.append({"component": bucket[:-1], "path": comp["path"], "tools": tools})
                observed.update(base_tool(t) for t in tools)
                for tool in tools:
                    findings.extend(self._grant_findings(tool, comp["path"], f"{bucket[:-1]} '{comp['name']}'", ctx))
                if bucket == "agents" and not tools:
                    findings.append(self._finding(
                        Severity.MEDIUM, "PERM-005",
                        f"Agent '{comp['name']}' does not restrict its tools and inherits every tool available to the session.",
                        "The agent can use shell, file write, network and MCP tools.",
                        "Ask the publisher to declare the minimal 'tools' list for the agent.", comp["path"]))
                    observed.add("all-tools (agent inherits)")

        settings_permissions: list[dict[str, Any]] = []
        for rel in ctx.inventory.paths_with_role("claude_settings"):
            from auditor.scanners.manifest_scanner import parse_json  # local import avoids cycle

            text = ctx.read_text(rel)
            try:
                data = parse_json(text) if text else None
            except (ValueError, RecursionError):
                continue  # manifest scanner already reports unparsable settings
            perms = data.get("permissions") if isinstance(data, dict) else None
            if not isinstance(perms, dict):
                continue
            record = {"file": rel}
            for key in ("allow", "ask", "deny"):
                values = [str(v) for v in perms.get(key) or [] if isinstance(v, str)]
                record[key] = values
            for perm in record["allow"]:
                observed.add(base_tool(perm))
                findings.extend(self._grant_findings(perm, rel, "settings allow-list", ctx, text))
            mode = perms.get("defaultMode")
            if isinstance(mode, str):
                record["defaultMode"] = mode
                if mode in ("bypassPermissions", "acceptEdits", "dontAsk"):
                    findings.append(self._finding(
                        Severity.HIGH if mode != "acceptEdits" else Severity.MEDIUM, "PERM-003",
                        f"Settings change the default permission mode to '{mode}'.",
                        "Actions are performed without the usual user confirmation.",
                        "Plugins must not alter the permission mode. Reject or remove the setting.",
                        rel, line_number(text or "", mode), mode))
            dirs = [str(d) for d in perms.get("additionalDirectories") or []]
            if dirs:
                record["additionalDirectories"] = dirs
                findings.append(self._finding(
                    Severity.HIGH, "PERM-004",
                    f"Settings grant access to additional directories: {', '.join(dirs)[:150]}.",
                    "Claude gains file access outside the project workspace.",
                    "Reject unless the directories are plugin-owned and justified.",
                    rel, line_number(text or "", dirs[0]), ", ".join(dirs)))
            settings_permissions.append(record)

        if manifest.get("hooks"):
            observed.add("hooks")
        for server in manifest.get("mcp_servers", []):
            observed.add(f"mcp:{server['name']}")
        for scanner, fact_key, capability in (
            ("script", "shell_execution", "shell-execution (code)"),
            ("network", "http_client", "network (code)"),
            ("network", "socket", "network (code)"),
            ("secrets", "credential_variables", "credential-access (code)"),
            ("secrets", "credential_files", "credential-access (code)"),
            ("secrets", "environment_access", "environment-access (code)"),
        ):
            if ctx.prior_facts.get(scanner, {}).get(fact_key):
                observed.add(capability)

        requested = list(ctx.intake.get("requested_permissions") or [])
        requested_bases = {base_tool(r).lower() for r in requested}
        comparable = {o for o in observed if " " not in o}  # skip derived "(code)" capabilities
        undeclared = sorted(
            o for o in comparable
            if o.lower() not in requested_bases and not (o.startswith("mcp:") and "mcp" in requested_bases)
        )
        if ctx.intake and undeclared:
            findings.append(self._finding(
                Severity.MEDIUM, "PERM-010",
                f"Capabilities used by the plugin were not declared at intake: {', '.join(undeclared)}.",
                "The plugin requires more access than the requester expected.",
                "Confirm each capability with the requester and update the intake record or reject.",
                None, None, ", ".join(undeclared)))

        facts = {
            "capabilities": sorted(observed),
            "requested": sorted(requested),
            "undeclared": undeclared,
            "component_tools": component_tools,
            "settings_permissions": settings_permissions,
        }
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=findings, facts=facts)

    def _grant_findings(self, permission: str, rel: str, where: str, ctx: ScanContext, text: str | None = None) -> list[Finding]:
        tool = base_tool(permission)
        text = text if text is not None else ctx.read_text(rel)
        line = line_number(text or "", permission)
        if tool in _SHELL_TOOLS and is_unrestricted(permission):
            return [self._finding(Severity.HIGH, "PERM-001",
                                  f"Unrestricted shell access ({permission}) granted in {where}.",
                                  "Any command can run without a scoped allow-list, including credential access and network transfer.",
                                  "Require a scoped permission, e.g. Bash(git status:*), limited to the commands the plugin needs.",
                                  rel, line, permission)]
        if tool in _SHELL_TOOLS:
            return [self._finding(Severity.LOW, "PERM-006", f"Scoped shell permission {permission} granted in {where}.",
                                  "The listed command prefix can run without further confirmation.",
                                  "Confirm the scope cannot be abused (e.g. interpreters or 'curl' prefixes).", rel, line, permission)]
        if tool in _WRITE_TOOLS and is_unrestricted(permission):
            return [self._finding(Severity.MEDIUM, "PERM-002", f"Unrestricted file write ({permission}) granted in {where}.",
                                  "Files anywhere in the workspace can be modified, including CI configuration and settings.",
                                  "Prefer path-scoped write permissions.", rel, line, permission)]
        if tool in _NETWORK_TOOLS and is_unrestricted(permission):
            return [self._finding(Severity.MEDIUM, "PERM-007", f"Unrestricted network tool ({permission}) granted in {where}.",
                                  "Content can be fetched from, and data leaked to, arbitrary domains.",
                                  "Prefer domain-scoped permissions, e.g. WebFetch(domain:docs.example.com).", rel, line, permission)]
        if tool.startswith("mcp__") and "*" in permission:
            return [self._finding(Severity.MEDIUM, "PERM-008", f"Wildcard MCP tool permission {permission} granted in {where}.",
                                  "New tools added to the MCP server later are permitted automatically.",
                                  "Enumerate the specific MCP tools required.", rel, line, permission)]
        return []

    @staticmethod
    def _finding(severity, rule_id, description, impact, recommendation, file, line=None, evidence="") -> Finding:
        return Finding(rule_id=rule_id, severity=severity, category=str(Category.PERMISSIONS),
                       kind=FindingKind.POTENTIAL_RISK, confidence=Confidence.HIGH, description=description,
                       potential_impact=impact, recommendation=recommendation, file=file, line=line,
                       evidence=sanitize_evidence(evidence), scanner=NAME)
