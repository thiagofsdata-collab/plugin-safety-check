"""Network communication analysis: HTTP/socket usage, upload mechanisms,
telemetry, known exfiltration endpoints and an inventory of external
destinations referenced by executable content and model instructions."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from auditor.models import ScannerResult, ScannerStatus
from auditor.scanners.base import ScanContext, apply_rules

NAME = "network"
_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s'\"<>`)\]}]+", re.IGNORECASE)
_IGNORED_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "example.com", "example.org", "json-schema.org", "www.w3.org"}
_INSTRUCTION_ROLES = ("skill", "agent", "command", "hooks_config", "mcp_config", "claude_settings", "plugin_manifest")


def _host(url: str) -> str | None:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not host or host in _IGNORED_HOSTS or "${" in url[:12]:
        return None
    return host


class NetworkScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        facts: dict = {}
        findings = apply_rules(ctx, ctx.rules.for_scanner("network"), NAME, facts)

        destinations: dict[str, set[str]] = {}
        for rel, entry in ctx.inventory.files.items():
            relevant = entry.text_class in ("code", "config") or any(r in entry.roles for r in _INSTRUCTION_ROLES)
            if not relevant or "documentation" in entry.roles or "lockfile" in entry.roles:
                continue
            text = ctx.read_text(rel)
            if not text:
                continue
            for match in _URL_RE.finditer(text):
                host = _host(match.group(0))
                if host:
                    destinations.setdefault(host, set()).add(rel)
        manifest = ctx.prior_facts.get("manifest", {})
        for server in manifest.get("mcp_servers", []):
            if server.get("url") and (host := _host(server["url"])):
                destinations.setdefault(host, set()).add(server["file"])
        for hook in manifest.get("hooks", []):
            if hook.get("url") and (host := _host(hook["url"])):
                destinations.setdefault(host, set()).add(hook["file"])
        facts["network_destinations"] = {h: sorted(f) for h, f in sorted(destinations.items())}
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=findings, facts=facts)
