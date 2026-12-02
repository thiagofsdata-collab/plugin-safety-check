"""Update diff analysis between the last approved assessment and a candidate.

Compares file inventories (by SHA-256), extracted security facts (hooks, MCP
servers, permissions, dependencies, network destinations, install scripts)
and findings (by fingerprint). Changes are prioritised by security
sensitivity so that a documentation-only change is not treated like a new
credential-collection mechanism.
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Any

from auditor.models import Severity

# role -> change priority
_ROLE_PRIORITY: dict[str, Severity] = {
    "plugin_manifest": Severity.HIGH,
    "hooks_config": Severity.HIGH,
    "mcp_config": Severity.HIGH,
    "claude_settings": Severity.HIGH,
    "marketplace_manifest": Severity.HIGH,
    "lsp_config": Severity.HIGH,
    "install_script": Severity.HIGH,
    "symlink": Severity.HIGH,
    "submodule": Severity.HIGH,
    "submodule_declaration": Severity.HIGH,
    "binary": Severity.HIGH,
    "archive": Severity.HIGH,
    "script": Severity.MEDIUM,
    "executable": Severity.MEDIUM,
    "dependency_manifest": Severity.MEDIUM,
    "lockfile": Severity.MEDIUM,
    "skill": Severity.MEDIUM,
    "agent": Severity.MEDIUM,
    "command": Severity.MEDIUM,
    "output_style": Severity.MEDIUM,
    "ci_workflow": Severity.MEDIUM,
    "lfs_pointer": Severity.MEDIUM,
    "env_file": Severity.MEDIUM,
    "package_registry_config": Severity.MEDIUM,
    "gitattributes": Severity.MEDIUM,
    "skill_resource": Severity.LOW,
    "documentation": Severity.INFO,
}
_TEXT_DIFF_MAX_LINES = 120


def _priority(roles: list[str], auto_executed: bool) -> Severity:
    if auto_executed:
        return Severity.HIGH
    levels = [_ROLE_PRIORITY.get(r, Severity.LOW) for r in roles] or [Severity.LOW]
    return max(levels, key=lambda s: s.rank)


def _facts(assessment: dict[str, Any], scanner: str) -> dict[str, Any]:
    return assessment.get("facts", {}).get(scanner, {}) or {}


def _keyed(items: list[dict[str, Any]], key_fn) -> dict[str, dict[str, Any]]:
    return {key_fn(i): i for i in items}


def _compare_records(old: dict[str, dict], new: dict[str, dict]) -> dict[str, list]:
    def canon(d: dict) -> str:
        return json.dumps(d, sort_keys=True)

    return {
        "added": [new[k] for k in sorted(set(new) - set(old))],
        "removed": [old[k] for k in sorted(set(old) - set(new))],
        "changed": [{"before": old[k], "after": new[k]} for k in sorted(set(old) & set(new)) if canon(old[k]) != canon(new[k])],
    }


def analyze(old: dict[str, Any], new: dict[str, Any], old_root: Path | None = None, new_root: Path | None = None) -> dict[str, Any]:
    old_files = {f["path"]: f for f in old.get("inventory", {}).get("files", [])}
    new_files = {f["path"]: f for f in new.get("inventory", {}).get("files", [])}
    auto_new = set(_facts(new, "script").get("auto_executed_files", {}))
    auto_old = set(_facts(old, "script").get("auto_executed_files", {}))

    def entry(path: str, files: dict, auto: set) -> dict[str, Any]:
        f = files[path]
        prio = _priority(f.get("roles", []), path in auto)
        return {"path": path, "roles": f.get("roles", []), "priority": str(prio), "auto_executed": path in auto}

    added = [entry(p, new_files, auto_new) for p in sorted(set(new_files) - set(old_files))]
    removed = [entry(p, old_files, auto_old) for p in sorted(set(old_files) - set(new_files))]
    modified = [entry(p, new_files, auto_new) for p in sorted(set(old_files) & set(new_files))
                if old_files[p].get("sha256") != new_files[p].get("sha256") or old_files[p].get("mode") != new_files[p].get("mode")]
    for e in modified:
        if "plugin_manifest" in e["roles"] and _version_only_change(e["path"], old_root, new_root):
            e["priority"] = str(Severity.INFO)
            e["note"] = "only the 'version' field changed"
    for group in (added, removed, modified):
        group.sort(key=lambda e: (-Severity(e["priority"]).rank, e["path"]))

    dep_key = lambda d: f"{d['ecosystem']}:{d['name']}:{'direct' if d['direct'] else 'transitive'}"  # noqa: E731
    deps = _compare_records(
        _keyed(_facts(old, "dependency").get("dependencies", []), dep_key),
        _keyed(_facts(new, "dependency").get("dependencies", []), dep_key),
    )
    install = _compare_records(
        _keyed(_facts(old, "dependency").get("install_scripts", []), lambda s: f"{s['file']}:{s['script']}"),
        _keyed(_facts(new, "dependency").get("install_scripts", []), lambda s: f"{s['file']}:{s['script']}"),
    )
    hook_key = lambda h: f"{h['file']}|{h['event']}|{h['matcher']}|{h.get('command') or h.get('url') or h.get('prompt', '')}"  # noqa: E731
    hooks = _compare_records(
        _keyed(_facts(old, "manifest").get("hooks", []), hook_key),
        _keyed(_facts(new, "manifest").get("hooks", []), hook_key),
    )
    mcp = _compare_records(
        _keyed(_facts(old, "manifest").get("mcp_servers", []), lambda m: m["name"]),
        _keyed(_facts(new, "manifest").get("mcp_servers", []), lambda m: m["name"]),
    )
    old_caps = set(_facts(old, "permissions").get("capabilities", []))
    new_caps = set(_facts(new, "permissions").get("capabilities", []))
    old_net = set(_facts(old, "network").get("network_destinations", {}))
    new_net = set(_facts(new, "network").get("network_destinations", {}))
    old_scripts = set(_facts(old, "script").get("executable_scripts", []))
    new_scripts = sorted(set(_facts(new, "script").get("executable_scripts", [])) - old_scripts)

    old_fp = {f["fingerprint"]: f for f in old.get("findings", [])}
    new_fp = {f["fingerprint"]: f for f in new.get("findings", [])}
    new_findings = [new_fp[k] for k in new_fp if k not in old_fp]
    resolved = [old_fp[k] for k in old_fp if k not in new_fp]

    install_files = [e for e in added + modified if "install_script" in e["roles"]]
    result = {
        "from_commit": old.get("target", {}).get("commit"),
        "to_commit": new.get("target", {}).get("commit"),
        "from_version": old.get("target", {}).get("requested_version"),
        "to_version": new.get("target", {}).get("requested_version"),
        "files": {"added": added, "removed": removed, "modified": modified},
        "dependencies": deps,
        "install_scripts": install,
        "install_procedure_files_changed": [e["path"] for e in install_files],
        "hooks": hooks,
        "mcp_servers": mcp,
        "permissions": {"added": sorted(new_caps - old_caps), "removed": sorted(old_caps - new_caps)},
        "network_destinations": {"added": sorted(new_net - old_net), "removed": sorted(old_net - new_net)},
        "new_executable_scripts": new_scripts,
        "findings": {"new": new_findings, "resolved": resolved, "unchanged_count": len(set(old_fp) & set(new_fp))},
        "text_diffs": _text_diffs(modified + added, old_root, new_root),
    }
    result["change_assessment"] = assess_change(result)
    return result


def assess_change(diff: dict[str, Any]) -> dict[str, Any]:
    """Severity of the change itself, with the reasons that drive it."""
    reasons: list[tuple[Severity, str]] = []
    if diff["hooks"]["added"] or diff["hooks"]["changed"]:
        reasons.append((Severity.HIGH, f"hooks added/changed: {len(diff['hooks']['added'])} added, {len(diff['hooks']['changed'])} changed"))
    if diff["mcp_servers"]["added"] or diff["mcp_servers"]["changed"]:
        reasons.append((Severity.HIGH, "MCP server configuration added or changed"))
    if diff["permissions"]["added"]:
        reasons.append((Severity.HIGH, f"new capabilities: {', '.join(diff['permissions']['added'])}"))
    if diff["install_scripts"]["added"] or diff["install_scripts"]["changed"] or diff["install_procedure_files_changed"]:
        reasons.append((Severity.HIGH, "installation procedure changed"))
    if diff["network_destinations"]["added"]:
        reasons.append((Severity.MEDIUM, f"new network destinations: {', '.join(diff['network_destinations']['added'][:10])}"))
    if diff["dependencies"]["added"] or diff["dependencies"]["changed"]:
        reasons.append((Severity.MEDIUM, f"dependencies: {len(diff['dependencies']['added'])} added, {len(diff['dependencies']['changed'])} changed"))
    if diff["new_executable_scripts"]:
        reasons.append((Severity.MEDIUM, f"new executable scripts: {', '.join(diff['new_executable_scripts'][:10])}"))
    new_sev = [Severity(f["severity"]) for f in diff["findings"]["new"] if f["severity"] != "NOT_ASSESSED"]
    if new_sev:
        top = max(new_sev, key=lambda s: s.rank)
        reasons.append((top, f"{len(new_sev)} new finding(s), highest {top}"))
    changed_files = diff["files"]["added"] + diff["files"]["removed"] + diff["files"]["modified"]
    if changed_files:
        top_file = max((Severity(e["priority"]) for e in changed_files), key=lambda s: s.rank)
        reasons.append((top_file, f"{len(changed_files)} file(s) changed, most sensitive change priority {top_file}"))
    if not reasons:
        return {"severity": "NONE", "documentation_only": False, "reasons": ["no content changes detected"]}
    overall = max((r[0] for r in reasons), key=lambda s: s.rank)
    doc_only = bool(changed_files) and all(e["priority"] == "INFO" for e in changed_files) and len(reasons) == 1
    return {"severity": str(overall), "documentation_only": doc_only,
            "reasons": [f"[{s}] {msg}" for s, msg in sorted(reasons, key=lambda r: -r[0].rank)]}


def _version_only_change(path: str, old_root: Path | None, new_root: Path | None) -> bool:
    """True when a JSON manifest differs only in its top-level 'version' field."""
    if old_root is None or new_root is None:
        return False
    try:
        old = json.loads((old_root / path).read_text("utf-8"))
        new = json.loads((new_root / path).read_text("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    old.pop("version", None)
    new.pop("version", None)
    return old == new


def _text_diffs(entries: list[dict[str, Any]], old_root: Path | None, new_root: Path | None) -> dict[str, str]:
    """Unified diffs for security-sensitive (HIGH/MEDIUM priority) text files."""
    if new_root is None:
        return {}
    diffs: dict[str, str] = {}
    for e in entries:
        if e["priority"] not in ("HIGH", "MEDIUM") or "binary" in e["roles"] or "archive" in e["roles"]:
            continue
        new_path = new_root / e["path"]
        old_path = (old_root / e["path"]) if old_root else None
        try:
            if not new_path.is_file() or new_path.stat().st_size > 512_000:
                continue
            new_lines = new_path.read_text("utf-8", errors="replace").splitlines()
            old_lines = old_path.read_text("utf-8", errors="replace").splitlines() if old_path and old_path.is_file() else []
        except OSError:
            continue
        lines = list(difflib.unified_diff(old_lines, new_lines, f"a/{e['path']}", f"b/{e['path']}", lineterm="", n=2))
        if len(lines) > _TEXT_DIFF_MAX_LINES:
            lines = lines[:_TEXT_DIFF_MAX_LINES] + [f"... diff truncated ({len(lines) - _TEXT_DIFF_MAX_LINES} more lines)"]
        if lines:
            diffs[e["path"]] = "\n".join(lines)
    return diffs
