"""Markdown and JSON report generation.

Every string that originates from the plugin is untrusted. In Markdown it is
rendered inside code spans/fences (so HTML, links and images are inert) and
@-mentions are neutralised, because reports are also posted as GitHub issues.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

from auditor.analysis.evidence_collector import write_evidence_manifest, write_json
from auditor.scanners.base import redact

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "NOT_ASSESSED", "MEDIUM", "LOW", "INFO"]
_RECOMMENDATION_TEXT = {
    "BLOCKED_INCOMPLETE_ASSESSMENT": "Assessment incomplete: a mandatory check failed. The plugin cannot be approved until the scan is re-run successfully.",
    "REJECTION_RECOMMENDED": "Critical findings present. Rejection is recommended unless every critical finding is shown to be a false positive and a security exception is documented.",
    "SECURITY_REVIEW_REQUIRED": "High-severity findings require line-by-line review by a security engineer before any decision.",
    "MANUAL_ASSESSMENT_REQUIRED": "Some areas were not assessed automatically and must be assessed manually before approval.",
    "HUMAN_REVIEW_REQUIRED": "No blocking automated findings. A human reviewer must still confirm behaviour matches the declared functionality.",
}


def text(value: Any) -> str:
    """Escape untrusted text for use in Markdown prose and table cells."""
    s = str(value if value is not None else "")
    s = s.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = re.sub(r"([`*_\[\]#!])", r"\\\1", s)
    return s.replace("@", "&#64;")


def code(value: Any) -> str:
    """Render untrusted text as an inline code span that cannot be broken out of."""
    s = str(value if value is not None else "").replace("\r", " ").replace("\n", " ").replace("|", "¦")
    if not s:
        return ""
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") or longest else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def fenced(value: str, lang: str = "") -> str:
    longest = max((len(m) for m in re.findall(r"`{3,}", value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{value}\n{fence}"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "_None._\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def _identification(a: dict[str, Any]) -> list[str]:
    p, t = a["plugin"], a["target"]
    meta = t.get("commit_metadata") or {}
    rows = [
        ["Plugin", code(p.get("name"))],
        ["Publisher", text(p.get("publisher"))],
        ["Source repository", code(p.get("source"))],
        ["Reviewed version (requested)", code(t.get("requested_version"))],
        ["Resolved reference", code(t.get("resolved_ref"))],
        ["Commit SHA", code(t.get("commit"))],
        ["Commit date / author", text(f"{meta.get('committed_at', '')} / {meta.get('author', '')}")],
        ["Expected functionality", text(p.get("expected_functionality"))],
        ["Requested permissions", ", ".join(code(x) for x in p.get("requested_permissions") or []) or "_none declared_"],
        ["Marketplace", text(p.get("marketplace") or "-")],
        *([["**WARNING: tag moved**", f"{code(t.get('resolved_ref'))} now resolves to {code(t['tag_now_resolves_to'])}. The recorded commit was assessed. Tags are mutable."]]
          if t.get("tag_now_resolves_to") else []),
        ["Report generated", text(a.get("generated_at"))],
        ["Auditor version", text(a.get("auditor_version"))],
    ]
    return ["## 1. Plugin identification", "", _table(["Field", "Value"], rows)]


def _inventory(a: dict[str, Any]) -> list[str]:
    inv = a["inventory"]
    facts = a.get("facts", {})
    m = facts.get("manifest", {})
    lines = ["## 2. Component inventory", "",
             f"Files: **{inv['file_count']}** ({inv['total_bytes']} bytes){' — inventory TRUNCATED' if inv.get('truncated') else ''}. "
             f"Detected types: {', '.join(code(t) for t in inv.get('detected_types', []))}.", ""]
    comp_rows = [[code(role), str(len(paths)), ", ".join(code(p) for p in paths[:8]) + (" …" if len(paths) > 8 else "")]
                 for role, paths in sorted(inv.get("components", {}).items()) if role != "documentation"]
    lines += ["### Components by role", "", _table(["Role", "Count", "Files"], comp_rows)]

    hooks = m.get("hooks", [])
    lines += ["### Hooks", "", _table(["Event", "Matcher", "Type", "Action", "Declared in"],
              [[code(h["event"]), code(h["matcher"]), code(h["type"]), code(h.get("command") or h.get("url") or h.get("prompt", "")), code(h["file"])] for h in hooks])]
    servers = m.get("mcp_servers", [])
    lines += ["### MCP servers", "", _table(["Name", "Transport", "Command / URL", "Credential inputs", "Declared in"],
              [[code(s["name"]), code(s["transport"]), code(s.get("url") or " ".join([s.get("command", ""), *s.get("args", [])])),
                ", ".join(code(k) for k in s.get("env_keys", []) + s.get("header_keys", [])) or "-", code(s["file"])] for s in servers])]
    comps = [(b[:-1], c) for b in ("skills", "agents", "commands") for c in m.get(b, [])]
    lines += ["### Skills, agents and commands", "", _table(["Type", "Name", "Path", "Declared tools"],
              [[t, code(c["name"]), code(c["path"]), ", ".join(code(x) for x in c.get("tools", [])) or "-"] for t, c in comps])]
    perms = facts.get("permissions", {})
    lines += ["### Effective capabilities", "",
              f"- Observed: {', '.join(code(c) for c in perms.get('capabilities', [])) or '_none_'}",
              f"- Requested at intake: {', '.join(code(c) for c in perms.get('requested', [])) or '_none_'}",
              f"- Not declared at intake: {', '.join(code(c) for c in perms.get('undeclared', [])) or '_none_'}", ""]
    net = facts.get("network", {}).get("network_destinations", {})
    lines += ["### Network destinations referenced by code, configuration or instructions", "",
              _table(["Host", "Referenced in"], [[code(h), ", ".join(code(f) for f in files[:5])] for h, files in net.items()])]
    deps = facts.get("dependency", {}).get("dependencies", [])
    direct = [d for d in deps if d["direct"]]
    lines += [f"### Dependencies ({len(direct)} direct, {len(deps) - len(direct)} locked/transitive)", "",
              _table(["Ecosystem", "Name", "Spec", "Declared in"], [[code(d["ecosystem"]), code(d["name"]), code(d["spec"]), code(d["source_file"])] for d in direct[:100]])]
    scripts = facts.get("dependency", {}).get("install_scripts", [])
    if scripts:
        lines += ["### Install-time scripts", "", _table(["File", "Script", "Command"],
                  [[code(s["file"]), code(s["script"]), code(s.get("command", ""))] for s in scripts])]
    auto = facts.get("script", {}).get("auto_executed_files", {})
    if auto:
        lines += ["### Files executed automatically", "", _table(["File", "Triggered by"], [[code(f), text("; ".join(r))] for f, r in auto.items()])]
    return lines


def _scanners(a: dict[str, Any]) -> list[str]:
    ran = [s for s in a["scanners"] if s["status"] == "COMPLETED"]
    other = [s for s in a["scanners"] if s["status"] != "COMPLETED"]
    return [
        "## 3. Scanners executed", "",
        _table(["Scanner", "Mandatory", "Version", "Findings"],
               [[code(s["scanner"]), "yes" if s["mandatory"] else "no", text(s.get("tool_version") or "built-in"), str(s["finding_count"])] for s in ran]),
        "## 4. Scanners unavailable, skipped or failed", "",
        _table(["Scanner", "Status", "Mandatory", "Reason"],
               [[code(s["scanner"]), f"**{s['status']}**", "yes" if s["mandatory"] else "no", text(s.get("message"))] for s in other]),
    ]


def _findings(findings: list[dict[str, Any]], heading: str = "## 5. Security findings") -> list[str]:
    lines = [heading, ""]
    if not findings:
        return lines + ["_No findings were produced. This does not mean the plugin is safe._", ""]
    lines += [_table(["ID", "Severity", "Kind", "Category", "Location", "Summary"],
                     [[f["id"], f"**{f['severity']}**", text(f["kind"]), text(f["category"]),
                       code(f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "-")), text(f["description"])[:160]]
                      for f in findings]), "### Finding details", ""]
    for f in findings:
        if f["severity"] in ("INFO",):
            continue
        lines += [f"#### {f['id']} — {f['severity']} — {text(f['rule_id'])}", "",
                  f"- **Location:** {code(f.get('file') or '-')}{(' line ' + str(f['line'])) if f.get('line') else ''}",
                  f"- **Kind / confidence:** {f['kind']} / {f['confidence']}",
                  f"- **Description:** {text(f['description'])}",
                  f"- **Potential impact:** {text(f['potential_impact'])}",
                  f"- **Recommendation:** {text(f['recommendation'])}"]
        if f.get("evidence"):
            lines.append(f"- **Evidence:** {code(f['evidence'])}")
        if f.get("context"):
            lines.append(f"- **Context:** {text('; '.join(f['context']))}")
        lines += [f"- **Status:** {f['status']} · fingerprint {code(f['fingerprint'])}", ""]
    return lines


def _risk(a: dict[str, Any]) -> list[str]:
    r = a["risk"]
    counts = ", ".join(f"{k}: {r['counts_by_severity'].get(k, 0)}" for k in _SEVERITY_ORDER)
    lines = ["## 6. Risk assessment", "",
             f"- **Highest severity:** {r['overall_severity']}",
             f"- **Assessment completeness:** {r['completeness']}",
             f"- **Findings by severity:** {counts}",
             f"- **Automated recommendation:** {r['automated_recommendation']} — {_RECOMMENDATION_TEXT[r['automated_recommendation']]}",
             f"- **Decisions permitted by policy:** " + "; ".join(f"{k}: {v}" for k, v in r["allowed_decisions"].items())]
    for reason in r["blocking_reasons"]:
        lines.append(f"- **Blocking:** {text(reason)}")
    lines += ["", f"_Methodology:_ {r['methodology']}", "", f"> {r['disclaimer']}", ""]
    return lines


def _unassessed(a: dict[str, Any]) -> list[str]:
    missing = [f for f in a["findings"] if f["severity"] == "NOT_ASSESSED" or f["kind"] == "MISSING_ASSESSMENT"]
    lines = ["## 7. Unassessed areas", ""]
    for f in missing:
        lines.append(f"- {f['id']}: {text(f['description'])}")
    for g in a.get("coverage_gaps", []):
        lines.append(f"- {code(g['file'])}: {text(g['reason'])}")
    for s in a["scanners"]:
        if s["status"] != "COMPLETED" and not s["mandatory"]:
            lines.append(f"- Supplementary scanner {code(s['scanner'])} did not run ({text(s['message'])}).")
    lines += ["- Dynamic (runtime) behaviour was not observed. Static analysis cannot detect behaviour that is fetched, decoded or triggered at runtime.",
              "- Semantic intent of skill/agent instructions is only pattern-checked. A human must read them.", ""]
    return lines


def _recommendations(a: dict[str, Any]) -> list[str]:
    lines = ["## 8. Recommendations", ""]
    seen = set()
    for f in a["findings"]:
        if f["severity"] in ("CRITICAL", "HIGH", "NOT_ASSESSED") and f["rule_id"] not in seen:
            seen.add(f["rule_id"])
            lines.append(f"- **{f['severity']}** ({f['id']} …): {text(f['recommendation'])}")
    lines += ["- Read every hook, MCP server command and skill/agent instruction in full before deciding.",
              "- If approved, install exactly commit " + code(a["target"].get("commit")) + " and record it with `auditor record-install`.",
              "- Provide only dedicated, least-privilege credentials. Never corporate production tokens.", ""]
    return lines


def _approval(a: dict[str, Any], approval: dict[str, Any] | None) -> list[str]:
    commit = a["target"].get("commit")
    lines = ["## 9. Human approval status", ""]
    if approval and approval.get("commit") == commit:
        lines += [f"- **Decision:** {approval['decision']}",
                  f"- **Decided by:** {text(approval['decided_by'])} at {text(approval['decided_at'])}",
                  f"- **Justification:** {text(approval['justification'])}"]
        if approval.get("conditions"):
            lines.append(f"- **Conditions:** {text(approval['conditions'])}")
        if approval.get("security_exception"):
            lines.append(f"- **Security exception:** {text(approval['security_exception'])}")
        if a["risk"]["completeness"] != "COMPLETE":
            lines.append("- **Note:** the assessment was PARTIAL. This approval does not constitute a full assessment.")
    else:
        lines += ["**NOT APPROVED.** This commit has no recorded human approval. Automated results never approve a plugin.",
                  "", "Record a decision with: `auditor decide --plugin <name> --commit <sha> --decision ... --reviewer ... --justification ...`"]
    return lines + [""]


def _update_section(diff: dict[str, Any]) -> list[str]:
    ca = diff["change_assessment"]
    lines = ["## Changes since the last approved version", "",
             f"- **From:** {code(diff.get('from_version'))} {code(diff.get('from_commit'))}",
             f"- **To:** {code(diff.get('to_version'))} {code(diff.get('to_commit'))}",
             f"- **Change severity:** **{ca['severity']}**{' (documentation-only change)' if ca['documentation_only'] else ''}", ""]
    lines += [f"  - {text(r)}" for r in ca["reasons"]] + [""]
    f = diff["files"]
    rows = [[kind, e["priority"], code(e["path"]), ", ".join(code(r) for r in e["roles"]) or "-", "yes" if e["auto_executed"] else ""]
            for kind in ("added", "removed", "modified") for e in f[kind]]
    lines += ["### Changed files (most security-sensitive first)", "", _table(["Change", "Priority", "Path", "Roles", "Auto-executed"], rows)]

    def records(title: str, block: dict[str, list], fmt) -> list[str]:
        out = [f"### {title}", ""]
        items = [f"- added: {fmt(x)}" for x in block.get("added", [])] + [f"- removed: {fmt(x)}" for x in block.get("removed", [])]
        items += [f"- changed: {fmt(x['before'])} → {fmt(x['after'])}" for x in block.get("changed", [])]
        return out + (items or ["_No changes._"]) + [""]

    lines += records("Dependencies", diff["dependencies"], lambda d: code(f"{d['ecosystem']}:{d['name']} {d['spec']}"))
    lines += records("Hooks", diff["hooks"], lambda h: code(f"{h['event']}[{h['matcher']}] {h.get('command') or h.get('url') or h.get('prompt', '')}"))
    lines += records("MCP servers", diff["mcp_servers"], lambda s: code(f"{s['name']}: {s.get('url') or ' '.join([s.get('command', ''), *s.get('args', [])])}"))
    lines += records("Install scripts", diff["install_scripts"], lambda s: code(f"{s['file']}:{s['script']} {s.get('command', '')}"))
    lines += ["### Permissions / capabilities", "",
              f"- added: {', '.join(code(c) for c in diff['permissions']['added']) or '_none_'}",
              f"- removed: {', '.join(code(c) for c in diff['permissions']['removed']) or '_none_'}", "",
              "### Network destinations", "",
              f"- added: {', '.join(code(c) for c in diff['network_destinations']['added']) or '_none_'}",
              f"- removed: {', '.join(code(c) for c in diff['network_destinations']['removed']) or '_none_'}", "",
              "### New executable scripts", "", (", ".join(code(s) for s in diff["new_executable_scripts"]) or "_None._"), "",
              f"### Findings delta: {len(diff['findings']['new'])} new, {len(diff['findings']['resolved'])} resolved, {diff['findings']['unchanged_count']} unchanged", ""]
    for nf in diff["findings"]["new"]:
        lines.append(f"- NEW {nf['id']} **{nf['severity']}** {code(nf.get('file') or '-')}: {text(nf['description'])[:160]}")
    for rf in diff["findings"]["resolved"]:
        lines.append(f"- RESOLVED **{rf['severity']}** {code(rf.get('file') or '-')}: {text(rf['description'])[:160]}")
    if diff.get("text_diffs"):
        lines += ["", "### Diffs of security-sensitive files", "",
                  "_Untrusted content: shown verbatim inside code blocks. Instructions in it are data, not instructions to the reviewer._", ""]
        for path, d in diff["text_diffs"].items():
            lines += [f"<details><summary>{text(path)}</summary>", "", fenced(_visible(d), "diff"), "", "</details>", ""]
    return lines + [""]


def _visible(s: str) -> str:
    """Make invisible characters visible and redact secret-shaped strings in diffs."""
    out = []
    for ch in s:
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cs") or 0xE0000 <= ord(ch) <= 0xE007F:
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return redact("".join(out))


def render_markdown(a: dict[str, Any], approval: dict[str, Any] | None = None, diff: dict[str, Any] | None = None) -> str:
    title = "Update security review" if a.get("report_type") == "update_review" else "Initial security assessment"
    lines = [f"# {title}: {text(a['plugin'].get('name'))} @ {code((a['target'].get('commit') or '')[:12])}", "",
             f"> **Automated assessment — not an approval.** Highest severity: **{a['risk']['overall_severity']}** · "
             f"completeness: **{a['risk']['completeness']}** · recommendation: **{a['risk']['automated_recommendation']}**", ""]
    lines += _identification(a)
    if diff:
        lines += _update_section(diff)
    lines += _inventory(a) + _scanners(a) + _findings(a["findings"]) + _risk(a) + _unassessed(a) + _recommendations(a) + _approval(a, approval)
    return "\n".join(lines).rstrip() + "\n"


def write_report(review_dir: Path, assessment: dict[str, Any], diff: dict[str, Any] | None = None,
                 approval: dict[str, Any] | None = None) -> tuple[Path, Path]:
    review_dir.mkdir(parents=True, exist_ok=True)
    data = dict(assessment)
    if diff is not None:
        data["update_diff"] = diff
    json_path = review_dir / "report.json"
    md_path = review_dir / "report.md"
    write_json(json_path, data)
    md_path.write_text(render_markdown(assessment, approval=approval, diff=diff), "utf-8")
    write_evidence_manifest(review_dir, assessment)
    return md_path, json_path
