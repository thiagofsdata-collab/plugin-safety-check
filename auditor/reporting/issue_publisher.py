"""Open or update GitHub issues for monitoring alerts using the ``gh`` CLI.

Used by the scheduled workflow. Issue bodies are built from report Markdown,
which already renders untrusted plugin content inertly. Plugin code is never
executed and no repository contents are sent anywhere except the issue body
of this (private) repository.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from auditor.reporting.report_generator import code, text

LABEL = "plugin-security-review"
_BODY_MAX = 60_000


def _gh(args: list[str], body: str | None = None) -> str:
    exe = shutil.which("gh")
    if exe is None:
        raise RuntimeError("gh CLI not found")
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as fh:
        fh.write(body or "")
        body_path = fh.name
    try:
        argv = [exe, *args] + (["--body-file", body_path] if body is not None else [])
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", timeout=120, check=False, stdin=subprocess.DEVNULL)
    finally:
        Path(body_path).unlink(missing_ok=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {args[0]} {args[1] if len(args) > 1 else ''} failed: {proc.stderr.strip()[:300]}")
    return proc.stdout


def issue_title(plugin: str, alert: dict[str, Any]) -> str:
    return f"[plugin-review] {plugin}: {alert['type']}"


def issue_body(plugin: str, alert: dict[str, Any], project_root: Path) -> str:
    lines = [f"**Plugin:** {code(plugin)}", f"**Alert:** {code(alert['type'])} — severity **{text(alert.get('severity'))}**", "",
             text(alert.get("message", "")), "",
             "> Automated monitoring output. Nothing has been installed or updated. A human reviewer must evaluate the report "
             "and record a decision with `auditor decide`.", ""]
    report = alert.get("report")
    if report:
        lines.append(f"**Report:** {code(report)}")
        path = project_root / report
        if path.is_file() and path.suffix == ".md":
            lines += ["", "---", "", path.read_text("utf-8")]
    body = "\n".join(lines)
    if len(body) > _BODY_MAX:
        body = body[:_BODY_MAX] + "\n\n_… truncated; see the full report in the workflow run or repository._\n"
    return body


def publish(summary: dict[str, Any], project_root: Path, dry_run: bool = False) -> list[dict[str, Any]]:
    actions = []
    if not dry_run:
        try:
            _gh(["label", "create", LABEL, "--color", "B60205", "--description", "Plugin security review", "--force"])
        except RuntimeError:
            pass  # label creation is best effort
    for plugin in summary.get("plugins", []):
        for alert in plugin.get("alerts", []):
            title = issue_title(plugin["plugin"], alert)
            body = issue_body(plugin["plugin"], alert, project_root)
            if dry_run:
                actions.append({"action": "would_publish", "title": title})
                continue
            existing = json.loads(_gh(["issue", "list", "--state", "open", "--label", LABEL, "--search", f"{title} in:title",
                                       "--json", "number,title", "--limit", "50"]) or "[]")
            match = next((i for i in existing if i["title"] == title), None)
            if match:
                _gh(["issue", "comment", str(match["number"])], body)
                actions.append({"action": "commented", "issue": match["number"], "title": title})
            else:
                out = _gh(["issue", "create", "--title", title, "--label", LABEL], body)
                actions.append({"action": "created", "url": out.strip(), "title": title})
    for err in summary.get("registry_errors", []):
        actions.append({"action": "registry_error", "detail": err})
    return actions
