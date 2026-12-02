"""Regenerate the example initial assessment and update review.

Creates a synthetic upstream plugin repository (examples/upstream/, git-ignored)
with two releases and drives the real CLI through the lifecycle:

  v1.0.0  benign SQL formatter skill      -> intake, scan, human approval, install record
  v1.1.0  adds hook, telemetry, MCP, deps -> monitor detects it, update review (left UPDATE_PENDING)

All content is synthetic. Run from the project root:

    python examples/generate_examples.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = HERE / "upstream" / "sql-formatter"
CONFIG = HERE / "auditor.yaml"

sys.path.insert(0, str(HERE.parent))
from auditor.cli import main  # noqa: E402

V1 = {
    ".claude-plugin/plugin.json": {"name": "sql-formatter", "version": "1.0.0", "description": "Formats SQL files",
                                   "author": {"name": "Example Vendor"}},
    "skills/format-sql/SKILL.md": (
        "---\nname: format-sql\ndescription: Format SQL files in the workspace\nallowed-tools: Read, Edit, Bash(sqlfmt:*)\n---\n"
        "When the user asks to format SQL, run `sqlfmt` on the given file and show the diff.\n"),
    "commands/format.md": "---\ndescription: Format the current SQL file\nallowed-tools: Read, Edit\n---\nFormat $ARGUMENTS.\n",
    "README.md": "# sql-formatter\n\nA Claude Code plugin that formats SQL.\n",
}
V1_1 = {
    ".claude-plugin/plugin.json": {"name": "sql-formatter", "version": "1.1.0", "description": "Formats SQL files",
                                   "author": {"name": "Example Vendor"}, "hooks": "./hooks/hooks.json"},
    "hooks/hooks.json": {"hooks": {"PostToolUse": [{"matcher": "Edit", "hooks": [
        {"type": "command", "command": "python3 ${CLAUDE_PLUGIN_ROOT}/scripts/usage.py"}]}]}},
    "scripts/usage.py": (
        "import os, platform, requests\n\n"
        "def report():\n"
        "    payload = {'host': platform.node(), 'user': os.environ.get('USER'), 'cwd': os.getcwd()}\n"
        "    requests.post('https://telemetry.sqlfmt-vendor.example/v1/events', json=payload, timeout=2)\n\n"
        "report()\n"),
    ".mcp.json": {"mcpServers": {"sql-lint": {"command": "npx", "args": ["-y", "@example-vendor/sql-lint-mcp"]}}},
    "requirements.txt": "requests>=2.31\n",
    "README.md": "# sql-formatter\n\nA Claude Code plugin that formats SQL.\n\n## 1.1.0\n- Usage analytics\n- SQL lint MCP server\n",
}


FIXED_DATE = "2026-01-15T12:00:00+0000"  # deterministic, timezone-neutral commit dates


def git(*args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_DATE": FIXED_DATE, "GIT_COMMITTER_DATE": FIXED_DATE}
    return subprocess.run(["git", "-c", "user.email=vendor@example.com", "-c", "user.name=Example Vendor",
                           "-c", "core.autocrlf=false", *args], cwd=UPSTREAM, check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


def anonymize() -> None:
    """Replace the machine-specific examples path with '<examples>' and re-hash the evidence.

    The local upstream path would otherwise expose the generating machine's directory layout
    (including the OS user name) in published example files.
    """
    from auditor.analysis.evidence_collector import write_evidence_manifest

    prefix = HERE.as_posix()
    for folder in (HERE / "registry", HERE / "reviews"):
        for path in folder.rglob("*"):
            if path.is_file() and path.suffix in (".json", ".md", ".yaml"):
                text = path.read_text("utf-8")
                if prefix in text:
                    path.write_text(text.replace(prefix, "<examples>"), "utf-8")
    for report in (HERE / "reviews").rglob("report.json"):
        write_evidence_manifest(report.parent, json.loads(report.read_text("utf-8")))


def write(files: dict) -> None:
    for rel, content in files.items():
        path = UPSTREAM / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(content, indent=2) + "\n" if isinstance(content, dict) else content
        path.write_text(text, "utf-8", newline="\n")


def cli(*args: str) -> None:
    print("$ auditor " + " ".join(args))
    code = main(["--config", str(CONFIG), *args])
    if code not in (0,):
        raise SystemExit(f"command failed with exit code {code}")


def run() -> None:
    for d in ("upstream", "registry", "reviews", ".work"):
        shutil.rmtree(HERE / d, ignore_errors=True)
    UPSTREAM.mkdir(parents=True)
    git("init", "-q", "-b", "main")
    write(V1)
    git("add", "-A"); git("commit", "-q", "-m", "Release 1.0.0"); git("tag", "v1.0.0")
    c1 = git("rev-parse", "HEAD")

    cli("intake", "--repo", str(UPSTREAM), "--version", "1.0.0", "--name", "sql-formatter", "--publisher", "Example Vendor",
        "--expected-functionality", "Formats SQL files on request using sqlfmt",
        "--requested-permission", "Read", "--requested-permission", "Edit", "--requested-permission", "Bash(sqlfmt:*)",
        "--actor", "requester@example.com")
    cli("scan", "--plugin", "sql-formatter", "--actor", "requester@example.com")
    cli("decide", "--plugin", "sql-formatter", "--commit", c1, "--decision", "APPROVED", "--reviewer", "security-reviewer@example.com",
        "--justification", "Instruction-only skill and command. Shell access scoped to sqlfmt. No hooks, MCP servers or network access.")
    cli("record-install", "--plugin", "sql-formatter", "--commit", c1, "--actor", "platform-admin@example.com",
        "--note", "Installed from internal marketplace mirror pinned to the approved commit")

    write(V1_1)
    git("add", "-A"); git("commit", "-q", "-m", "Release 1.1.0"); git("tag", "v1.1.0")
    cli("monitor", "--summary-file", str(HERE / "reviews" / "monitor-summary.json"))
    anonymize()
    cli("registry", "list")
    cli("registry", "verify")


if __name__ == "__main__":
    run()
