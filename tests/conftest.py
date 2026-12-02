"""Shared synthetic fixtures. No real credentials or real plugin data are used.

Token-shaped strings are assembled at runtime so that this repository itself
does not contain secret-shaped literals.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from auditor.analysis.pipeline import run_assessment
from auditor.config import load_config
from auditor.intake.inventory import build_inventory
from auditor.scanners.base import load_rules

PROJECT_ROOT = Path(__file__).resolve().parent.parent

FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5" * 4  # synthetic, not a real token
FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_DATABRICKS = "dapi" + "0123456789abcdef" * 2


def write_files(root: Path, files: dict[str, Any]) -> Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        elif isinstance(content, (dict, list)):
            path.write_text(json.dumps(content, indent=2), "utf-8")
        else:
            path.write_text(content, "utf-8", newline="\n")
    return root


@pytest.fixture
def cfg(tmp_path):
    config_file = tmp_path / "auditor.yaml"
    config_file.write_text(
        "registry_dir: registry\nreviews_dir: reviews\nwork_dir: work\nallow_local_repositories: true\n"
        "external_tools:\n  semgrep: {enabled: false}\n  gitleaks: {enabled: false}\n  trivy: {enabled: false}\n  osv-scanner: {enabled: false}\n",
        "utf-8",
    )
    return load_config(config_file, project_root=PROJECT_ROOT)


@pytest.fixture
def scan(cfg):
    """Scan a synthetic plugin directory and return the assessment dict."""
    rules = load_rules(cfg.rules_dir)

    def _scan(root: Path, requested_permissions=None, name="demo", version="1.0.0", git_modes=None):
        inv = build_inventory(root, git_modes)
        plugin = {"name": name, "source": "local", "publisher": "test", "expected_functionality": "test",
                  "requested_permissions": requested_permissions or []}
        return run_assessment(root, inv, rules, cfg, plugin, {"requested_version": version, "commit": "0" * 40},
                              include_external=False)

    return _scan


def rule_ids(assessment: dict[str, Any]) -> set[str]:
    return {f["rule_id"] for f in assessment["findings"]}


def findings_for(assessment: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [f for f in assessment["findings"] if f["rule_id"] == rule_id]


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=tester", "-c", "core.autocrlf=false", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    """Factory: create a local git repo; returns (path, commit(files, tag) -> sha)."""
    repo = tmp_path / "upstream"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")

    def commit(files: dict[str, Any], tag: str | None = None, message: str = "change") -> str:
        write_files(repo, files)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", message)
        if tag:
            git(repo, "tag", "-f", tag)
        return git(repo, "rev-parse", "HEAD")

    return repo, commit
