"""Auditor configuration.

Configuration is loaded from a YAML file (``auditor.yaml`` in the project root,
``$AUDITOR_CONFIG``, or ``--config``) and validated against a JSON schema.
Every value has a conservative default so that the auditor works without a
configuration file. An invalid configuration file is a hard error (fail closed).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import yaml

DEFAULT_ALLOWED_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")


class ConfigError(Exception):
    """Raised when configuration is missing or invalid."""


@dataclass(frozen=True)
class ExternalToolConfig:
    enabled: bool = True
    timeout_seconds: int = 600


@dataclass(frozen=True)
class AuditorConfig:
    project_root: Path
    registry_dir: Path
    reviews_dir: Path
    rules_dir: Path
    work_dir: Path
    allowed_hosts: tuple[str, ...] = DEFAULT_ALLOWED_HOSTS
    allow_local_repositories: bool = False
    clone_timeout_seconds: int = 300
    max_file_bytes: int = 1_048_576
    max_files: int = 20_000
    max_repo_bytes: int = 500 * 1_048_576
    keep_workspaces: bool = False
    semgrep_configs: tuple[str, ...] = ("p/default",)
    external_tools: dict[str, ExternalToolConfig] = field(default_factory=dict)

    def tool(self, name: str) -> ExternalToolConfig:
        return self.external_tools.get(name, ExternalToolConfig())


def _schema() -> dict[str, Any]:
    text = resources.files("auditor.registry").joinpath("schemas/config.schema.json").read_text("utf-8")
    return json.loads(text)


def find_project_root(start: Path | None = None) -> Path:
    """Locate the auditor project root (directory containing ``rules/``)."""
    env = os.environ.get("AUDITOR_HOME")
    if env:
        return Path(env).resolve()
    current = (start or Path.cwd()).resolve()
    package_checkout = Path(__file__).resolve().parent.parent
    for candidate in (current, *current.parents, package_checkout):
        if (candidate / "rules").is_dir() and (candidate / "pyproject.toml").is_file():
            return candidate
    return current


def load_config(path: Path | None = None, project_root: Path | None = None) -> AuditorConfig:
    root = (project_root or find_project_root()).resolve()
    config_path = path or (Path(os.environ["AUDITOR_CONFIG"]) if os.environ.get("AUDITOR_CONFIG") else None)
    if config_path is None and (root / "auditor.yaml").is_file():
        config_path = root / "auditor.yaml"

    raw: dict[str, Any] = {}
    base = root
    if config_path is not None:
        config_path = config_path.resolve()
        if not config_path.is_file():
            raise ConfigError(f"configuration file not found: {config_path}")
        try:
            raw = yaml.safe_load(config_path.read_text("utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"configuration file is not valid YAML: {exc}") from exc
        try:
            jsonschema.validate(raw, _schema())
        except jsonschema.ValidationError as exc:
            raise ConfigError(f"invalid configuration ({config_path}): {exc.message}") from exc
        base = config_path.parent

    def resolve_dir(key: str, default: str) -> Path:
        value = raw.get(key, default)
        p = Path(value)
        return (p if p.is_absolute() else (base if key in raw else root) / p).resolve()

    tools = {
        name: ExternalToolConfig(
            enabled=spec.get("enabled", True),
            timeout_seconds=spec.get("timeout_seconds", 600),
        )
        for name, spec in (raw.get("external_tools") or {}).items()
    }

    return AuditorConfig(
        project_root=root,
        registry_dir=resolve_dir("registry_dir", "registry"),
        reviews_dir=resolve_dir("reviews_dir", "reviews"),
        rules_dir=resolve_dir("rules_dir", "rules"),
        work_dir=resolve_dir("work_dir", ".work"),
        allowed_hosts=tuple(h.lower() for h in raw.get("allowed_hosts", DEFAULT_ALLOWED_HOSTS)),
        allow_local_repositories=raw.get("allow_local_repositories", False),
        clone_timeout_seconds=raw.get("clone_timeout_seconds", 300),
        max_file_bytes=raw.get("max_file_bytes", 1_048_576),
        max_files=raw.get("max_files", 20_000),
        max_repo_bytes=raw.get("max_repo_bytes", 500 * 1_048_576),
        keep_workspaces=raw.get("keep_workspaces", False),
        semgrep_configs=tuple(raw.get("semgrep_configs", ("p/default",))),
        external_tools=tools,
    )
