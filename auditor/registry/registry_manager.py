"""Plugin registry: one schema-validated YAML file per plugin
(``registry/plugins/<name>.yaml``) with an append-only history.

The lifecycle state machine is enforced here. Human-only transitions
(approve, reject, suspend, deprecate, record installation) require an actor
name and are only reachable through explicit CLI commands; the monitoring
workflow can at most move a plugin to UPDATE_PENDING.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from auditor.intake.metadata import validate_plugin_name
from auditor.models import PluginStatus as S

ALLOWED_TRANSITIONS: dict[S | None, set[S]] = {
    None: {S.PENDING_REVIEW},
    S.PENDING_REVIEW: {S.PENDING_REVIEW, S.UNDER_REVIEW, S.REJECTED, S.DEPRECATED},
    S.UNDER_REVIEW: {S.UNDER_REVIEW, S.PENDING_REVIEW, S.APPROVED, S.CONDITIONALLY_APPROVED, S.REJECTED, S.DEPRECATED},
    S.APPROVED: {S.UPDATE_PENDING, S.SUSPENDED, S.DEPRECATED, S.UNDER_REVIEW},
    S.CONDITIONALLY_APPROVED: {S.UPDATE_PENDING, S.SUSPENDED, S.DEPRECATED, S.UNDER_REVIEW},
    S.UPDATE_PENDING: {S.UPDATE_PENDING, S.APPROVED, S.CONDITIONALLY_APPROVED, S.SUSPENDED, S.DEPRECATED},
    S.REJECTED: {S.PENDING_REVIEW, S.DEPRECATED},
    S.SUSPENDED: {S.UNDER_REVIEW, S.UPDATE_PENDING, S.REJECTED, S.DEPRECATED, S.SUSPENDED},
    S.DEPRECATED: {S.PENDING_REVIEW},
}
APPROVED_STATES = {S.APPROVED, S.CONDITIONALLY_APPROVED}
MONITORED_STATES = {S.APPROVED, S.CONDITIONALLY_APPROVED, S.UPDATE_PENDING}


class RegistryError(Exception):
    """Invalid registry content or an illegal lifecycle transition."""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _schema() -> dict[str, Any]:
    return json.loads(resources.files("auditor.registry").joinpath("schemas/registry_entry.schema.json").read_text("utf-8"))


def new_entry(plugin: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "plugin": plugin,
        "candidate": None,
        "assessment": None,
        "approval": None,
        "installation": None,
        "rejected_commits": [],
        "policy": {"automatic_install": False, "automatic_update": False, "require_human_approval": True},
        "monitoring": {"enabled": True, "check_releases": True, "check_repository_changes": True,
                       "check_dependencies": True, "track_branch": None, "last_checked_at": None},
        "status": None,
        "history": [],
    }


def validate_entry(entry: dict[str, Any]) -> None:
    try:
        jsonschema.validate(entry, _schema())
    except jsonschema.ValidationError as exc:
        location = "/".join(str(p) for p in exc.absolute_path) or "<root>"
        raise RegistryError(f"registry entry invalid at {location}: {exc.message}") from exc
    status = S(entry["status"])
    approval = entry.get("approval")
    if status in APPROVED_STATES and not approval:
        raise RegistryError(f"status {status} requires an approval record")
    if status in APPROVED_STATES and approval and approval["decision"] != status:
        raise RegistryError("status does not match the recorded approval decision")
    if status == S.UPDATE_PENDING and not (approval and entry.get("candidate")):
        raise RegistryError("UPDATE_PENDING requires an existing approval and a candidate")


def transition(entry: dict[str, Any], to: S, event: str, actor: str, commit: str | None = None, note: str = "") -> None:
    current = S(entry["status"]) if entry.get("status") else None
    if to not in ALLOWED_TRANSITIONS[current]:
        raise RegistryError(f"illegal transition {current} -> {to} for {entry['plugin']['name']}")
    if not actor.strip():
        raise RegistryError("an actor is required for every registry change")
    entry["status"] = str(to)
    record = {"at": now(), "event": event, "actor": actor.strip()[:200], "from_status": str(current) if current else None,
              "to_status": str(to), "commit": commit}
    if note:
        record["note"] = note[:2000]
    entry["history"].append(record)


def log_event(entry: dict[str, Any], event: str, actor: str, commit: str | None = None, note: str = "") -> None:
    """Append a history record without changing the lifecycle status."""
    if not actor.strip():
        raise RegistryError("an actor is required for every registry change")
    record = {"at": now(), "event": event, "actor": actor.strip()[:200], "from_status": entry["status"],
              "to_status": entry["status"], "commit": commit}
    if note:
        record["note"] = note[:2000]
    entry["history"].append(record)


class Registry:
    def __init__(self, registry_dir: Path) -> None:
        self.dir = registry_dir / "plugins"

    def path(self, name: str) -> Path:
        return self.dir / f"{validate_plugin_name(name)}.yaml"

    def exists(self, name: str) -> bool:
        return self.path(name).is_file()

    def load(self, name: str) -> dict[str, Any]:
        path = self.path(name)
        if not path.is_file():
            raise RegistryError(f"plugin {name!r} is not registered")
        try:
            entry = yaml.safe_load(path.read_text("utf-8"))
        except yaml.YAMLError as exc:
            raise RegistryError(f"registry file {path.name} is not valid YAML: {exc}") from exc
        if not isinstance(entry, dict):
            raise RegistryError(f"registry file {path.name} is not a mapping")
        validate_entry(entry)
        if entry["plugin"]["name"] != name:
            raise RegistryError(f"registry file {path.name} declares a different plugin name")
        return entry

    def save(self, entry: dict[str, Any]) -> Path:
        validate_entry(entry)
        path = self.path(entry["plugin"]["name"])
        path.parent.mkdir(parents=True, exist_ok=True)
        text = yaml.safe_dump(entry, sort_keys=False, allow_unicode=True, width=120)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".yaml")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)  # atomic replace
        return path

    def names(self) -> list[str]:
        if not self.dir.is_dir():
            return []
        return sorted(p.stem for p in self.dir.glob("*.yaml"))

    def load_all(self) -> tuple[list[dict[str, Any]], list[str]]:
        entries, errors = [], []
        for name in self.names():
            try:
                entries.append(self.load(name))
            except (RegistryError, ValueError) as exc:
                errors.append(f"{name}: {exc}")
        return entries, errors


def drift(entry: dict[str, Any]) -> str | None:
    """Describe a mismatch between installed and approved state, if any."""
    inst, appr = entry.get("installation"), entry.get("approval")
    if not inst:
        return None
    if S(entry["status"]) in (S.SUSPENDED, S.REJECTED, S.DEPRECATED):
        return f"installed while status is {entry['status']}"
    if not appr:
        return "installed without an approval record"
    if inst["installed_commit"] != appr["commit"]:
        return f"installed commit {inst['installed_commit'][:12]} differs from approved commit {appr['commit'][:12]}"
    return None
