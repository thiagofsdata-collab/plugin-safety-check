"""Evidence persistence.

Writes the assessment and its supporting artefacts to a review directory and
records SHA-256 hashes of every artefact in ``evidence-manifest.json`` so that
later tampering with stored evidence is detectable.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n", "utf-8")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_evidence_manifest(review_dir: Path, assessment: dict[str, Any]) -> Path:
    artefacts = {}
    for path in sorted(review_dir.rglob("*")):
        if path.is_file() and path.name != "evidence-manifest.json":
            artefacts[path.relative_to(review_dir).as_posix()] = sha256_file(path)
    manifest = {
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "plugin": assessment.get("plugin", {}).get("name"),
        "commit": assessment.get("target", {}).get("commit"),
        "auditor_version": assessment.get("auditor_version"),
        "rule_files": assessment.get("rules", {}),
        "scanners": [{k: s.get(k) for k in ("scanner", "status", "tool_version")} for s in assessment.get("scanners", [])],
        "artefacts": artefacts,
    }
    out = review_dir / "evidence-manifest.json"
    write_json(out, manifest)
    return out


def verify_evidence(review_dir: Path) -> list[str]:
    """Return a list of problems (empty if every artefact matches its recorded hash)."""
    manifest_path = review_dir / "evidence-manifest.json"
    if not manifest_path.is_file():
        return ["evidence-manifest.json is missing"]
    manifest = json.loads(manifest_path.read_text("utf-8"))
    problems = []
    for rel, digest in manifest.get("artefacts", {}).items():
        path = review_dir / rel
        if not path.is_file():
            problems.append(f"missing artefact: {rel}")
        elif sha256_file(path) != digest:
            problems.append(f"hash mismatch: {rel}")
    return problems
