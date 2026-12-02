"""High-level operations behind the CLI commands.

None of these operations installs or updates a plugin. They clone source code
into isolated temporary workspaces, analyse it statically, write evidence and
update the registry. Approval and installation records are written only by
explicit human commands (decide, record-install).
"""

from __future__ import annotations

import getpass
import json
import os
import re
import shutil
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from auditor.analysis import diff_analyzer
from auditor.analysis.evidence_collector import verify_evidence, write_json
from auditor.analysis.pipeline import run_assessment
from auditor.config import AuditorConfig
from auditor.intake.inventory import build_inventory
from auditor.intake.metadata import IntakeRequest, validate_commit_sha, validate_free_text, validate_git_ref
from auditor.intake.repository import GitClient, RepositoryError, Workspace, validate_repo_url
from auditor.log import get_logger
from auditor.models import PluginStatus as S
from auditor.models import Severity
from auditor.registry.registry_manager import (
    APPROVED_STATES,
    MONITORED_STATES,
    Registry,
    RegistryError,
    log_event,
    new_entry,
    now,
    transition,
)
from auditor.reporting.report_generator import render_markdown, write_report
from auditor.scanners.base import load_rules
from auditor.scanners.external import VULNERABILITY_TOOLS

log = get_logger("operations")


class OperationError(Exception):
    """A policy or precondition violation; the operation was not performed."""


def default_actor() -> str:
    """Actor recorded in registry history when --actor is omitted: $AUDITOR_ACTOR, else the OS user name."""
    env = os.environ.get("AUDITOR_ACTOR", "").strip()
    if env:
        return env
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "unknown"


def _rel_path(cfg: AuditorConfig, path: Path) -> str:
    try:
        return path.resolve().relative_to(cfg.project_root).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def _abs_path(cfg: AuditorConfig, stored: str) -> Path:
    p = Path(stored)
    return p if p.is_absolute() else cfg.project_root / p


def _source_url(cfg: AuditorConfig, entry: dict[str, Any]) -> str:
    # re-validate on every use: registry files are editable by humans
    return validate_repo_url(entry["plugin"]["source"], cfg.allowed_hosts, cfg.allow_local_repositories)


def _checkout(git: GitClient, repo: Path, commit: str, name: str) -> tuple[Path, Any]:
    worktree = git.checkout(repo, commit, name)
    inventory = build_inventory(worktree, git.file_modes(worktree), git.config.max_files)
    return worktree, inventory


def _target(resolved_ref: str | None, version: str, commit: str, meta: Any) -> dict[str, Any]:
    return {"requested_version": version, "resolved_ref": resolved_ref, "commit": commit, "commit_metadata": asdict(meta)}


def _assessment_summary(cfg: AuditorConfig, assessment: dict[str, Any], report_path: Path) -> dict[str, Any]:
    return {
        "report_type": assessment["report_type"],
        "reviewed_version": assessment["target"]["requested_version"],
        "reviewed_commit": assessment["target"]["commit"],
        "reviewed_at": assessment["generated_at"],
        "report_path": _rel_path(cfg, report_path),
        "overall_severity": assessment["risk"]["overall_severity"],
        "completeness": assessment["risk"]["completeness"],
        "critical_count": assessment["risk"]["counts_by_severity"].get("CRITICAL", 0),
    }


# --------------------------------------------------------------------- intake
def intake(cfg: AuditorConfig, request: IntakeRequest, actor: str) -> dict[str, Any]:
    req = request.validated()
    url = validate_repo_url(req.repo_url, cfg.allowed_hosts, cfg.allow_local_repositories)
    registry = Registry(cfg.registry_dir)
    entry = registry.load(req.name) if registry.exists(req.name) else None
    if entry and S(entry["status"]) not in (S.REJECTED, S.DEPRECATED, S.PENDING_REVIEW):
        raise OperationError(f"plugin {req.name!r} is already registered with status {entry['status']}; "
                             "use 'review-update' for new versions of an approved plugin")
    with Workspace(cfg, f"intake-{req.name}") as ws:
        git = GitClient(ws, cfg)
        repo = git.clone(url)
        resolved = git.resolve(repo, req.version)
        meta = git.commit_metadata(repo, resolved.commit)
        _, inventory = _checkout(git, repo, resolved.commit, "checkout")

    plugin = {"name": req.name, "source": url, "publisher": req.publisher,
              "expected_functionality": req.expected_functionality,
              "requested_permissions": req.requested_permissions, "marketplace": req.marketplace}
    if entry is None:
        entry = new_entry(plugin)
    else:
        entry["plugin"] = plugin
    entry["candidate"] = {"version": req.version, "resolved_ref": resolved.resolved_ref, "commit": resolved.commit,
                          "detected_at": now(), "source": "intake"}
    entry["assessment"] = None
    review_dir = cfg.reviews_dir / req.name / f"{resolved.commit[:12]}-initial"
    write_json(review_dir / "intake.json", {"plugin": plugin, "target": _target(resolved.resolved_ref, req.version, resolved.commit, meta),
                                             "inventory": inventory.to_dict(), "recorded_at": now(), "recorded_by": actor})
    transition(entry, S.PENDING_REVIEW, "intake", actor, resolved.commit,
               f"registered {req.version} ({resolved.resolved_ref})")
    registry.save(entry)
    return {"plugin": req.name, "version": req.version, "resolved_ref": resolved.resolved_ref, "commit": resolved.commit,
            "file_count": len(inventory.files), "detected_types": inventory.detected_types,
            "components": {k: len(v) for k, v in inventory.components.items()}, "intake_record": _rel_path(cfg, review_dir / "intake.json")}


# ----------------------------------------------------------------------- scan
def scan(cfg: AuditorConfig, name: str, actor: str, include_external: bool = True) -> dict[str, Any]:
    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    status = S(entry["status"])
    if status == S.UPDATE_PENDING:
        raise OperationError("plugin has a pending update; use 'review-update' to re-run the update review")
    if status not in (S.PENDING_REVIEW, S.UNDER_REVIEW, S.SUSPENDED, S.APPROVED, S.CONDITIONALLY_APPROVED):
        raise OperationError(f"cannot scan a plugin with status {status}")
    candidate = entry.get("candidate")
    if status in APPROVED_STATES or (status == S.SUSPENDED and not candidate):
        approval = entry["approval"]
        candidate = {"version": approval["version"], "commit": approval["commit"], "resolved_ref": None}
    if not candidate:
        raise OperationError("no candidate version recorded; run 'intake' first")

    rules = load_rules(cfg.rules_dir)
    url = _source_url(cfg, entry)
    with Workspace(cfg, f"scan-{name}") as ws:
        git = GitClient(ws, cfg)
        repo = git.clone(url)
        commit = git.resolve(repo, candidate["commit"]).commit  # always scan the recorded SHA, never the moving tag
        tag_moved_to = _tag_drift(git, repo, candidate.get("resolved_ref"), commit)
        if tag_moved_to:
            log.warning("tag moved", extra={"plugin": name, "ref": candidate["resolved_ref"], "recorded": commit, "now": tag_moved_to})
        meta = git.commit_metadata(repo, commit)
        worktree, inventory = _checkout(git, repo, commit, "checkout")
        target = _target(candidate.get("resolved_ref"), candidate["version"], commit, meta)
        if tag_moved_to:
            target["tag_now_resolves_to"] = tag_moved_to
        assessment = run_assessment(worktree, inventory, rules, cfg, entry["plugin"], target, include_external=include_external)
    review_dir = cfg.reviews_dir / name / f"{commit[:12]}-initial"
    md_path, json_path = write_report(review_dir, assessment)
    entry["assessment"] = _assessment_summary(cfg, assessment, json_path)
    if status in APPROVED_STATES:
        log_event(entry, "rescan", actor, commit, f"re-assessment of approved commit; severity {assessment['risk']['overall_severity']}")
    else:
        transition(entry, S.UNDER_REVIEW, "automated_scan", actor, commit,
                   f"severity {assessment['risk']['overall_severity']}, completeness {assessment['risk']['completeness']}")
    registry.save(entry)
    return {"plugin": name, "commit": commit, "report_markdown": _rel_path(cfg, md_path), "report_json": _rel_path(cfg, json_path),
            "tag_moved_to": tag_moved_to,
            "risk": {k: assessment["risk"][k] for k in ("overall_severity", "completeness", "automated_recommendation", "counts_by_severity")}}


def _tag_drift(git: GitClient, repo: Path, resolved_ref: str | None, commit: str) -> str | None:
    """Return the commit a recorded tag now points to, if it no longer matches the recorded commit."""
    if not resolved_ref or not resolved_ref.startswith("refs/tags/"):
        return None
    try:
        now_at = git.resolve(repo, resolved_ref.removeprefix("refs/tags/")).commit
    except RepositoryError:
        return None
    return now_at if now_at != commit else None


# -------------------------------------------------------------- review-update
def review_update(cfg: AuditorConfig, name: str, actor: str, candidate_version: str,
                  candidate_commit: str | None = None, include_external: bool = True, source: str = "review-update") -> dict[str, Any]:
    validate_git_ref(candidate_version)
    if candidate_commit:
        validate_commit_sha(candidate_commit)
    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    status = S(entry["status"])
    if status not in (S.APPROVED, S.CONDITIONALLY_APPROVED, S.UPDATE_PENDING, S.SUSPENDED) or not entry.get("approval"):
        raise OperationError(f"update review requires a previously approved version (status is {status})")
    approval = entry["approval"]
    rules = load_rules(cfg.rules_dir)
    url = _source_url(cfg, entry)

    with Workspace(cfg, f"update-{name}") as ws:
        git = GitClient(ws, cfg)
        repo = git.clone(url)
        resolved = git.resolve(repo, candidate_commit or candidate_version)
        if candidate_commit and candidate_version != candidate_commit:
            try:
                tag_commit = git.resolve(repo, candidate_version).commit
            except RepositoryError:
                tag_commit = None
            if tag_commit and tag_commit != candidate_commit:
                raise OperationError(f"version {candidate_version} resolves to {tag_commit[:12]}, not the given commit {candidate_commit[:12]}")
        if resolved.commit == approval["commit"]:
            return {"plugin": name, "status": "NO_CHANGE", "commit": resolved.commit, "message": "candidate equals the approved commit"}
        old_meta = git.commit_metadata(repo, approval["commit"])
        new_meta = git.commit_metadata(repo, resolved.commit)
        old_root, old_inv = _checkout(git, repo, approval["commit"], "approved")
        new_root, new_inv = _checkout(git, repo, resolved.commit, "candidate")
        old_assessment = run_assessment(old_root, old_inv, rules, cfg, entry["plugin"],
                                        _target(None, approval["version"], approval["commit"], old_meta),
                                        include_external=include_external)
        new_assessment = run_assessment(new_root, new_inv, rules, cfg, entry["plugin"],
                                        _target(resolved.resolved_ref, candidate_version, resolved.commit, new_meta),
                                        report_type="update_review", include_external=include_external)
        diff = diff_analyzer.analyze(old_assessment, new_assessment, old_root, new_root)

    review_dir = cfg.reviews_dir / name / f"update-{approval['commit'][:12]}-to-{resolved.commit[:12]}"
    write_json(review_dir / "baseline-assessment.json", old_assessment)
    md_path, json_path = write_report(review_dir, new_assessment, diff=diff)
    entry["candidate"] = {"version": candidate_version, "resolved_ref": resolved.resolved_ref, "commit": resolved.commit,
                          "detected_at": now(), "source": source}
    entry["assessment"] = _assessment_summary(cfg, new_assessment, json_path)
    transition(entry, S.UPDATE_PENDING, "update_detected", actor, resolved.commit,
               f"{approval['version']} -> {candidate_version}; change severity {diff['change_assessment']['severity']}")
    registry.save(entry)
    return {"plugin": name, "status": "UPDATE_PENDING", "from_commit": approval["commit"], "to_commit": resolved.commit,
            "change_severity": diff["change_assessment"]["severity"], "documentation_only": diff["change_assessment"]["documentation_only"],
            "overall_severity": new_assessment["risk"]["overall_severity"], "completeness": new_assessment["risk"]["completeness"],
            "report_markdown": _rel_path(cfg, md_path), "report_json": _rel_path(cfg, json_path)}


# --------------------------------------------------------------------- decide
def decide(cfg: AuditorConfig, name: str, decision: str, commit: str, reviewer: str, justification: str,
           conditions: str = "", security_exception: str = "") -> dict[str, Any]:
    """Record a human decision. Enforces the approval policy (SECURITY_POLICY.md)."""
    validate_commit_sha(commit)
    reviewer = validate_free_text(reviewer, "reviewer", required=True)
    justification = validate_free_text(justification, "justification", required=True)
    conditions = validate_free_text(conditions, "conditions")
    security_exception = validate_free_text(security_exception, "security exception")
    if decision not in ("APPROVED", "CONDITIONALLY_APPROVED", "REJECTED"):
        raise OperationError("decision must be APPROVED, CONDITIONALLY_APPROVED or REJECTED")

    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    status = S(entry["status"])
    if status not in (S.UNDER_REVIEW, S.UPDATE_PENDING) and not (status == S.SUSPENDED and decision == "REJECTED"):
        raise OperationError(f"no decision can be recorded while status is {status}; run a scan or update review first")
    assessment = entry.get("assessment")
    candidate = entry.get("candidate") or {}
    if decision != "REJECTED" or status != S.SUSPENDED:
        if not assessment or assessment["reviewed_commit"] != commit or candidate.get("commit") != commit:
            raise OperationError("the given commit is not the commit that was assessed; decisions are bound to an exact assessed commit")
        report_path = _abs_path(cfg, assessment["report_path"])
        problems = verify_evidence(report_path.parent)
        if problems:
            raise OperationError("evidence integrity check failed: " + "; ".join(problems))
        report = json.loads(report_path.read_text("utf-8"))
        if report["target"]["commit"] != commit:
            raise OperationError("report commit does not match")
        allowed = report["risk"]["allowed_decisions"]
        if decision not in allowed:
            raise OperationError(f"policy does not permit {decision} for this assessment "
                                 f"(completeness {report['risk']['completeness']}, permitted: {', '.join(allowed)})")
        if decision == "CONDITIONALLY_APPROVED" and not conditions:
            raise OperationError("CONDITIONALLY_APPROVED requires --conditions")
        if decision == "CONDITIONALLY_APPROVED" and report["risk"]["counts_by_severity"].get("CRITICAL") and not security_exception:
            raise OperationError("critical findings present: --security-exception <reference> is required")

    if decision == "REJECTED":
        if commit not in entry["rejected_commits"]:
            entry["rejected_commits"].append(commit)
        entry["candidate"] = None
        if status == S.UPDATE_PENDING:
            transition(entry, S(entry["approval"]["decision"]), "update_rejected", reviewer, commit, justification)
        else:
            transition(entry, S.REJECTED, "rejected", reviewer, commit, justification)
    else:
        entry["approval"] = {"decision": decision, "version": candidate["version"], "commit": commit, "decided_by": reviewer,
                             "decided_at": now(), "justification": justification, "report_path": assessment["report_path"]}
        if conditions:
            entry["approval"]["conditions"] = conditions
        if security_exception:
            entry["approval"]["security_exception"] = security_exception
        entry["candidate"] = None
        transition(entry, S(decision), "approved" if decision == "APPROVED" else "conditionally_approved", reviewer, commit, justification)
    registry.save(entry)
    return {"plugin": name, "status": entry["status"], "commit": commit, "decided_by": reviewer}


# -------------------------------------------------------------- record-install
def record_install(cfg: AuditorConfig, name: str, commit: str, actor: str, note: str = "") -> dict[str, Any]:
    """Record that a human installed the plugin. Refuses anything but the approved commit."""
    validate_commit_sha(commit)
    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    approval = entry.get("approval")
    if S(entry["status"]) not in (S.APPROVED, S.CONDITIONALLY_APPROVED, S.UPDATE_PENDING) or not approval:
        raise OperationError(f"plugin is not approved (status {entry['status']}); installation must not proceed")
    if approval["commit"] != commit:
        raise OperationError(f"commit {commit[:12]} is not the approved commit {approval['commit'][:12]}; installation must not proceed")
    entry["installation"] = {"installed_version": approval["version"], "installed_commit": commit,
                             "recorded_at": now(), "recorded_by": actor}
    if note:
        entry["installation"]["note"] = validate_free_text(note, "note")
    log_event(entry, "installation_recorded", actor, commit, note)
    registry.save(entry)
    return {"plugin": name, "installed_version": approval["version"], "installed_commit": commit}


def verify_install(cfg: AuditorConfig, name: str, path: Path) -> dict[str, Any]:
    """Compare an installed plugin directory with the approved commit's inventory (SHA-256 per file)."""
    entry = Registry(cfg.registry_dir).load(name)
    approval = entry.get("approval")
    if not approval:
        raise OperationError("plugin has no approved version to verify against")
    report_path = _abs_path(cfg, approval["report_path"])
    problems = verify_evidence(report_path.parent)
    if problems:
        raise OperationError("evidence integrity check failed: " + "; ".join(problems))
    report_data = json.loads(report_path.read_text("utf-8"))
    if report_data["target"]["commit"] != approval["commit"]:
        raise OperationError("approval report does not belong to the approved commit")
    root = path.resolve()
    if not root.is_dir():
        raise OperationError(f"directory not found: {root}")
    expected = {f["path"]: f["sha256"] for f in report_data["inventory"]["files"] if f.get("sha256")}
    actual = {p: e.sha256 for p, e in build_inventory(root, max_files=cfg.max_files).files.items() if e.sha256}
    result = {
        "plugin": name, "approved_version": approval["version"], "approved_commit": approval["commit"], "path": str(root),
        "missing": sorted(set(expected) - set(actual)),
        "unexpected": sorted(set(actual) - set(expected)),
        "modified": sorted(p for p in set(expected) & set(actual) if expected[p] != actual[p]),
    }
    result["match"] = not (result["missing"] or result["unexpected"] or result["modified"])
    return result


def set_status(cfg: AuditorConfig, name: str, to: S, actor: str, reason: str) -> dict[str, Any]:
    reason = validate_free_text(reason, "reason", required=True)
    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    transition(entry, to, to.lower(), actor, (entry.get("approval") or {}).get("commit"), reason)
    registry.save(entry)
    return {"plugin": name, "status": entry["status"]}


def clear_installation(cfg: AuditorConfig, name: str, actor: str, reason: str) -> dict[str, Any]:
    reason = validate_free_text(reason, "reason", required=True)
    registry = Registry(cfg.registry_dir)
    entry = registry.load(name)
    previous = entry.get("installation")
    entry["installation"] = None
    log_event(entry, "uninstallation_recorded", actor, (previous or {}).get("installed_commit"), reason)
    registry.save(entry)
    return {"plugin": name, "installation": None}


# -------------------------------------------------------------------- inspect
def inspect(cfg: AuditorConfig, repo: str | None = None, version: str | None = None, path: Path | None = None,
            include_external: bool = False, full_scan: bool = False) -> dict[str, Any]:
    """Inventory (and optionally scan) a repository or local directory without touching the registry."""
    rules = load_rules(cfg.rules_dir) if full_scan else None
    plugin = {"name": "inspection", "source": repo or str(path), "publisher": "-", "expected_functionality": "-", "requested_permissions": []}
    if path is not None:
        root = path.resolve()
        if not root.is_dir():
            raise OperationError(f"directory not found: {root}")
        inventory = build_inventory(root, max_files=cfg.max_files)
        target = {"requested_version": "local", "resolved_ref": None, "commit": None, "commit_metadata": {}}
        if full_scan:
            return run_assessment(root, inventory, rules, cfg, plugin, target, include_external=include_external)
        return {"inventory": inventory.to_dict(), "target": target}
    if not repo or not version:
        raise OperationError("provide --path, or --repo together with --version")
    url = validate_repo_url(repo, cfg.allowed_hosts, cfg.allow_local_repositories)
    validate_git_ref(version)
    with Workspace(cfg, "inspect") as ws:
        git = GitClient(ws, cfg)
        cloned = git.clone(url)
        resolved = git.resolve(cloned, version)
        meta = git.commit_metadata(cloned, resolved.commit)
        worktree, inventory = _checkout(git, cloned, resolved.commit, "checkout")
        target = _target(resolved.resolved_ref, version, resolved.commit, meta)
        plugin["source"] = url
        if full_scan:
            return run_assessment(worktree, inventory, rules, cfg, plugin, target, include_external=include_external)
    return {"inventory": inventory.to_dict(), "target": target}


# --------------------------------------------------------------------- report
def report(cfg: AuditorConfig, name: str, fmt: str = "md") -> str:
    entry = Registry(cfg.registry_dir).load(name)
    assessment = entry.get("assessment")
    if not assessment:
        raise OperationError("no assessment recorded for this plugin; run 'scan' first")
    path = _abs_path(cfg, assessment["report_path"])
    problems = verify_evidence(path.parent)
    data = json.loads(path.read_text("utf-8"))
    if fmt == "json":
        return json.dumps(data, indent=2, ensure_ascii=False)
    md = render_markdown(data, approval=entry.get("approval"), diff=data.get("update_diff"))
    if problems:
        md = "> **WARNING: evidence integrity check failed:** " + "; ".join(problems) + "\n\n" + md
    return md


# -------------------------------------------------------------------- monitor
_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def _semver(tag: str) -> tuple[int, int, int] | None:
    m = _SEMVER.match(tag)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def latest_release(refs: dict[str, str]) -> tuple[str, str] | None:
    """Return (tag, commit) of the highest semver tag without a pre-release suffix."""
    best = None
    for ref, sha in refs.items():
        if not ref.startswith("refs/tags/"):
            continue
        tag = ref.removeprefix("refs/tags/")
        ver = _semver(tag)
        if ver is None or re.search(r"[-+]", tag):
            continue
        if best is None or ver > best[0]:
            best = (ver, tag, sha)
    return (best[1], best[2]) if best else None


def monitor(cfg: AuditorConfig, names: list[str] | None = None, dry_run: bool = False,
            include_external: bool = True, actor: str = "auditor-monitor") -> dict[str, Any]:
    registry = Registry(cfg.registry_dir)
    entries, errors = registry.load_all()
    summary: dict[str, Any] = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "dry_run": dry_run,
                               "plugins": [], "registry_errors": errors}
    for entry in entries:
        name = entry["plugin"]["name"]
        if names and name not in names:
            continue
        result: dict[str, Any] = {"plugin": name, "status": entry["status"], "alerts": []}
        summary["plugins"].append(result)
        mon = entry["monitoring"]
        if not mon["enabled"] or S(entry["status"]) not in MONITORED_STATES:
            result["skipped"] = "monitoring disabled or plugin not in an approved state"
            continue
        approval = entry["approval"]
        try:
            url = _source_url(cfg, entry)
            with Workspace(cfg, f"monitor-{name}") as ws:
                refs = GitClient(ws, cfg).ls_remote(url)
            # tag immutability check for the approved version
            for tag_ref in (f"refs/tags/{approval['version']}", f"refs/tags/v{approval['version']}"):
                if tag_ref in refs and refs[tag_ref] != approval["commit"]:
                    result["alerts"].append({"type": "approved_tag_moved", "severity": "CRITICAL",
                                             "message": f"{tag_ref} now points to {refs[tag_ref]} instead of the approved commit {approval['commit']}"})
            candidate: tuple[str, str] | None = None
            if mon.get("track_branch") and mon["check_repository_changes"]:
                sha = refs.get(f"refs/heads/{mon['track_branch']}")
                if sha:
                    candidate = (sha, sha)
            elif mon["check_releases"]:
                candidate = latest_release(refs)
                approved_ver = _semver(approval["version"])
                if candidate and approved_ver and (_semver(candidate[0]) or (0, 0, 0)) < approved_ver:
                    candidate = None
            current = (entry.get("candidate") or {}).get("commit")
            if candidate and candidate[1] != approval["commit"]:
                if candidate[1] in entry["rejected_commits"]:
                    result["info"] = f"latest {candidate[0]} ({candidate[1][:12]}) was previously rejected"
                elif candidate[1] == current:
                    result["info"] = f"update {candidate[0]} ({candidate[1][:12]}) already awaiting review"
                    result["alerts"].append({"type": "update_awaiting_approval", "severity": "INFO",
                                             "message": f"{candidate[0]} ({candidate[1]}) awaiting human decision",
                                             "report": (entry.get("assessment") or {}).get("report_path")})
                elif dry_run:
                    result["alerts"].append({"type": "update_available", "severity": "INFO",
                                             "message": f"{candidate[0]} ({candidate[1]}) available (dry run, not reviewed)"})
                else:
                    review = review_update(cfg, name, actor, candidate[0], candidate[1], include_external, source="monitor")
                    result["alerts"].append({"type": "update_review_created", "severity": review.get("change_severity", "INFO"),
                                             "message": f"{approval['version']} -> {candidate[0]} ({candidate[1]})",
                                             "report": review.get("report_markdown")})
                    entry = registry.load(name)
            if mon["check_dependencies"] and not any(a["type"] == "update_review_created" for a in result["alerts"]):
                result["alerts"].extend(_dependency_recheck(cfg, entry, include_external, dry_run))
            if not dry_run:
                entry = registry.load(name)
                entry["monitoring"]["last_checked_at"] = now()
                registry.save(entry)
        except (RepositoryError, OperationError, RegistryError, ValueError) as exc:
            result["alerts"].append({"type": "monitor_error", "severity": "NOT_ASSESSED", "message": str(exc)[:500]})
    return summary


def _dependency_recheck(cfg: AuditorConfig, entry: dict[str, Any], include_external: bool, dry_run: bool) -> list[dict[str, Any]]:
    """Re-scan the approved commit for newly published dependency vulnerabilities."""
    if not include_external or not any(shutil.which(t) for t in VULNERABILITY_TOOLS):
        return [{"type": "dependency_monitoring_unavailable", "severity": "NOT_ASSESSED",
                 "message": "OSV-Scanner/Trivy not available; new vulnerabilities in unchanged dependencies are not detected"}]
    if dry_run:
        return []
    approval = entry["approval"]
    rules = load_rules(cfg.rules_dir)
    with Workspace(cfg, f"deps-{entry['plugin']['name']}") as ws:
        git = GitClient(ws, cfg)
        repo = git.clone(_source_url(cfg, entry))
        meta = git.commit_metadata(repo, approval["commit"])
        root, inv = _checkout(git, repo, approval["commit"], "approved")
        fresh = run_assessment(root, inv, rules, cfg, entry["plugin"], _target(None, approval["version"], approval["commit"], meta),
                               include_external=True)
    baseline_path = _abs_path(cfg, approval["report_path"])
    baseline = json.loads(baseline_path.read_text("utf-8")) if baseline_path.is_file() else {"findings": []}
    known = {f["rule_id"] + (f.get("evidence") or "") for f in baseline["findings"] if f["category"] == "known_vulnerability"}
    new = [f for f in fresh["findings"] if f["category"] == "known_vulnerability" and f["rule_id"] + (f.get("evidence") or "") not in known]
    if not new:
        return []
    review_dir = cfg.reviews_dir / entry["plugin"]["name"] / f"{approval['commit'][:12]}-dependency-recheck-{datetime.now(UTC):%Y%m%d}"
    md_path, _ = write_report(review_dir, fresh, approval=approval)
    top = str(max((Severity(f["severity"]) for f in new), key=lambda s: s.rank))
    return [{"type": "new_dependency_vulnerabilities", "severity": top,
             "message": f"{len(new)} new known vulnerabilities in the approved commit: " + ", ".join(f["rule_id"] for f in new[:10]),
             "report": _rel_path(cfg, md_path)}]
