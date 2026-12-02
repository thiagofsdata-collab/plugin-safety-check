"""Command-line interface.

No command installs or updates a plugin. Human decisions (decide,
record-install, suspend, deprecate) are explicit commands that require a
named actor and are recorded in the registry history.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from auditor import __version__
from auditor.config import ConfigError, load_config
from auditor.intake.metadata import IntakeRequest, IntakeValidationError
from auditor.intake.repository import RepositoryError
from auditor.log import configure_logging
from auditor.models import PluginStatus
from auditor.operations import OperationError, default_actor
from auditor.registry.registry_manager import Registry, RegistryError, drift
from auditor.scanners.base import RuleError

EXIT_OK, EXIT_ERROR, EXIT_POLICY = 0, 1, 3


def _print(data: Any, as_json: bool) -> None:
    if as_json or not isinstance(data, dict):
        print(json.dumps(data, indent=2, ensure_ascii=False) if not isinstance(data, str) else data)
        return
    for key, value in data.items():
        if isinstance(value, (dict, list)):
            print(f"{key}: {json.dumps(value, ensure_ascii=False)}")
        else:
            print(f"{key}: {value}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="auditor",
        description="Plugin Security Lifecycle Auditor: static assessment and governance for Claude Code plugins, "
                    "skills and MCP servers. Never installs, updates or executes plugin code.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--config", type=Path, help="path to auditor.yaml (default: ./auditor.yaml or $AUDITOR_CONFIG)")
    p.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    s = sub.add_parser("inspect-repo", help="inventory (and optionally scan) a repository or directory without registering it")
    src = s.add_mutually_exclusive_group(required=True)
    src.add_argument("--repo", help="https repository URL")
    src.add_argument("--path", type=Path, help="local directory (static inspection only)")
    s.add_argument("--version", dest="ref", help="tag, branch or commit (required with --repo)")
    s.add_argument("--scan", action="store_true", help="also run the static scanners (no registry changes)")
    s.add_argument("--no-external", action="store_true", help="skip Semgrep/Gitleaks/Trivy/OSV-Scanner")

    s = sub.add_parser("intake", help="register a plugin version for assessment (status PENDING_REVIEW)")
    s.add_argument("--repo", required=True, help="https repository URL (host must be allowlisted)")
    s.add_argument("--version", dest="ref", required=True, help="tag, branch or commit to assess")
    s.add_argument("--name", required=True, help="registry name (lowercase slug)")
    s.add_argument("--publisher", required=True)
    s.add_argument("--expected-functionality", required=True, help="what the requester expects the plugin to do")
    s.add_argument("--requested-permission", action="append", default=[], help="repeatable, e.g. 'Read', 'Bash(git status:*)', 'mcp'")
    s.add_argument("--marketplace", default="", help="marketplace name/URL the plugin is distributed through")
    s.add_argument("--actor", default=None, help="who performs the intake (default: OS user)")

    s = sub.add_parser("scan", help="run static analysis on the registered candidate commit (status UNDER_REVIEW)")
    s.add_argument("--plugin", required=True)
    s.add_argument("--no-external", action="store_true", help="skip Semgrep/Gitleaks/Trivy/OSV-Scanner")
    s.add_argument("--actor", default=None)

    s = sub.add_parser("review-update", help="assess a candidate update against the approved commit (status UPDATE_PENDING)")
    s.add_argument("--plugin", required=True)
    s.add_argument("--candidate-version", required=True, help="tag, branch or commit of the candidate")
    s.add_argument("--candidate-commit", help="expected full SHA; the version must resolve to it")
    s.add_argument("--no-external", action="store_true")
    s.add_argument("--actor", default=None)

    s = sub.add_parser("report", help="render the latest report for a plugin (with current approval status)")
    s.add_argument("--plugin", required=True)
    s.add_argument("--format", choices=["md", "json"], default="md")
    s.add_argument("--output", type=Path, help="write to a file instead of stdout")

    s = sub.add_parser("decide", help="HUMAN: record an approval or rejection for the exact assessed commit")
    s.add_argument("--plugin", required=True)
    s.add_argument("--commit", required=True, help="full SHA of the assessed commit")
    s.add_argument("--decision", required=True, choices=["APPROVED", "CONDITIONALLY_APPROVED", "REJECTED"])
    s.add_argument("--reviewer", required=True, help="name of the accountable human reviewer")
    s.add_argument("--justification", required=True)
    s.add_argument("--conditions", default="", help="required for CONDITIONALLY_APPROVED")
    s.add_argument("--security-exception", default="", help="exception reference; required to conditionally approve with CRITICAL findings")

    s = sub.add_parser("record-install", help="HUMAN: record that the approved commit was installed (refuses other commits)")
    s.add_argument("--plugin", required=True)
    s.add_argument("--commit", required=True)
    s.add_argument("--actor", required=True)
    s.add_argument("--note", default="")

    s = sub.add_parser("verify-install", help="compare an installed plugin directory with the approved commit (SHA-256 per file)")
    s.add_argument("--plugin", required=True)
    s.add_argument("--path", type=Path, required=True, help="directory where the plugin is installed")

    s = sub.add_parser("record-uninstall", help="HUMAN: record that the plugin was removed from the environment")
    s.add_argument("--plugin", required=True)
    s.add_argument("--actor", required=True)
    s.add_argument("--reason", required=True)

    for name, helptext in (("suspend", "HUMAN: suspend a plugin (incident response)"), ("deprecate", "HUMAN: retire a plugin")):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--plugin", required=True)
        s.add_argument("--actor", required=True)
        s.add_argument("--reason", required=True)

    s = sub.add_parser("monitor", help="check approved plugins for new releases, moved tags and new dependency vulnerabilities")
    s.add_argument("--plugin", action="append", help="limit to these plugins (repeatable)")
    s.add_argument("--dry-run", action="store_true", help="detect only; no update reviews, no registry writes")
    s.add_argument("--no-external", action="store_true")
    s.add_argument("--summary-file", type=Path, help="write the JSON summary here")

    s = sub.add_parser("publish-issues", help="open/update GitHub issues from a monitor summary (requires gh)")
    s.add_argument("--summary-file", type=Path, required=True)
    s.add_argument("--dry-run", action="store_true")

    s = sub.add_parser("registry", help="registry queries")
    rsub = s.add_subparsers(dest="registry_command", required=True, metavar="SUBCOMMAND")
    r = rsub.add_parser("list", help="list plugins with approved/installed versions and pending updates")
    r.add_argument("--status", choices=[x.value for x in PluginStatus])
    r = rsub.add_parser("show", help="show a plugin's full registry entry")
    r.add_argument("--plugin", required=True)
    rsub.add_parser("validate", help="validate all registry entries against the schema")
    rsub.add_parser("verify", help="check installed vs approved commits and evidence integrity")
    return p


def _registry_list(cfg, status: str | None) -> list[dict[str, Any]]:
    entries, errors = Registry(cfg.registry_dir).load_all()
    rows = []
    for e in entries:
        if status and e["status"] != status:
            continue
        a, i, c, s = e.get("approval") or {}, e.get("installation") or {}, e.get("candidate") or {}, e.get("assessment") or {}
        rows.append({
            "plugin": e["plugin"]["name"], "status": e["status"],
            "approved": f"{a['version']} @ {a['commit'][:12]} ({a['decision']})" if a else "-",
            "installed": f"{i['installed_version']} @ {i['installed_commit'][:12]}" if i else "-",
            "pending": f"{c['version']} @ {c['commit'][:12]}" if c else "-",
            "last_assessment": f"{s['overall_severity']} / {s['completeness']}" if s else "-",
            "drift": drift(e) or "-",
        })
    for err in errors:
        rows.append({"plugin": "<invalid>", "status": "ERROR", "detail": err})
    return rows


def _print_table(rows: list[dict[str, Any]]) -> None:
    if not rows:
        print("(no plugins registered)")
        return
    cols = list(rows[0].keys())
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    print("  ".join(c.upper().ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to a legacy code page
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    configure_logging(args.log_level)
    from auditor import operations as ops  # imported late so --help works even with a broken environment

    try:
        cfg = load_config(args.config)
        cmd = args.command
        if cmd == "inspect-repo":
            result = ops.inspect(cfg, repo=args.repo, version=args.ref, path=args.path,
                                 include_external=not args.no_external, full_scan=args.scan)
            if args.json:
                _print(result, True)
            else:
                inv = result["inventory"]
                print(f"files: {inv['file_count']}  types: {', '.join(inv['detected_types'])}  commit: {result['target'].get('commit')}")
                for role, paths in inv["components"].items():
                    print(f"  {role} ({len(paths)}): {', '.join(paths[:6])}{' ...' if len(paths) > 6 else ''}")
                if "risk" in result:
                    print(f"risk: {result['risk']['overall_severity']} / {result['risk']['completeness']}")
                    for f in result["findings"]:
                        print(f"  {f['id']} {f['severity']:<12} {f['rule_id']:<14} {f.get('file') or '-'}:{f.get('line') or ''}  {f['description'][:90]}")
        elif cmd == "intake":
            req = IntakeRequest(name=args.name, repo_url=args.repo, version=args.ref, publisher=args.publisher,
                                expected_functionality=args.expected_functionality,
                                requested_permissions=args.requested_permission, marketplace=args.marketplace)
            _print(ops.intake(cfg, req, args.actor or default_actor()), args.json)
        elif cmd == "scan":
            _print(ops.scan(cfg, args.plugin, args.actor or default_actor(), include_external=not args.no_external), args.json)
        elif cmd == "review-update":
            _print(ops.review_update(cfg, args.plugin, args.actor or default_actor(), args.candidate_version,
                                     args.candidate_commit, include_external=not args.no_external), args.json)
        elif cmd == "report":
            out = ops.report(cfg, args.plugin, args.format)
            if args.output:
                args.output.write_text(out, "utf-8")
                print(f"written: {args.output}")
            else:
                sys.stdout.write(out)
        elif cmd == "decide":
            _print(ops.decide(cfg, args.plugin, args.decision, args.commit, args.reviewer, args.justification,
                              args.conditions, args.security_exception), args.json)
        elif cmd == "record-install":
            _print(ops.record_install(cfg, args.plugin, args.commit, args.actor, args.note), args.json)
        elif cmd == "verify-install":
            result = ops.verify_install(cfg, args.plugin, args.path)
            _print(result, args.json)
            if not result["match"]:
                print("MISMATCH: installed files differ from the approved commit", file=sys.stderr)
                return EXIT_POLICY
        elif cmd == "record-uninstall":
            _print(ops.clear_installation(cfg, args.plugin, args.actor, args.reason), args.json)
        elif cmd in ("suspend", "deprecate"):
            to = PluginStatus.SUSPENDED if cmd == "suspend" else PluginStatus.DEPRECATED
            _print(ops.set_status(cfg, args.plugin, to, args.actor, args.reason), args.json)
        elif cmd == "monitor":
            summary = ops.monitor(cfg, args.plugin, dry_run=args.dry_run, include_external=not args.no_external)
            if args.summary_file:
                args.summary_file.parent.mkdir(parents=True, exist_ok=True)
                args.summary_file.write_text(json.dumps(summary, indent=2), "utf-8")
            _print(summary, True)
            if any(a["type"] == "monitor_error" for p in summary["plugins"] for a in p["alerts"]) or summary["registry_errors"]:
                return EXIT_ERROR
        elif cmd == "publish-issues":
            from auditor.reporting.issue_publisher import publish

            summary = json.loads(args.summary_file.read_text("utf-8"))
            _print(publish(summary, cfg.project_root, dry_run=args.dry_run), True)
        elif cmd == "registry":
            return _registry_cmd(cfg, args)
        return EXIT_OK
    except (OperationError, RegistryError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_POLICY
    except (ConfigError, RuleError, IntakeValidationError, RepositoryError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _registry_cmd(cfg, args) -> int:
    from auditor.analysis.evidence_collector import verify_evidence

    registry = Registry(cfg.registry_dir)
    sub = args.registry_command
    if sub == "list":
        rows = _registry_list(cfg, args.status)
        _print(rows, True) if args.json else _print_table(rows)
    elif sub == "show":
        _print(registry.load(args.plugin), True)
    elif sub == "validate":
        entries, errors = registry.load_all()
        for err in errors:
            print(f"INVALID {err}")
        print(f"{len(entries)} valid, {len(errors)} invalid")
        return EXIT_ERROR if errors else EXIT_OK
    elif sub == "verify":
        entries, errors = registry.load_all()
        problems = [f"invalid entry: {e}" for e in errors]
        for e in entries:
            name = e["plugin"]["name"]
            if d := drift(e):
                problems.append(f"{name}: {d}")
            for key in ("assessment", "approval"):
                rec = e.get(key)
                if rec and rec.get("report_path"):
                    path = Path(rec["report_path"])
                    path = path if path.is_absolute() else cfg.project_root / path
                    problems += [f"{name} ({key} evidence): {p}" for p in verify_evidence(path.parent)]
        for p in problems:
            print(f"PROBLEM {p}")
        print(f"{len(entries)} plugin(s) checked, {len(problems)} problem(s)")
        return EXIT_ERROR if problems else EXIT_OK
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
