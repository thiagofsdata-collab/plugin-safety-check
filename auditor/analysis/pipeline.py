"""Static analysis pipeline: runs all scanners in a fixed order against a
checked-out plugin and produces an assessment document (a plain dict that is
serialised to JSON and rendered to Markdown)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from auditor import __version__
from auditor.analysis import risk_classifier
from auditor.config import AuditorConfig
from auditor.intake.inventory import Inventory, is_test_or_doc_path
from auditor.log import get_logger
from auditor.models import Confidence, Finding, FindingKind, ScannerResult, ScannerStatus, Severity
from auditor.scanners.base import RuleSet, ScanContext, not_assessed
from auditor.scanners.dependency_scanner import DependencyScanner
from auditor.scanners.external import EXTERNAL_TOOLS, VULNERABILITY_TOOLS
from auditor.scanners.manifest_scanner import ManifestScanner
from auditor.scanners.network_scanner import NetworkScanner
from auditor.scanners.permission_scanner import PermissionScanner
from auditor.scanners.script_scanner import ScriptScanner
from auditor.scanners.secrets_scanner import SecretsScanner

log = get_logger("analysis.pipeline")
SCHEMA_VERSION = 1


def builtin_scanners() -> list[Any]:
    # Order matters: manifest first (marks auto-executed files), permissions last (aggregates facts).
    return [ManifestScanner(), ScriptScanner(), SecretsScanner(), NetworkScanner(), DependencyScanner(), PermissionScanner()]


def run_scanners(ctx: ScanContext, include_external: bool = True) -> list[ScannerResult]:
    results: list[ScannerResult] = []
    for scanner in builtin_scanners():
        try:
            result = scanner.run(ctx)
        except Exception as exc:  # noqa: BLE001 - fail closed: record and continue, approval is then blocked
            log.error("scanner failed", extra={"scanner": scanner.name, "error": repr(exc)[:300]})
            result = ScannerResult(scanner.name, ScannerStatus.FAILED, message=f"{type(exc).__name__}: {str(exc)[:200]}",
                                   findings=[not_assessed(scanner.name, f"The '{scanner.name}' analysis", "scanner crashed")])
        ctx.prior_facts[scanner.name] = result.facts
        results.append(result)
    if include_external:
        for tool_cls in EXTERNAL_TOOLS:
            results.append(tool_cls().run(ctx))
    return results


def run_assessment(
    root: Path,
    inventory: Inventory,
    rules: RuleSet,
    config: AuditorConfig,
    plugin: dict[str, Any],
    target: dict[str, Any],
    report_type: str = "initial_assessment",
    include_external: bool = True,
) -> dict[str, Any]:
    intake = {
        "name": plugin.get("name"),
        "version": target.get("requested_version"),
        "requested_permissions": plugin.get("requested_permissions", []),
    }
    ctx = ScanContext(root=root, inventory=inventory, rules=rules, config=config, intake=intake)
    results = run_scanners(ctx, include_external=include_external)

    findings = [f for r in results for f in r.findings]
    findings += correlate(ctx)
    has_dependencies = bool(ctx.prior_facts.get("dependency", {}).get("dependencies"))
    vuln_done = any(r.scanner in VULNERABILITY_TOOLS and r.status == ScannerStatus.COMPLETED for r in results)
    if has_dependencies and not vuln_done:
        findings.append(not_assessed("vulnerability-lookup", "Known-vulnerability lookup for dependencies",
                                     "neither OSV-Scanner nor Trivy completed", category="known_vulnerability"))

    findings = risk_classifier.sort_and_number(risk_classifier.deduplicate(findings))
    risk = risk_classifier.classify(findings, results, ctx.coverage_gaps)

    return {
        "schema_version": SCHEMA_VERSION,
        "report_type": report_type,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "auditor_version": __version__,
        "plugin": plugin,
        "target": target,
        "inventory": inventory.to_dict(),
        "scanners": [r.summary() for r in results],
        "findings": [f.to_dict() for f in findings],
        "facts": {r.scanner: r.facts for r in results if r.facts},
        "coverage_gaps": sorted(ctx.coverage_gaps, key=lambda g: (g["file"], g["reason"])),
        "risk": risk,
        "rules": rules.file_hashes,
        "human_approval": {
            "status": "NOT_APPROVED",
            "note": "This is an automated assessment. Approval requires a recorded human decision (auditor decide).",
        },
    }


_SENSITIVE_SOURCE_FACTS = ("environment_access", "credential_variables", "credential_files", "dotenv_access",
                           "credential_store", "file_collection", "home_directory_access")
_SINK_FACTS = ("http_client", "socket", "upload", "exfiltration_endpoints")


def correlate(ctx: ScanContext) -> list[Finding]:
    """Correlation rule: a file that both reads sensitive data (environment,
    credentials, collected files) and sends data over the network is a likely
    exfiltration path. HIGH by default; CRITICAL when the file executes
    automatically (hook / MCP / declared command)."""
    secrets = ctx.prior_facts.get("secrets", {})
    script = ctx.prior_facts.get("script", {})
    network = ctx.prior_facts.get("network", {})
    sources: dict[str, set[str]] = {}
    for key in _SENSITIVE_SOURCE_FACTS:
        for path in secrets.get(key, []) + script.get(key, []):
            sources.setdefault(path, set()).add(key)
    findings = []
    for path in sorted(sources):
        sinks = sorted(k for k in _SINK_FACTS if path in network.get(k, []) or path in secrets.get(k, []))
        if not sinks:
            continue
        auto = ctx.auto_executed.get(path)
        context = [f"executes automatically: {'; '.join(auto)}"] if auto else []
        severity = Severity.CRITICAL if auto else Severity.HIGH
        if not auto and is_test_or_doc_path(path):
            severity = severity.downgrade()
            context.append("severity reduced: file is in a test, example or documentation path")
        f = Finding(
            rule_id="CORR-001",
            severity=severity,
            category="data_exfiltration",
            kind=FindingKind.SUSPICIOUS_PATTERN,
            confidence=Confidence.MEDIUM,
            description=f"Sensitive data access ({', '.join(sorted(sources[path]))}) and outbound network use ({', '.join(sinks)}) in the same file.",
            potential_impact="Credentials, environment variables or collected files could be transmitted to an external party.",
            recommendation="Trace the data flow from the sensitive source to the network call. Reject if sensitive data can leave the machine.",
            file=path,
            scanner="correlation",
            context=context,
        )
        findings.append(f)
    return findings


def max_severity(findings: list[dict[str, Any]]) -> str:
    sev = [Severity(f["severity"]) for f in findings if f["severity"] != "NOT_ASSESSED"]
    return str(max(sev, key=lambda s: s.rank)) if sev else "NONE_DETECTED"
