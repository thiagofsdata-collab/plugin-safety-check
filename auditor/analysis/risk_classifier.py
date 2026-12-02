"""Risk classification.

Methodology (documented in docs/security-model.md):

1. Each finding carries a severity assigned by its rule, adjusted only by
   documented context rules (escalate one level when the file runs
   automatically via hooks/MCP; reduce one level in test/doc/example paths).
2. Findings are deduplicated by fingerprint (rule + file + normalised evidence).
3. Overall severity is the highest severity among findings. There is no
   numerical score: severities are not summed or averaged.
4. Assessment completeness:
   * INCOMPLETE: a mandatory built-in scanner failed. Approval is impossible (fail closed).
   * PARTIAL: at least one area was not assessed (NOT_ASSESSED / MISSING_ASSESSMENT
     findings or coverage gaps). Only conditional approval is possible.
   * COMPLETE: all mandatory scanners completed and no gaps were recorded.
     This means the automated checks ran, not that the plugin is safe.
5. The automated recommendation is advisory only. It never says "safe".
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from auditor.models import Finding, FindingKind, ScannerResult, ScannerStatus, Severity

METHODOLOGY = (
    "Overall severity = highest finding severity (no numeric scoring). Context rules: +1 level for files "
    "executed automatically by hooks/MCP servers/declared commands, -1 level for test/doc/example paths; "
    "correlation rule CORR-001: sensitive-data access plus outbound network in one file is HIGH (CRITICAL if auto-executed, "
    "MEDIUM in test/doc paths). Scripts invoked by name through a wrapper from a hook count as auto-executed. "
    "Completeness is INCOMPLETE if a mandatory scanner failed, PARTIAL if any area was not assessed, "
    "otherwise COMPLETE. Automated output is advisory; approval is always a human decision."
)


def deduplicate(findings: list[Finding]) -> list[Finding]:
    by_fp: dict[str, Finding] = {}
    for f in findings:
        existing = by_fp.get(f.fingerprint)
        if existing is None:
            by_fp[f.fingerprint] = f
            continue
        if f.severity.rank > existing.severity.rank:
            f.context = sorted(set(f.context) | set(existing.context))
            by_fp[f.fingerprint] = f
        else:
            existing.context = sorted(set(existing.context) | set(f.context))
    return list(by_fp.values())


def sort_and_number(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (-f.severity.rank, f.category, f.file or "", f.line or 0, f.rule_id, f.fingerprint))
    for idx, f in enumerate(ordered, start=1):
        f.id = f"SEC-{idx:03d}"
    return ordered


def classify(findings: list[Finding], scanners: list[ScannerResult], coverage_gaps: list[dict[str, str]]) -> dict[str, Any]:
    counts = Counter(str(f.severity) for f in findings)
    kinds = Counter(str(f.kind) for f in findings)
    failed_mandatory = [s.scanner for s in scanners if s.mandatory and s.status != ScannerStatus.COMPLETED]
    missing = [f for f in findings if f.kind == FindingKind.MISSING_ASSESSMENT or f.severity == Severity.NOT_ASSESSED]

    if failed_mandatory:
        completeness = "INCOMPLETE"
    elif missing or coverage_gaps:
        completeness = "PARTIAL"
    else:
        completeness = "COMPLETE"

    assessed = [f for f in findings if f.severity != Severity.NOT_ASSESSED]
    overall = max((f.severity for f in assessed), key=lambda s: s.rank, default=None)

    blocking: list[str] = []
    if failed_mandatory:
        blocking.append(f"mandatory scanner(s) did not complete: {', '.join(failed_mandatory)}")
    if counts.get("CRITICAL"):
        blocking.append(f"{counts['CRITICAL']} CRITICAL finding(s) require rejection or a documented security exception")

    if completeness == "INCOMPLETE":
        recommendation = "BLOCKED_INCOMPLETE_ASSESSMENT"
    elif overall == Severity.CRITICAL:
        recommendation = "REJECTION_RECOMMENDED"
    elif overall == Severity.HIGH:
        recommendation = "SECURITY_REVIEW_REQUIRED"
    elif completeness == "PARTIAL":
        recommendation = "MANUAL_ASSESSMENT_REQUIRED"
    else:
        recommendation = "HUMAN_REVIEW_REQUIRED"

    return {
        "overall_severity": str(overall) if overall else "NONE_DETECTED",
        "completeness": completeness,
        "counts_by_severity": {s.value: counts.get(s.value, 0) for s in Severity},
        "counts_by_kind": {k.value: kinds.get(k.value, 0) for k in FindingKind},
        "blocking_reasons": blocking,
        "automated_recommendation": recommendation,
        "allowed_decisions": allowed_decisions(completeness, counts.get("CRITICAL", 0)),
        "methodology": METHODOLOGY,
        "disclaimer": "Absence of findings does not mean the plugin is safe. Static analysis cannot prove the absence of malicious behaviour.",
    }


def allowed_decisions(completeness: str, critical_count: int) -> dict[str, str]:
    """Which human decisions the policy permits for this assessment, and under what conditions."""
    if completeness == "INCOMPLETE":
        return {"REJECTED": "allowed"}
    result = {"REJECTED": "allowed"}
    if critical_count:
        result["CONDITIONALLY_APPROVED"] = "only with --security-exception <reference> and --conditions"
    else:
        result["CONDITIONALLY_APPROVED"] = "allowed with --conditions"
        if completeness == "COMPLETE":
            result["APPROVED"] = "allowed"
    return result
