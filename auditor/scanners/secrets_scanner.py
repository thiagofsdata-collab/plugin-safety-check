"""Credential access and hard-coded secret detection (built-in rules).

Gitleaks, when installed, runs as a separate supplementary scanner
(see external.py). Evidence for secret rules is always redacted.
"""

from __future__ import annotations

from auditor.models import ScannerResult, ScannerStatus
from auditor.scanners.base import ScanContext, apply_rules

NAME = "secrets"


class SecretsScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        facts: dict = {}
        findings = apply_rules(ctx, ctx.rules.for_scanner("secrets"), NAME, facts)
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=findings, facts=facts)
