"""Shell execution, destructive filesystem operations, obfuscation and
prompt-injection indicators in scripts, instructions and declared commands."""

from __future__ import annotations

from auditor.models import ScannerResult, ScannerStatus
from auditor.scanners.base import ScanContext, apply_rules

NAME = "script"


class ScriptScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        facts: dict = {}
        findings = apply_rules(ctx, ctx.rules.for_scanner("script"), NAME, facts)
        facts["auto_executed_files"] = {k: v for k, v in sorted(ctx.auto_executed.items())}
        facts["executable_scripts"] = sorted(
            p for p in ctx.inventory.paths_with_role("script")
        )
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=findings, facts=facts)
