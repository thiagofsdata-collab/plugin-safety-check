"""Wrappers for optional external security tools: Semgrep, Gitleaks, Trivy and
OSV-Scanner.

Each wrapper:
* is skipped (UNAVAILABLE) when the binary is not on PATH or disabled in config;
* runs with an argv list, a timeout, a scrubbed environment and no shell;
* never executes plugin code (all four tools are static analysers);
* reports FAILED if output cannot be parsed, so missing coverage is visible.

Network note: Semgrep registry rule packs are downloaded (no code is uploaded;
metrics are disabled). OSV-Scanner sends package names and versions to the
osv.dev API. Trivy downloads its vulnerability database. Plugin source code is
not sent to these services.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from auditor.log import get_logger
from auditor.models import Category, Confidence, Finding, FindingKind, ScannerResult, ScannerStatus, Severity
from auditor.scanners.base import ScanContext, sanitize_evidence

log = get_logger("scanners.external")
_ENV_KEEP = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
             "LOCALAPPDATA", "APPDATA", "XDG_CACHE_HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "LANG")


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP}
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    return env


def _run(argv: list[str], timeout: int, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, check=False, env=_env(), cwd=cwd, stdin=subprocess.DEVNULL)


def _version(binary: str, flag: str = "--version") -> str | None:
    try:
        out = _run([binary, flag], timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80] if (out.stdout or out.stderr) else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _rel(path: str, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.replace("\\", "/")


_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "ERROR": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
        "WARNING": Severity.MEDIUM, "MODERATE": Severity.MEDIUM, "LOW": Severity.LOW, "INFO": Severity.LOW,
        "UNKNOWN": Severity.MEDIUM}


def cvss_to_severity(score: str | float | None) -> Severity:
    try:
        value = float(score)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return Severity.MEDIUM
    if value >= 9.0:
        return Severity.CRITICAL
    if value >= 7.0:
        return Severity.HIGH
    if value >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


class ExternalTool:
    name = "external"
    binary = ""
    mandatory = False

    def run(self, ctx: ScanContext) -> ScannerResult:
        cfg = ctx.config.tool(self.name)
        if not cfg.enabled:
            return ScannerResult(self.name, ScannerStatus.SKIPPED, message="disabled in configuration", mandatory=False)
        exe = shutil.which(self.binary)
        if exe is None:
            return ScannerResult(self.name, ScannerStatus.UNAVAILABLE, message=f"{self.binary} not found on PATH", mandatory=False)
        version = _version(exe)
        try:
            with tempfile.TemporaryDirectory(prefix=f"{self.name}-", dir=ctx.config.work_dir) as tmp:
                findings = self.execute(exe, ctx, Path(tmp), cfg.timeout_seconds)
        except subprocess.TimeoutExpired:
            return ScannerResult(self.name, ScannerStatus.FAILED, message="timed out", tool_version=version, mandatory=False)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            log.warning("external tool failed", extra={"tool": self.name, "error": str(exc)[:300]})
            return ScannerResult(self.name, ScannerStatus.FAILED, message=f"{type(exc).__name__}: {str(exc)[:200]}",
                                 tool_version=version, mandatory=False)
        for f in findings:
            f.scanner = self.name
        return ScannerResult(self.name, ScannerStatus.COMPLETED, findings=findings, tool_version=version, mandatory=False)

    def execute(self, exe: str, ctx: ScanContext, tmp: Path, timeout: int) -> list[Finding]:
        raise NotImplementedError


class SemgrepTool(ExternalTool):
    name = "semgrep"
    binary = "semgrep"

    def execute(self, exe, ctx, tmp, timeout):
        argv = [exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--timeout", "30"]
        for config in ctx.config.semgrep_configs:
            argv += ["--config", config]
        argv += ["--", str(ctx.root)]
        proc = _run(argv, timeout)
        data = json.loads(proc.stdout)
        findings = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            findings.append(Finding(
                rule_id=f"SEMGREP:{r.get('check_id', '?')}"[:120],
                severity=_SEV.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM),
                category=str(Category.SHELL_EXECUTION) if "exec" in r.get("check_id", "") else "code_security",
                kind=FindingKind.SUSPICIOUS_PATTERN, confidence=Confidence.MEDIUM,
                description=sanitize_evidence(str(extra.get("message", "")))[:300],
                potential_impact="See Semgrep rule documentation.",
                recommendation="Review the flagged code in context.",
                file=_rel(r.get("path", ""), ctx.root), line=r.get("start", {}).get("line"),
                evidence=sanitize_evidence(str(extra.get("lines", ""))) if extra.get("lines") != "requires login" else "",
            ))
        if data.get("errors") and not data.get("results"):
            log.warning("semgrep reported errors", extra={"count": len(data["errors"])})
        return findings


class GitleaksTool(ExternalTool):
    name = "gitleaks"
    binary = "gitleaks"

    def execute(self, exe, ctx, tmp, timeout):
        report = tmp / "gitleaks.json"
        argv = [exe, "dir", str(ctx.root), "--report-format", "json", "--report-path", str(report),
                "--redact", "--no-banner", "--exit-code", "0"]
        proc = _run(argv, timeout)
        if proc.returncode != 0 or not report.exists():  # gitleaks < 8.19 has no 'dir' subcommand
            argv = [exe, "detect", "--no-git", "--source", str(ctx.root), "--report-format", "json",
                    "--report-path", str(report), "--redact", "--no-banner", "--exit-code", "0"]
            proc = _run(argv, timeout)
            if proc.returncode != 0:
                raise ValueError(proc.stderr.strip()[:200])
        data = json.loads(report.read_text("utf-8") or "[]")
        return [Finding(
            rule_id=f"GITLEAKS:{item.get('RuleID', '?')}"[:120], severity=Severity.HIGH,
            category=str(Category.HARDCODED_SECRET), kind=FindingKind.SUSPICIOUS_PATTERN, confidence=Confidence.MEDIUM,
            description=f"Gitleaks: {sanitize_evidence(str(item.get('Description', 'secret detected')))}",
            potential_impact="Exposed credential, if valid.", recommendation="Treat as compromised; notify the publisher.",
            file=_rel(item.get("File", ""), ctx.root), line=item.get("StartLine"),
            evidence="[REDACTED by gitleaks]",
        ) for item in data]


class TrivyTool(ExternalTool):
    name = "trivy"
    binary = "trivy"

    def execute(self, exe, ctx, tmp, timeout):
        argv = [exe, "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", "--skip-version-check", "--", str(ctx.root)]
        proc = _run(argv, timeout)
        if proc.returncode != 0:
            raise ValueError(proc.stderr.strip()[:200])
        data = json.loads(proc.stdout)
        findings = []
        for result in data.get("Results") or []:
            target = _rel(result.get("Target", ""), ctx.root)
            for v in result.get("Vulnerabilities") or []:
                findings.append(_vuln_finding("TRIVY", v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"),
                                              v.get("FixedVersion"), _SEV.get(str(v.get("Severity")).upper(), Severity.MEDIUM),
                                              v.get("Title"), target))
            for m in result.get("Misconfigurations") or []:
                findings.append(Finding(
                    rule_id=f"TRIVY:{m.get('ID', '?')}"[:120], severity=_SEV.get(str(m.get("Severity")).upper(), Severity.MEDIUM),
                    category="misconfiguration", kind=FindingKind.POTENTIAL_RISK, confidence=Confidence.MEDIUM,
                    description=sanitize_evidence(str(m.get("Title", "")))[:300], potential_impact=sanitize_evidence(str(m.get("Description", "")))[:300],
                    recommendation=sanitize_evidence(str(m.get("Resolution", "Review configuration.")))[:300], file=target))
        return findings


class OsvScannerTool(ExternalTool):
    name = "osv-scanner"
    binary = "osv-scanner"

    def execute(self, exe, ctx, tmp, timeout):
        proc = _run([exe, "scan", "source", "--recursive", "--format", "json", str(ctx.root)], timeout)
        if proc.returncode not in (0, 1):  # 1 == vulnerabilities found
            proc = _run([exe, "--recursive", "--format", "json", str(ctx.root)], timeout)  # osv-scanner v1
            if proc.returncode not in (0, 1):
                if "no package sources found" in (proc.stderr + proc.stdout).lower():
                    return []
                raise ValueError(proc.stderr.strip()[:200])
        data = json.loads(proc.stdout or "{}")
        findings = []
        for result in data.get("results") or []:
            source = _rel(result.get("source", {}).get("path", ""), ctx.root)
            for pkg in result.get("packages") or []:
                info = pkg.get("package", {})
                severity_by_id = {}
                for group in pkg.get("groups") or []:
                    for vid in group.get("ids") or []:
                        severity_by_id[vid] = cvss_to_severity(group.get("max_severity"))
                for vuln in pkg.get("vulnerabilities") or []:
                    vid = vuln.get("id", "?")
                    findings.append(_vuln_finding("OSV", vid, info.get("name"), info.get("version"), None,
                                                  severity_by_id.get(vid, Severity.MEDIUM), vuln.get("summary"), source))
        return findings


def _vuln_finding(prefix: str, vid: Any, pkg: Any, version: Any, fixed: Any, severity: Severity, title: Any, file: str) -> Finding:
    return Finding(
        rule_id=f"{prefix}:{vid}"[:120], severity=severity, category=str(Category.VULNERABILITY),
        kind=FindingKind.CONFIRMED_VULNERABILITY, confidence=Confidence.HIGH,
        description=sanitize_evidence(f"{pkg}@{version} is affected by {vid}: {title or ''}")[:300],
        potential_impact="A known vulnerability exists in a dependency version used by the plugin; exploitability in this context is not assessed.",
        recommendation=f"Upgrade {pkg} to {fixed}." if fixed else f"Check for a fixed release of {pkg} or assess exploitability.",
        file=file, evidence=sanitize_evidence(f"{pkg}@{version}"),
    )


EXTERNAL_TOOLS: list[type[ExternalTool]] = [SemgrepTool, GitleaksTool, TrivyTool, OsvScannerTool]
VULNERABILITY_TOOLS = {"trivy", "osv-scanner"}
