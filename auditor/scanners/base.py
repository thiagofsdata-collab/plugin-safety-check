"""Shared scanner infrastructure: scan context, rule loading and the rule engine.

All plugin content is treated as untrusted data. Evidence is sanitised
(control and invisible characters made visible, length bounded, secrets
redacted) before it is placed in findings or reports.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Iterable, Protocol

import jsonschema
import yaml

from auditor.config import AuditorConfig
from auditor.intake.inventory import Inventory, is_test_or_doc_path
from auditor.models import Confidence, Finding, FindingKind, ScannerResult, Severity

MAX_LINE_CHARS = 4000
EVIDENCE_MAX = 200


class RuleError(Exception):
    """Raised when a rule file is invalid. The auditor fails closed on this."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    regex: re.Pattern[str]
    applies_to: frozenset[str]
    severity: Severity
    category: str
    kind: FindingKind
    confidence: Confidence
    description: str
    potential_impact: str
    recommendation: str
    redact: bool = False
    fact: str | None = None


@dataclass
class RuleSet:
    by_scanner: dict[str, list[Rule]] = field(default_factory=dict)
    file_hashes: dict[str, str] = field(default_factory=dict)

    def for_scanner(self, name: str) -> list[Rule]:
        return self.by_scanner.get(name, [])

    def all_rules(self) -> list[Rule]:
        return [r for rules in self.by_scanner.values() for r in rules]


def _rules_schema() -> dict[str, Any]:
    text = resources.files("auditor.registry").joinpath("schemas/rules.schema.json").read_text("utf-8")
    return json.loads(text)


def load_rules(rules_dir: Path) -> RuleSet:
    if not rules_dir.is_dir():
        raise RuleError(f"rules directory not found: {rules_dir}")
    schema = _rules_schema()
    ruleset = RuleSet()
    seen: set[str] = set()
    files = sorted(rules_dir.glob("*.yaml"))
    if not files:
        raise RuleError(f"no rule files in {rules_dir}")
    for path in files:
        raw_bytes = path.read_bytes()
        ruleset.file_hashes[path.name] = hashlib.sha256(raw_bytes).hexdigest()
        try:
            data = yaml.safe_load(raw_bytes.decode("utf-8"))
            jsonschema.validate(data, schema)
        except (yaml.YAMLError, jsonschema.ValidationError) as exc:
            raise RuleError(f"invalid rule file {path.name}: {getattr(exc, 'message', exc)}") from exc
        for raw in data["rules"]:
            if raw["id"] in seen:
                raise RuleError(f"duplicate rule id {raw['id']} in {path.name}")
            seen.add(raw["id"])
            flags = 0
            for flag in raw.get("flags", []):
                flags |= getattr(re, flag)
            try:
                regex = re.compile(raw["pattern"], flags)
            except re.error as exc:
                raise RuleError(f"rule {raw['id']} has an invalid pattern: {exc}") from exc
            ruleset.by_scanner.setdefault(data["scanner"], []).append(
                Rule(
                    id=raw["id"],
                    title=raw["title"],
                    regex=regex,
                    applies_to=frozenset(raw["applies_to"]),
                    severity=Severity(raw["severity"]),
                    category=raw["category"],
                    kind=FindingKind(raw["kind"]),
                    confidence=Confidence(raw["confidence"]),
                    description=raw["description"].strip(),
                    potential_impact=raw["potential_impact"].strip(),
                    recommendation=raw["recommendation"].strip(),
                    redact=raw.get("redact", False),
                    fact=raw.get("fact"),
                )
            )
    return ruleset


# ---------------------------------------------------------------------------
# Evidence sanitisation
# ---------------------------------------------------------------------------

_SECRET_SHAPES = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|dapi[0-9a-f]{32}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-)?[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35}"
    r"|npm_[A-Za-z0-9]{36}|hooks\.slack\.com/services/[A-Za-z0-9/]+|/api/webhooks/\d+/[\w-]+"
)


def redact(text: str) -> str:
    def mask(m: re.Match[str]) -> str:
        value = m.group(0)
        return value[:4] + "****" + ("" if len(value) < 12 else value[-2:])

    return _SECRET_SHAPES.sub(mask, text)


def sanitize_evidence(text: str, force_redact: bool = False, regex: re.Pattern[str] | None = None) -> str:
    """Make evidence safe to display: visible invisibles, bounded, redacted."""
    out = []
    for ch in text.strip():
        cat = unicodedata.category(ch)
        if ch == "\t":
            out.append(" ")
        elif cat in ("Cc", "Cf", "Co", "Cs") or 0xE0000 <= ord(ch) <= 0xE007F:
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    clean = " ".join("".join(out).split())
    clean = redact(clean)
    if force_redact and regex is not None:
        clean = regex.sub(lambda m: m.group(0)[:4] + "****[REDACTED]", clean)
    if len(clean) > EVIDENCE_MAX:
        clean = clean[: EVIDENCE_MAX - 3] + "..."
    return clean


# ---------------------------------------------------------------------------
# Scan context
# ---------------------------------------------------------------------------


@dataclass
class ScanContext:
    root: Path
    inventory: Inventory
    rules: RuleSet
    config: AuditorConfig
    intake: dict[str, Any] = field(default_factory=dict)
    # path -> list of reasons why the file executes automatically (hooks, MCP servers)
    auto_executed: dict[str, list[str]] = field(default_factory=dict)
    # virtual "files": command strings declared in configuration (hook commands, MCP commands)
    declared_commands: list[dict[str, Any]] = field(default_factory=list)
    coverage_gaps: list[dict[str, str]] = field(default_factory=list)
    # facts produced by scanners that already ran, keyed by scanner name
    prior_facts: dict[str, dict[str, Any]] = field(default_factory=dict)
    _text_cache: dict[str, str | None] = field(default_factory=dict)

    def read_text(self, rel: str) -> str | None:
        """Read a file as text, or return None (recording a coverage gap)."""
        if rel in self._text_cache:
            return self._text_cache[rel]
        entry = self.inventory.files.get(rel)
        text: str | None = None
        if entry is None or entry.sha256 is None:
            text = None
        elif entry.is_binary:
            self._gap(rel, "binary file not analysed by text-based scanners")
        elif entry.size > self.config.max_file_bytes:
            self._gap(rel, f"file larger than max_file_bytes ({entry.size} bytes) not analysed")
        else:
            path = (self.root / rel).resolve()
            if not path.is_relative_to(self.root.resolve()):
                self._gap(rel, "path resolves outside the checkout")
            else:
                text = path.read_bytes().decode("utf-8", errors="replace")
        self._text_cache[rel] = text
        return text

    def _gap(self, rel: str, reason: str) -> None:
        gap = {"file": rel, "reason": reason}
        if gap not in self.coverage_gaps:
            self.coverage_gaps.append(gap)

    def mark_auto_executed(self, rel: str, reason: str) -> None:
        reasons = self.auto_executed.setdefault(rel, [])
        if reason not in reasons:
            reasons.append(reason)


class Scanner(Protocol):
    name: str

    def run(self, ctx: ScanContext) -> ScannerResult: ...


def line_number(text: str, needle: str) -> int | None:
    idx = text.find(needle)
    return None if idx < 0 else text.count("\n", 0, idx) + 1


def _adjust_for_context(finding: Finding, ctx: ScanContext, path: str | None) -> Finding:
    if path is None:
        return finding
    reasons = ctx.auto_executed.get(path)
    if reasons and finding.severity not in (Severity.INFO, Severity.NOT_ASSESSED):
        finding.severity = finding.severity.escalate()
        finding.context.append("severity escalated: file executes automatically (" + "; ".join(reasons) + ")")
    elif is_test_or_doc_path(path) and finding.severity not in (Severity.CRITICAL, Severity.NOT_ASSESSED):
        finding.severity = finding.severity.downgrade()
        finding.context.append("severity reduced: file is in a test, example or documentation path")
    return finding


def apply_rules(
    ctx: ScanContext,
    rules: Iterable[Rule],
    scanner_name: str,
    facts: dict[str, Any],
    paths: Iterable[str] | None = None,
) -> list[Finding]:
    """Apply line-based rules to inventory files and declared commands."""
    rules = list(rules)
    findings: list[Finding] = []
    targets = sorted(paths) if paths is not None else sorted(ctx.inventory.files)
    for rel in targets:
        entry = ctx.inventory.files.get(rel)
        if entry is None:
            continue
        applicable = [r for r in rules if entry.text_class in r.applies_to]
        if not applicable:
            continue
        text = ctx.read_text(rel)
        if text is None:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > MAX_LINE_CHARS:
                ctx._gap(rel, f"line {lineno} truncated to {MAX_LINE_CHARS} characters for pattern matching")
                line = line[:MAX_LINE_CHARS]
            for rule in applicable:
                if rule.regex.search(line):
                    findings.append(_make_finding(ctx, rule, scanner_name, rel, lineno, line, facts))

    for cmd in ctx.declared_commands:
        for rule in rules:
            if "code" in rule.applies_to and rule.regex.search(cmd["command"]):
                f = _make_finding(ctx, rule, scanner_name, cmd["file"], cmd.get("line"), cmd["command"], facts, adjust=False)
                f.severity = f.severity.escalate()
                f.context.append(f"declared {cmd['origin']} command; executes automatically when triggered")
                findings.append(f)
    return findings


def _make_finding(
    ctx: ScanContext,
    rule: Rule,
    scanner_name: str,
    rel: str,
    lineno: int | None,
    line: str,
    facts: dict[str, Any],
    adjust: bool = True,
) -> Finding:
    if rule.fact:
        bucket = facts.setdefault(rule.fact, [])
        if rel not in bucket:
            bucket.append(rel)
            bucket.sort()
    finding = Finding(
        rule_id=rule.id,
        severity=rule.severity,
        category=rule.category,
        kind=rule.kind,
        confidence=rule.confidence,
        description=f"{rule.title}: {rule.description}",
        potential_impact=rule.potential_impact,
        recommendation=rule.recommendation,
        file=rel,
        line=lineno,
        evidence=sanitize_evidence(line, force_redact=rule.redact, regex=rule.regex),
        scanner=scanner_name,
    )
    return _adjust_for_context(finding, ctx, rel) if adjust else finding


def not_assessed(scanner: str, what: str, reason: str, category: str = "coverage") -> Finding:
    return Finding(
        rule_id=f"NA-{scanner.upper()}",
        severity=Severity.NOT_ASSESSED,
        category=category,
        kind=FindingKind.MISSING_ASSESSMENT,
        confidence=Confidence.HIGH,
        description=f"{what} was not assessed: {reason}",
        potential_impact="Risks in this area are unknown. Absence of findings here does not indicate safety.",
        recommendation="Install/enable the missing capability and re-run the scan, or assess this area manually and record the result in the review.",
        scanner=scanner,
    )
