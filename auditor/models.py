"""Core data model shared by intake, scanners, analysis, reporting and registry."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    NOT_ASSESSED = "NOT_ASSESSED"

    @property
    def rank(self) -> int:
        """Higher is more severe. NOT_ASSESSED ranks between HIGH and MEDIUM for
        ordering purposes, but is never treated as a severity of the plugin itself."""
        return _SEVERITY_RANK[self]

    def escalate(self) -> "Severity":
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        if self not in order:
            return self
        return order[min(order.index(self) + 1, len(order) - 1)]

    def downgrade(self) -> "Severity":
        order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        if self not in order:
            return self
        return order[max(order.index(self) - 1, 0)]


_SEVERITY_RANK = {
    Severity.CRITICAL: 6,
    Severity.HIGH: 5,
    Severity.NOT_ASSESSED: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class FindingKind(StrEnum):
    CONFIRMED_VULNERABILITY = "CONFIRMED_VULNERABILITY"
    SUSPICIOUS_PATTERN = "SUSPICIOUS_PATTERN"
    POTENTIAL_RISK = "POTENTIAL_RISK"
    INFORMATIONAL = "INFORMATIONAL"
    MISSING_ASSESSMENT = "MISSING_ASSESSMENT"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(StrEnum):
    OPEN = "OPEN"


class Category(StrEnum):
    CREDENTIAL_ACCESS = "credential_access"
    HARDCODED_SECRET = "hardcoded_secret"
    FILESYSTEM_ACCESS = "filesystem_access"
    SHELL_EXECUTION = "shell_execution"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    NETWORK = "network_communication"
    DATA_EXFILTRATION = "data_exfiltration"
    OBFUSCATION = "obfuscation"
    PROMPT_INJECTION = "prompt_injection"
    PLUGIN_COMPONENT = "plugin_component"
    PERMISSIONS = "permissions"
    DEPENDENCY = "dependency"
    VULNERABILITY = "known_vulnerability"
    SUPPLY_CHAIN = "supply_chain"
    MANIFEST = "manifest"
    COVERAGE = "coverage"


class ScannerStatus(StrEnum):
    COMPLETED = "COMPLETED"
    UNAVAILABLE = "UNAVAILABLE"  # tool not installed / disabled
    FAILED = "FAILED"  # tool crashed or produced unusable output
    SKIPPED = "SKIPPED"  # deliberately not run (configuration)


class PluginStatus(StrEnum):
    PENDING_REVIEW = "PENDING_REVIEW"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    CONDITIONALLY_APPROVED = "CONDITIONALLY_APPROVED"
    REJECTED = "REJECTED"
    UPDATE_PENDING = "UPDATE_PENDING"
    SUSPENDED = "SUSPENDED"
    DEPRECATED = "DEPRECATED"


@dataclass
class Finding:
    """A single automated observation. Never a verdict on its own."""

    rule_id: str
    severity: Severity
    category: str
    kind: FindingKind
    confidence: Confidence
    description: str
    potential_impact: str
    recommendation: str
    file: str | None = None
    line: int | None = None
    evidence: str = ""
    scanner: str = ""
    context: list[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.OPEN
    id: str = ""  # assigned deterministically by the risk classifier

    @property
    def fingerprint(self) -> str:
        """Stable identity used for deduplication and update diffs.

        Deliberately excludes the line number so that moving code does not
        make an old finding look new.
        """
        raw = "\x1f".join([self.rule_id, self.file or "", " ".join(self.evidence.split())])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("severity", "kind", "confidence", "status"):
            data[key] = str(data[key])
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            rule_id=data["rule_id"],
            severity=Severity(data["severity"]),
            category=data["category"],
            kind=FindingKind(data["kind"]),
            confidence=Confidence(data["confidence"]),
            description=data["description"],
            potential_impact=data["potential_impact"],
            recommendation=data["recommendation"],
            file=data.get("file"),
            line=data.get("line"),
            evidence=data.get("evidence", ""),
            scanner=data.get("scanner", ""),
            context=list(data.get("context", [])),
            status=FindingStatus(data.get("status", "OPEN")),
            id=data.get("id", ""),
        )


@dataclass
class ScannerResult:
    scanner: str
    status: ScannerStatus
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    tool_version: str | None = None
    mandatory: bool = True

    def summary(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "status": str(self.status),
            "mandatory": self.mandatory,
            "message": self.message,
            "tool_version": self.tool_version,
            "finding_count": len(self.findings),
        }
