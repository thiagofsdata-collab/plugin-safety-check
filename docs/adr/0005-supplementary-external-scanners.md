# ADR-0005: External scanners are supplementary; only vulnerability lookup is a coverage requirement

- Status: Accepted
- Date: 2026-12-01

## Context
Semgrep, Gitleaks, Trivy and OSV-Scanner may not be installable everywhere (air-gapped networks, workstations).
Making all of them mandatory would block every approval; ignoring their absence would hide coverage gaps.

## Decision
Built-in scanners are mandatory (a failure makes the assessment INCOMPLETE). External tools are optional and
listed as UNAVAILABLE/SKIPPED/FAILED in the report. Because there is no built-in equivalent for known-vulnerability
lookup, its absence produces a NOT_ASSESSED finding whenever dependencies exist, which limits approval to
CONDITIONALLY_APPROVED.

## Consequences
- The tool works with only Python and git, while being explicit about what was not checked.
