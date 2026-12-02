# ADR-0004: Severity levels and completeness instead of a numeric risk score

- Status: Accepted
- Date: 2026-12-01

## Context
Numeric scores (sums or weighted averages of findings) imply precision the analysis does not have and let many
low findings mask, or mimic, a single critical one.

## Decision
Overall severity is the highest finding severity. Severity is adjusted only by documented context rules
(+1 for auto-executed files, -1 for test/doc paths, correlation rule CORR-001). Completeness
(COMPLETE / PARTIAL / INCOMPLETE) is reported separately and drives which decisions the policy permits.
The methodology string is embedded in every report.

## Consequences
- Reports are explainable: every severity traces to a rule and a context note.
- No "safe" verdict exists; `NONE_DETECTED` is reported with an explicit disclaimer.
