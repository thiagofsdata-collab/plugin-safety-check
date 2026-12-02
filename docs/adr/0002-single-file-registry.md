# ADR-0002: One schema-validated YAML file per plugin instead of state directories

- Status: Accepted
- Date: 2026-12-01

## Context
The initial proposal used `registry/approved|pending|rejected|installed/` directories. A plugin moving between
directories risks duplicates or loss on partial failure, and "installed" is not a lifecycle state: an installed plugin
is also approved (or, during rollouts and incidents, intentionally not).

## Decision
Each plugin has one file, `registry/plugins/<name>.yaml`, holding `status`, separate `approval`, `candidate`,
`installation` and `assessment` records, `rejected_commits` and an append-only `history`. The file is validated
against `auditor/registry/schemas/registry_entry.schema.json` on every load and save; policy fields
(`automatic_install`, `automatic_update`, `require_human_approval`) are schema constants. Transitions are enforced by
`registry_manager.ALLOWED_TRANSITIONS`. Writes are atomic (temp file + replace).

## Consequences
- The approved commit and the installed commit are distinct fields; drift is computed, not stored.
- Filtering by state is a query (`auditor registry list --status ...`) rather than a directory listing.
- Changes are reviewable in git diffs; branch protection on `registry/` is recommended.
