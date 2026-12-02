# ADR-0003: CI monitoring does not write to the repository

- Status: Accepted
- Date: 2026-12-01

## Context
Persisting `UPDATE_PENDING` from CI would need `contents: write` (or `pull-requests: write`) in a job that processes
untrusted plugin repositories. A compromised step could then modify the registry, rules or workflows.

## Decision
The monitoring job runs with `contents: read` and no secrets. It uploads its summary and reports as an artifact.
A separate job with `issues: write` (and no access to plugin repositories beyond the generated reports) opens or
comments on issues. Reviewers persist the state locally with `auditor review-update` and commit through a reviewed
pull request.

## Consequences
- The registry shows `UPDATE_PENDING` only after a reviewer acts on the issue; the issue is the signal in the meantime.
- If automated persistence is later desired, use a pull request from a dedicated job, never a direct push.
