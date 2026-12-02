# Contributing

Contributions are welcome, especially new detection rules for attack patterns seen in real plugins, skills and MCP servers.

## Ground rules

- **Never commit real secrets, real corporate data or copies of third-party plugins.** Tests use synthetic fixtures.
  Build token-shaped strings at runtime (see `tests/conftest.py`) so the repository itself contains no secret-shaped literals.
- **Never add code that executes plugin content.** The auditor is static-only by design ([ADR-0001](docs/adr/0001-static-analysis-without-execution.md)).
- **Do not commit personal data.** No real names, e-mails or machine paths in reports, registry entries or examples.
  Use `--actor`/`--reviewer` with a role or handle, or set `AUDITOR_ACTOR`.
- Keep runtime dependencies minimal (currently PyYAML and jsonschema).
- Documentation must describe implemented behaviour only.

## Development setup

```bash
python3.12 -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Adding a detection rule

1. Add the rule to the matching file in `rules/` (`script`, `secrets` or `network` scanner). The schema is
   `auditor/registry/schemas/rules.schema.json`, and an invalid rule file stops every scan (fail closed).
2. Choose `severity`, `kind` (`SUSPICIOUS_PATTERN` vs `POTENTIAL_RISK` …) and `confidence` honestly. Prefer
   `POTENTIAL_RISK`/LOW for common, usually-benign patterns. Context rules escalate them when it matters.
3. Keep the regex linear (no nested quantifiers). Lines are capped at 4000 characters.
4. Add a positive **and** a negative synthetic test case in `tests/`.
5. Run `pytest`.

## Pull requests

- One topic per PR, with tests.
- Describe what the change detects (or stops detecting) and why.
- Changes to `SECURITY_POLICY.md`, the registry schema or `.github/workflows/` need a clear security rationale.
- Regenerate the examples (`python examples/generate_examples.py`) if report output changes.

## Reporting a vulnerability in the auditor

Do not open a public issue for vulnerabilities in the auditor itself (e.g. a way to make it execute plugin code or
leak credentials). Use GitHub's private vulnerability reporting for this repository.
