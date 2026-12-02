# Installation Process

Two separate topics: installing the **auditor**, and installing an **approved plugin**.

## Installing the auditor

```bash
git clone <this repository> plugin-security-auditor && cd plugin-security-auditor
python3.12 -m venv .venv
. .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
auditor --help
```

Optional tools (install from official releases and verify checksums):

| Tool | Purpose | Without it |
|---|---|---|
| OSV-Scanner or Trivy | Known vulnerabilities in dependencies | Vulnerability lookup is `NOT_ASSESSED`. Approval can only be conditional when dependencies exist |
| Gitleaks | Additional secret detection | Built-in secret rules still run |
| Semgrep | Additional code patterns | Built-in rules still run |
| gh | Publishing GitHub issues | `publish-issues` fails. Other commands unaffected |

Configuration: copy `auditor.yaml.example` to `auditor.yaml` and adjust (`allowed_hosts`, directories, tool settings).
Keep `allow_local_repositories: false` in production.

Repository protection (recommended): require pull-request review for changes to `registry/`, `reviews/`, `rules/`
and `.github/workflows/`. The registry is the source of truth for decisions.

## Installing an approved plugin

The auditor does not install plugins. A human does, and only the approved commit.

### Preconditions

```bash
auditor registry show --plugin <name>
```
- `status` is `APPROVED` or `CONDITIONALLY_APPROVED` (or `UPDATE_PENDING`, in which case the **previous** approved commit
  is the one to install);
- note `approval.commit` (full SHA) and any `approval.conditions`.

### Recommended method: internal mirror at the approved commit

Pointing Claude Code at the vendor's repository or a mutable tag means the content can change after approval.
Prefer a controlled copy:

1. Create (or update) an internal repository mirroring the plugin, containing exactly the approved commit:
   ```bash
   git clone https://github.com/vendor/plugin && cd plugin
   git checkout --detach <approved SHA>
   git push <internal remote> <approved SHA>:refs/heads/approved
   git push <internal remote> <approved SHA>:refs/tags/approved-<sha12>
   ```
   Do not run any install or build scripts while doing this.
2. Publish it through an internal Claude Code plugin marketplace that references the internal repository.
   (Consult the Claude Code plugin documentation for your version for the exact marketplace format and
   any commit-pinning options it supports.)
3. Users install from the internal marketplace, e.g. `/plugin install <name>@<internal-marketplace>`.
4. Apply the approval conditions (e.g. scoped credentials only, specific MCP servers disabled).

### Verify and record

On a representative machine, locate the installed plugin directory and run:

```bash
auditor verify-install --plugin <name> --path <installed plugin directory>
auditor record-install --plugin <name> --commit <approved SHA> --actor <installer id> --note "<method / scope>"
```

`verify-install` must report `match: True`. Investigate any `missing`, `unexpected` or `modified` files before
recording the installation: they mean the installed content is not what was reviewed.

### Removal

```bash
auditor record-uninstall --plugin <name> --actor <id> --reason "<why>"
```
