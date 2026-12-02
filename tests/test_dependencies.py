import json

from conftest import findings_for, rule_ids, write_files


def test_npm_manifest_lifecycle_ranges_and_missing_lockfile(tmp_path, scan):
    write_files(tmp_path, {"package.json": {
        "name": "p", "scripts": {"postinstall": "node setup.js", "test": "jest"},
        "dependencies": {"exact": "1.2.3", "ranged": "^2.0.0", "gitdep": "git+https://github.com/a/b.git", "short": "a/b"},
        "devDependencies": {"latest": "latest"},
    }})
    a = scan(tmp_path)
    assert findings_for(a, "DEP-001")[0]["severity"] == "HIGH"
    assert {f["evidence"].split(":")[0] for f in findings_for(a, "DEP-002")} == {'"gitdep"', '"short"'}
    ranged = {f["evidence"].split(":")[0] for f in findings_for(a, "DEP-003")}
    assert ranged == {'"ranged"', '"latest"'}
    assert "DEP-004" in rule_ids(a)
    deps = {d["name"]: d for d in a["facts"]["dependency"]["dependencies"]}
    assert deps["exact"]["direct"] is True and len(deps) == 5
    assert a["facts"]["dependency"]["install_scripts"][0]["script"] == "postinstall"


def test_npm_lockfile_transitive_dependencies(tmp_path, scan):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"name": "p"},
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha512-x"},
        "node_modules/a/node_modules/b": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz",
                                          "integrity": "sha512-y", "hasInstallScript": True},
        "node_modules/c": {"version": "3.0.0", "resolved": "https://evil.example/c.tgz"},
    }}
    write_files(tmp_path, {"package.json": {"dependencies": {"a": "^1.0.0"}}, "package-lock.json": lock})
    a = scan(tmp_path)
    transitive = {d["name"] for d in a["facts"]["dependency"]["dependencies"] if not d["direct"]}
    assert transitive == {"a", "b", "c"}
    assert "DEP-004" not in rule_ids(a)  # lockfile present
    assert findings_for(a, "DEP-003")[0]["severity"] == "LOW"  # range mitigated by lockfile
    assert "b@2.0.0" in findings_for(a, "DEP-006")[0]["description"]
    assert "evil.example" in findings_for(a, "DEP-007")[0]["description"]
    assert findings_for(a, "DEP-008")


def test_python_requirements_and_pyproject(tmp_path, scan):
    write_files(tmp_path, {
        "requirements.txt": "requests==2.32.3\nflask>=2\n--extra-index-url https://pypi.evil.example/simple\n"
                            "git+https://github.com/a/b.git@main#egg=b\n# comment\n-r other.txt\n",
        "pyproject.toml": '[project]\nname="x"\ndependencies=["httpx>=0.27", "pydantic==2.9.2"]\n'
                          '[build-system]\nrequires=["weird"]\nbuild-backend="weird.backend"\n',
        "setup.py": "from setuptools import setup\nsetup()\n",
    })
    a = scan(tmp_path)
    names = {d["name"] for d in a["facts"]["dependency"]["dependencies"]}
    assert {"requests", "flask", "httpx", "pydantic"} <= names
    assert {"DEP-002", "DEP-003", "DEP-005", "DEP-009", "DEP-010"} <= rule_ids(a)
    assert not [f for f in findings_for(a, "DEP-003") if "requests" in f["description"] or "pydantic" in f["description"]]


def test_uv_lock_transitive(tmp_path, scan):
    write_files(tmp_path, {"uv.lock": 'version = 1\n[[package]]\nname = "anyio"\nversion = "4.6.0"\nsource = { registry = "https://pypi.org/simple" }\n'})
    a = scan(tmp_path)
    assert a["facts"]["dependency"]["dependencies"][0]["name"] == "anyio"


def test_unparseable_dependency_file(tmp_path, scan):
    write_files(tmp_path, {"package.json": "{broken", "pyproject.toml": "[[[nope"})
    a = scan(tmp_path)
    assert len(findings_for(a, "DEP-000")) == 2
    assert a["risk"]["completeness"] == "PARTIAL"


def test_vulnerability_lookup_marked_not_assessed_without_tools(tmp_path, scan):
    write_files(tmp_path, {"requirements.txt": "requests==2.32.3\n"})
    a = scan(tmp_path)
    na = findings_for(a, "NA-VULNERABILITY-LOOKUP")
    assert na and na[0]["severity"] == "NOT_ASSESSED"
    assert a["risk"]["completeness"] == "PARTIAL"
    assert "APPROVED" not in a["risk"]["allowed_decisions"]


def test_osv_output_parsing(tmp_path, cfg, monkeypatch):
    """The OSV wrapper maps results to CONFIRMED_VULNERABILITY findings (tool output is simulated)."""
    from auditor.intake.inventory import build_inventory
    from auditor.scanners import external
    from auditor.scanners.base import ScanContext, load_rules

    output = {"results": [{"source": {"path": str(tmp_path / "requirements.txt")}, "packages": [{
        "package": {"name": "requests", "version": "2.0.0", "ecosystem": "PyPI"},
        "vulnerabilities": [{"id": "GHSA-test-0001", "summary": "synthetic"}],
        "groups": [{"ids": ["GHSA-test-0001"], "max_severity": "9.8"}]}]}]}

    class Proc:
        returncode, stdout, stderr = 1, json.dumps(output), ""

    monkeypatch.setattr(external, "_run", lambda argv, timeout, cwd=None: Proc())
    write_files(tmp_path, {"requirements.txt": "requests==2.0.0\n"})
    ctx = ScanContext(root=tmp_path, inventory=build_inventory(tmp_path), rules=load_rules(cfg.rules_dir), config=cfg)
    findings = external.OsvScannerTool().execute("osv-scanner", ctx, tmp_path, 60)
    assert findings[0].severity == "CRITICAL" and findings[0].kind == "CONFIRMED_VULNERABILITY"
    assert findings[0].file == "requirements.txt"


def test_missing_external_tool_is_unavailable_not_failed(tmp_path, cfg, monkeypatch):
    from dataclasses import replace

    from auditor.config import ExternalToolConfig
    from auditor.intake.inventory import build_inventory
    from auditor.scanners import external
    from auditor.scanners.base import ScanContext, load_rules

    monkeypatch.setattr(external.shutil, "which", lambda name: None)
    enabled = replace(cfg, external_tools={"gitleaks": ExternalToolConfig(enabled=True)})
    ctx = ScanContext(root=tmp_path, inventory=build_inventory(tmp_path), rules=load_rules(cfg.rules_dir), config=enabled)
    result = external.GitleaksTool().run(ctx)
    assert result.status == "UNAVAILABLE" and result.mandatory is False
