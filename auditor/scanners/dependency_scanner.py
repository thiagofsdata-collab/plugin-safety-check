"""Dependency inventory and supply-chain checks.

Parses manifests and lockfiles statically (never invokes package managers):

* npm: package.json, package-lock.json / npm-shrinkwrap.json (v2/v3)
* Python: requirements*.txt, pyproject.toml (PEP 621 + Poetry), uv.lock, poetry.lock, setup.py presence

Reports lifecycle/install scripts, unpinned or non-registry sources, missing
lockfiles and transitive packages with install scripts. Known-vulnerability
lookup is delegated to OSV-Scanner / Trivy (see external.py).
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath
from typing import Any

from auditor.models import Category, Confidence, Finding, FindingKind, ScannerResult, ScannerStatus, Severity
from auditor.scanners.base import ScanContext, line_number, sanitize_evidence

NAME = "dependency"
NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish")
_NPM_EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_NON_REGISTRY = re.compile(r"^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:|[\w.-]+/[\w.-]+(?:#.*)?$)")
_PY_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


class DependencyScanner:
    name = NAME

    def run(self, ctx: ScanContext) -> ScannerResult:
        self.ctx = ctx
        self.findings: list[Finding] = []
        self.deps: list[dict[str, Any]] = []
        self.install_scripts: list[dict[str, str]] = []
        inv = ctx.inventory
        manifests = inv.paths_with_role("dependency_manifest")
        lockfiles = inv.paths_with_role("lockfile")

        for rel in manifests + lockfiles:
            name = PurePosixPath(rel).name
            text = ctx.read_text(rel)
            if text is None:
                continue
            try:
                if name == "package.json":
                    self._package_json(rel, text, lockfiles)
                elif name in ("package-lock.json", "npm-shrinkwrap.json"):
                    self._package_lock(rel, text)
                elif name.lower().startswith("requirements") and name.endswith(".txt"):
                    self._requirements(rel, text)
                elif name == "pyproject.toml":
                    self._pyproject(rel, text, lockfiles)
                elif name in ("uv.lock", "poetry.lock"):
                    self._toml_lock(rel, text, "pypi")
                elif name == "setup.py":
                    self._add(Severity.MEDIUM, "DEP-005", FindingKind.POTENTIAL_RISK,
                              "setup.py executes arbitrary Python code when the package is built or installed.",
                              "Installing the plugin's Python package runs this script with the user's privileges.",
                              "Review setup.py fully. Prefer declarative pyproject.toml metadata.", rel)
                    self.install_scripts.append({"file": rel, "script": "setup.py"})
                else:
                    ctx.coverage_gaps.append({"file": rel, "reason": "dependency manifest format not parsed (inventory only)"})
            except (ValueError, tomllib.TOMLDecodeError, RecursionError, AttributeError, TypeError) as exc:
                self._add(Severity.MEDIUM, "DEP-000", FindingKind.MISSING_ASSESSMENT,
                          f"Dependency file could not be parsed ({type(exc).__name__}); dependencies declared in it are not assessed.",
                          "Unknown dependencies may be installed.", "Inspect the file manually.", rel)

        self.deps.sort(key=lambda d: (d["ecosystem"], d["name"], d["direct"] is False, d["source_file"]))
        facts = {
            "dependencies": self.deps,
            "install_scripts": self.install_scripts,
            "dependency_files": sorted(manifests + lockfiles),
        }
        return ScannerResult(scanner=NAME, status=ScannerStatus.COMPLETED, findings=self.findings, facts=facts)

    def _add(self, severity, rule_id, kind, description, impact, recommendation, file=None, line=None, evidence="",
             category=Category.DEPENDENCY, confidence=Confidence.HIGH) -> None:
        self.findings.append(Finding(rule_id=rule_id, severity=severity, category=str(category), kind=kind,
                                     confidence=confidence, description=description, potential_impact=impact,
                                     recommendation=recommendation, file=file, line=line,
                                     evidence=sanitize_evidence(evidence), scanner=NAME))

    def _dep(self, ecosystem, name, spec, rel, direct, version=None, resolved=None) -> None:
        self.deps.append({"ecosystem": ecosystem, "name": str(name)[:200], "spec": str(spec)[:200],
                          "version": version, "direct": direct, "source_file": rel,
                          **({"resolved": str(resolved)[:300]} if resolved else {})})

    # -------------------------------------------------------------------- npm
    def _package_json(self, rel: str, text: str, lockfiles: list[str]) -> None:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("package.json is not an object")
        directory = str(PurePosixPath(rel).parent)
        has_lock = any(str(PurePosixPath(l).parent) == directory and PurePosixPath(l).name in
                       ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb") for l in lockfiles)
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        for hook in NPM_LIFECYCLE:
            if isinstance(scripts.get(hook), str):
                self.install_scripts.append({"file": rel, "script": hook, "command": scripts[hook][:300]})
                self._add(Severity.HIGH, "DEP-001", FindingKind.SUSPICIOUS_PATTERN,
                          f"package.json defines an npm '{hook}' lifecycle script that runs automatically on install.",
                          "Arbitrary commands execute during 'npm install' before any code review gate at runtime.",
                          "Review the script. Install with --ignore-scripts where possible.",
                          rel, line_number(text, f'"{hook}"'), f"{hook}: {scripts[hook]}", category=Category.SUPPLY_CHAIN)
        count = 0
        for section in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                spec = str(spec)
                count += 1
                self._dep("npm", name, spec, rel, True)
                line = line_number(text, f'"{name}"')
                if _NON_REGISTRY.match(spec):
                    self._add(Severity.MEDIUM, "DEP-002", FindingKind.POTENTIAL_RISK,
                              f"npm dependency '{name}' is installed from a non-registry source ({spec[:80]}).",
                              "Git/URL/file dependencies bypass registry integrity metadata and can change without a version bump.",
                              "Require a registry release pinned to an exact version, or review the referenced source at a fixed commit.",
                              rel, line, f'"{name}": "{spec}"', category=Category.SUPPLY_CHAIN)
                elif not _NPM_EXACT.match(spec) and section != "peerDependencies":
                    self._add(Severity.MEDIUM if not has_lock else Severity.LOW, "DEP-003", FindingKind.POTENTIAL_RISK,
                              f"npm dependency '{name}' uses a version range ({spec[:40]}){'' if has_lock else ' and no lockfile is present'}.",
                              "A different (possibly malicious) version may be installed than the one reviewed.",
                              "Pin exact versions and ship a lockfile.", rel, line, f'"{name}": "{spec}"')
        if count and not has_lock:
            self._add(Severity.MEDIUM, "DEP-004", FindingKind.POTENTIAL_RISK,
                      "package.json declares dependencies but no lockfile is committed; transitive dependencies cannot be determined.",
                      "Installs are not reproducible and transitive packages are unreviewed.",
                      "Require a committed lockfile.", rel)

    def _package_lock(self, rel: str, text: str) -> None:
        data = json.loads(text)
        packages = data.get("packages") if isinstance(data, dict) else None
        if not isinstance(packages, dict):
            self.ctx.coverage_gaps.append({"file": rel, "reason": "lockfileVersion 1 is not parsed for transitive dependencies"})
            return
        with_scripts, foreign, missing_integrity = [], [], []
        for path, meta in sorted(packages.items()):
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            self._dep("npm", name, meta.get("version", ""), rel, False, version=meta.get("version"), resolved=meta.get("resolved"))
            if meta.get("hasInstallScript"):
                with_scripts.append(f"{name}@{meta.get('version')}")
            resolved = str(meta.get("resolved") or "")
            if resolved and not resolved.startswith("https://registry.npmjs.org/"):
                foreign.append(f"{name} -> {resolved[:80]}")
            if resolved and not meta.get("integrity"):
                missing_integrity.append(name)
        if with_scripts:
            self._add(Severity.MEDIUM, "DEP-006", FindingKind.POTENTIAL_RISK,
                      f"{len(with_scripts)} locked package(s) run install scripts: {', '.join(with_scripts[:10])}{' ...' if len(with_scripts) > 10 else ''}.",
                      "Transitive packages execute code during installation.",
                      "Review these packages or install with --ignore-scripts.", rel, category=Category.SUPPLY_CHAIN)
        if foreign:
            self._add(Severity.MEDIUM, "DEP-007", FindingKind.POTENTIAL_RISK,
                      f"{len(foreign)} locked package(s) resolve outside registry.npmjs.org: {', '.join(foreign[:5])}.",
                      "Packages from alternative registries or URLs may bypass corporate controls (dependency confusion).",
                      "Verify each source.", rel, category=Category.SUPPLY_CHAIN)
        if missing_integrity:
            self._add(Severity.LOW, "DEP-008", FindingKind.POTENTIAL_RISK,
                      f"{len(missing_integrity)} locked package(s) lack an integrity hash: {', '.join(missing_integrity[:10])}.",
                      "Tampered tarballs would not be detected at install time.", "Regenerate the lockfile with integrity data.",
                      rel, category=Category.SUPPLY_CHAIN)

    # ----------------------------------------------------------------- Python
    def _python_req(self, rel: str, text: str, raw: str, origin: str) -> None:
        req = raw.split(";", 1)[0].strip()
        if not req:
            return
        if re.match(r"^(?:git\+|https?://|file:)", req) or " @ " in req:
            name = req.split(" @ ", 1)[0].strip() if " @ " in req else req
            self._dep("pypi", name, req, rel, True)
            self._add(Severity.MEDIUM, "DEP-002", FindingKind.POTENTIAL_RISK,
                      f"Python dependency installed from a direct URL/VCS reference ({req[:80]}).",
                      "Bypasses the package index and can change without a version change.",
                      "Pin to a reviewed commit/hash or use a registry release.", rel, line_number(text, raw[:40]), req,
                      category=Category.SUPPLY_CHAIN)
            return
        m = _PY_REQ.match(req)
        if not m:
            return
        name, spec = m.group(1), m.group(3).strip()
        exact = bool(re.fullmatch(r"===?\s*[\w.!+*-]+", spec)) and "*" not in spec
        self._dep("pypi", name, spec or "*", rel, True, version=spec.lstrip("=").strip() if exact else None)
        if not exact:
            self._add(Severity.LOW if origin == "pyproject" else Severity.MEDIUM, "DEP-003", FindingKind.POTENTIAL_RISK,
                      f"Python dependency '{name}' is not pinned to an exact version ({spec or 'any version'}).",
                      "A different version than the one reviewed may be installed.",
                      "Pin exact versions (==) with hashes, or ship a lockfile.", rel, line_number(text, raw[:40]), req)

    def _requirements(self, rel: str, text: str) -> None:
        for raw in text.splitlines():
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"^(?:-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)\b", line):
                self._add(Severity.MEDIUM, "DEP-009", FindingKind.POTENTIAL_RISK,
                          f"requirements file changes the package index ({line[:80]}).",
                          "Packages may be resolved from an untrusted index (dependency confusion).",
                          "Verify the index and remove --extra-index-url where possible.", rel, line_number(text, raw), line,
                          category=Category.SUPPLY_CHAIN)
                continue
            if line.startswith(("-r", "--requirement", "-c", "--constraint")):
                continue
            if line.startswith(("-e", "--editable")):
                self._python_req(rel, text, line.split(None, 1)[-1], "requirements")
                continue
            self._python_req(rel, text, line.split(" --hash", 1)[0], "requirements")

    def _pyproject(self, rel: str, text: str, lockfiles: list[str]) -> None:
        data = tomllib.loads(text)
        project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
        for raw in project.get("dependencies") or []:
            self._python_req(rel, text, str(raw), "pyproject")
        for group in (project.get("optional-dependencies") or {}).values():
            for raw in group or []:
                self._python_req(rel, text, str(raw), "pyproject")
        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
        for name, spec in (poetry.get("dependencies") or {}).items():
            if name.lower() != "python":
                self._dep("pypi", name, spec if isinstance(spec, str) else json.dumps(spec), rel, True)
        build = data.get("build-system", {}) if isinstance(data.get("build-system"), dict) else {}
        backend = build.get("build-backend")
        if backend:
            self.install_scripts.append({"file": rel, "script": f"build-backend {backend}"})
            if not backend.startswith(("setuptools", "hatchling", "flit_core", "poetry.core", "pdm.backend", "maturin", "uv_build")):
                self._add(Severity.MEDIUM, "DEP-010", FindingKind.POTENTIAL_RISK,
                          f"pyproject.toml uses an uncommon build backend '{backend}'.",
                          "The build backend executes code when the package is built or installed.",
                          "Verify the backend package and its version.", rel, line_number(text, "build-backend"), str(backend),
                          category=Category.SUPPLY_CHAIN)

    def _toml_lock(self, rel: str, text: str, ecosystem: str) -> None:
        data = tomllib.loads(text)
        for pkg in data.get("package") or []:
            if not isinstance(pkg, dict) or "name" not in pkg:
                continue
            source = pkg.get("source")
            resolved = None
            if isinstance(source, dict):
                resolved = source.get("registry") or source.get("git") or source.get("url") or source.get("path")
            self._dep(ecosystem, pkg["name"], pkg.get("version", ""), rel, False, version=pkg.get("version"), resolved=resolved)
