"""Static file inventory and Claude Code component identification.

The inventory never follows symlinks and never executes anything. Each file is
hashed (SHA-256) so that update reviews can compare exact content.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

CODE_EXTENSIONS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".rb", ".pl", ".go", ".rs", ".java", ".kt",
    ".php", ".lua", ".swift", ".cs", ".vbs",
}
MARKDOWN_EXTENSIONS = {".md", ".mdx", ".markdown", ".txt", ".rst"}
CONFIG_EXTENSIONS = {".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml"}
ARCHIVE_EXTENSIONS = {
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".war",
    ".egg", ".crx", ".vsix", ".nupkg", ".deb", ".rpm", ".dmg", ".pkg", ".msi",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".node", ".wasm", ".pyc", ".class", ".o", ".a"}

DEPENDENCY_MANIFESTS = {
    "package.json", "requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile",
    "go.mod", "Cargo.toml", "Gemfile", "pom.xml", "build.gradle", "composer.json", "deno.json",
}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "poetry.lock", "uv.lock", "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock",
    "deno.lock",
}
INSTALL_SCRIPT_NAMES = {
    "install.sh", "setup.sh", "bootstrap.sh", "install.ps1", "setup.ps1", "install.bat", "install.cmd",
    "setup.py", "makefile", "justfile", "postinstall.js", "preinstall.js", "install.js",
}
LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/v1"
DOC_DIRS = ("docs/", "doc/", "examples/", "example/")
TEST_DIRS = ("tests/", "test/", "__tests__/", "spec/", "fixtures/", "testdata/")


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: str | None
    mode: str | None = None
    roles: list[str] = field(default_factory=list)
    text_class: str = "other"  # code | markdown | config | other
    is_binary: bool = False
    symlink_target: str | None = None


@dataclass
class Inventory:
    files: dict[str, FileEntry] = field(default_factory=dict)
    components: dict[str, list[str]] = field(default_factory=dict)
    detected_types: list[str] = field(default_factory=list)
    truncated: bool = False
    total_bytes: int = 0

    def add_role(self, path: str, role: str) -> None:
        entry = self.files.get(path)
        if entry is not None and role not in entry.roles:
            entry.roles.append(role)
            entry.roles.sort()
        bucket = self.components.setdefault(role, [])
        if path not in bucket:
            bucket.append(path)
            bucket.sort()

    def paths_with_role(self, role: str) -> list[str]:
        return list(self.components.get(role, []))

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_count": len(self.files),
            "total_bytes": self.total_bytes,
            "truncated": self.truncated,
            "detected_types": self.detected_types,
            "components": {k: v for k, v in sorted(self.components.items())},
            "files": [asdict(self.files[p]) for p in sorted(self.files)],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Inventory":
        inv = cls(
            components={k: list(v) for k, v in data.get("components", {}).items()},
            detected_types=list(data.get("detected_types", [])),
            truncated=bool(data.get("truncated", False)),
            total_bytes=int(data.get("total_bytes", 0)),
        )
        for raw in data.get("files", []):
            entry = FileEntry(**raw)
            inv.files[entry.path] = entry
        return inv


def text_class_for(path: str) -> str:
    p = PurePosixPath(path)
    suffix = p.suffix.lower()
    name = p.name.lower()
    if suffix in CODE_EXTENSIONS or name in {"makefile", "justfile", "dockerfile"}:
        return "code"
    if suffix in MARKDOWN_EXTENSIONS:
        return "markdown"
    if suffix in CONFIG_EXTENSIONS or name.startswith(".env") or name in {".npmrc", ".pypirc", ".gitmodules", ".gitattributes"}:
        return "config"
    return "other"


def is_test_or_doc_path(path: str) -> bool:
    lowered = "/" + path.lower()
    return any(f"/{d}" in lowered for d in TEST_DIRS + DOC_DIRS)


def _hash_file(path: Path) -> tuple[str, bool, bytes]:
    digest = hashlib.sha256()
    head = b""
    with path.open("rb") as fh:
        first = True
        for chunk in iter(lambda: fh.read(65536), b""):
            if first:
                head = chunk[:8192]
                first = False
            digest.update(chunk)
    return digest.hexdigest(), b"\x00" in head, head


def build_inventory(root: Path, git_modes: dict[str, str] | None = None, max_files: int = 20_000) -> Inventory:
    """Walk ``root`` (without following symlinks) and classify every file."""
    root = root.resolve()
    git_modes = git_modes or {}
    inv = Inventory()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = sorted(d for d in dirnames if not (rel_dir == "." and d == ".git"))
        # directory symlinks are not descended (followlinks=False) but must be recorded
        for d in list(dirnames):
            full = Path(dirpath) / d
            if full.is_symlink():
                rel = (full.relative_to(root)).as_posix()
                inv.files[rel] = FileEntry(path=rel, size=0, sha256=None, mode="120000",
                                           symlink_target=os.readlink(full))
                dirnames.remove(d)
        for filename in sorted(filenames):
            if rel_dir == "." and filename == ".git":  # git worktree pointer file, not plugin content
                continue
            if len(inv.files) >= max_files:
                inv.truncated = True
                break
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            mode = git_modes.get(rel)
            if full.is_symlink():
                inv.files[rel] = FileEntry(path=rel, size=0, sha256=None, mode="120000",
                                           symlink_target=os.readlink(full))
                continue
            size = full.stat().st_size
            sha, is_binary, head = _hash_file(full)
            entry = FileEntry(path=rel, size=size, sha256=sha, mode=mode,
                              text_class=text_class_for(rel), is_binary=is_binary)
            if mode == "120000":  # git symlink checked out as a plain file (core.symlinks=false)
                entry.symlink_target = full.read_text("utf-8", errors="replace")[:500]
            if head.startswith(LFS_POINTER_PREFIX):
                entry.roles.append("lfs_pointer")
            elif not is_binary and head.startswith(b"#!") and entry.text_class == "other":
                entry.text_class = "code"
            inv.files[rel] = entry
            inv.total_bytes += size

    # gitlinks (submodules) have no files in the worktree
    for rel, mode in git_modes.items():
        if mode == "160000":
            inv.files[rel] = FileEntry(path=rel, size=0, sha256=None, mode=mode)

    _classify(inv)
    return inv


def _classify(inv: Inventory) -> None:
    for path, entry in list(inv.files.items()):
        p = PurePosixPath(path)
        name = p.name
        lname = name.lower()
        parts = p.parts

        for role in list(entry.roles):
            inv.add_role(path, role)
        if entry.mode == "120000":
            inv.add_role(path, "symlink")
            continue
        if entry.mode == "160000":
            inv.add_role(path, "submodule")
            continue

        if path == ".claude-plugin/plugin.json":
            inv.add_role(path, "plugin_manifest")
        elif path == ".claude-plugin/marketplace.json":
            inv.add_role(path, "marketplace_manifest")
        if name == ".mcp.json" or fnmatch.fnmatch(lname, "*mcp*.json") and "lock" not in lname:
            inv.add_role(path, "mcp_config")
        if lname == "hooks.json" or (len(parts) >= 2 and parts[-2] == "hooks" and lname.endswith(".json")):
            inv.add_role(path, "hooks_config")
        if path in (".claude/settings.json", ".claude/settings.local.json"):
            inv.add_role(path, "claude_settings")
        if name == ".lsp.json":
            inv.add_role(path, "lsp_config")
        if lname == "skill.md":
            inv.add_role(path, "skill")
        elif "skills" in parts[:-1]:
            inv.add_role(path, "skill_resource")
        if lname.endswith(".md") and "commands" in parts[:-1]:
            inv.add_role(path, "command")
        if lname.endswith(".md") and "agents" in parts[:-1]:
            inv.add_role(path, "agent")
        if lname.endswith(".md") and "output-styles" in parts[:-1]:
            inv.add_role(path, "output_style")
        if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "workflows":
            inv.add_role(path, "ci_workflow")

        if entry.text_class == "code" or entry.mode == "100755":
            inv.add_role(path, "script")
        if entry.mode == "100755":
            inv.add_role(path, "executable")
        if name in DEPENDENCY_MANIFESTS or fnmatch.fnmatch(lname, "requirements*.txt"):
            inv.add_role(path, "dependency_manifest")
        if name in LOCKFILES:
            inv.add_role(path, "lockfile")
        if lname in INSTALL_SCRIPT_NAMES:
            inv.add_role(path, "install_script")
        if name == ".gitmodules":
            inv.add_role(path, "submodule_declaration")
        if name == ".gitattributes":
            inv.add_role(path, "gitattributes")
        if lname.startswith(".env") and lname not in {".env.example", ".env.sample", ".env.template"}:
            inv.add_role(path, "env_file")
        if lname in {".npmrc", ".pypirc", ".netrc", ".yarnrc", ".yarnrc.yml", "pip.conf"}:
            inv.add_role(path, "package_registry_config")

        suffixes = "".join(s.lower() for s in p.suffixes[-2:])
        if p.suffix.lower() in ARCHIVE_EXTENSIONS or suffixes in {".tar.gz", ".tar.xz", ".tar.bz2"}:
            inv.add_role(path, "archive")
        elif p.suffix.lower() in BINARY_EXTENSIONS or (entry.is_binary and entry.text_class != "other"):
            inv.add_role(path, "binary")
        elif entry.is_binary and p.suffix.lower() not in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".pdf", ".woff", ".woff2", ".ttf"}:
            inv.add_role(path, "binary")

        if not entry.roles and (entry.text_class == "markdown" or is_test_or_doc_path(path) or lname in {"license", "license.txt", "notice"}):
            inv.add_role(path, "documentation")

    types = []
    if "plugin_manifest" in inv.components:
        types.append("claude_code_plugin")
    if "marketplace_manifest" in inv.components:
        types.append("plugin_marketplace")
    if "skill" in inv.components:
        types.append("skill")
    if "mcp_config" in inv.components:
        types.append("mcp_server_configuration")
    if "hooks_config" in inv.components:
        types.append("hooks")
    if not types:
        types.append("unrecognized")
    inv.detected_types = types
