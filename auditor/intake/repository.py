"""Repository URL validation and hardened, non-executing git operations.

Security properties:

* Only ``https://`` URLs on an explicit host allowlist are accepted (local
  repositories only when ``allow_local_repositories`` is enabled, for testing).
* git is invoked with an argv list (never a shell), with ``--`` before
  user-controlled positional arguments.
* git runs with a scrubbed environment: no tokens or cloud credentials from the
  caller's environment are inherited, user/system git config is ignored, and
  interactive credential prompts are disabled.
* Submodules are not fetched, Git LFS content is not downloaded, repository
  hooks are disabled, symlinks are checked out as plain files containing the
  link target, and checkout is protected against NTFS/HFS path tricks.
* Nothing from the repository is ever executed.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from auditor.config import AuditorConfig
from auditor.intake.metadata import SHORT_SHA_RE, IntakeValidationError, validate_git_ref
from auditor.log import get_logger

log = get_logger("intake.repository")

_URL_MAX = 512
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
_ENV_PASSTHROUGH = (
    "PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT",
    "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
)


class RepositoryError(Exception):
    """Raised when a repository cannot be fetched or a reference cannot be resolved."""


def validate_repo_url(url: str, allowed_hosts: tuple[str, ...], allow_local: bool = False) -> str:
    """Validate and normalise a repository URL. Returns the canonical form."""
    if not isinstance(url, str) or not url or len(url) > _URL_MAX:
        raise IntakeValidationError("repository URL is empty or too long")
    if url.startswith("-") or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise IntakeValidationError("repository URL contains forbidden characters")

    if allow_local and (url.startswith("file://") or not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url)):
        local = Path(url[len("file://"):] if url.startswith("file://") else url).resolve()
        if not local.is_dir():
            raise IntakeValidationError(f"local repository not found: {local}")
        return local.as_posix()

    parts = urlsplit(url)
    if parts.scheme != "https":
        raise IntakeValidationError("only https:// repository URLs are accepted")
    if parts.username or parts.password or "@" in parts.netloc:
        raise IntakeValidationError("repository URL must not contain credentials")
    if parts.query or parts.fragment:
        raise IntakeValidationError("repository URL must not contain a query string or fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise IntakeValidationError("repository URL has an invalid port") from exc
    if port not in (None, 443):
        raise IntakeValidationError("repository URL must use the default https port")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise IntakeValidationError(
            f"repository host {host!r} is not in the allowlist ({', '.join(allowed_hosts)})"
        )

    path = parts.path.rstrip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]
    segments = [s for s in path.split("/") if s != ""]
    if not 2 <= len(segments) <= 6 or path.count("//"):
        raise IntakeValidationError("repository URL must look like https://host/owner/repository")
    for segment in segments:
        if segment in (".", "..") or not _PATH_SEGMENT_RE.fullmatch(segment):
            raise IntakeValidationError(f"invalid repository path segment: {segment!r}")
    return f"https://{host}/{'/'.join(segments)}"


@dataclass(frozen=True)
class ResolvedRef:
    requested: str
    resolved_ref: str
    commit: str


@dataclass(frozen=True)
class CommitMetadata:
    commit: str
    committed_at: str
    author: str
    subject: str


class Workspace:
    """An isolated temporary directory under the configured work dir."""

    def __init__(self, config: AuditorConfig, label: str) -> None:
        config.work_dir.mkdir(parents=True, exist_ok=True)
        self.path = Path(tempfile.mkdtemp(prefix=f"{label}-", dir=config.work_dir))
        self.keep = config.keep_workspaces
        (self.path / "empty-hooks").mkdir()
        self.empty_gitconfig = self.path / "empty.gitconfig"
        self.empty_gitconfig.write_text("", "utf-8")

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *exc: object) -> None:
        if self.keep:
            log.info("workspace kept", extra={"path": str(self.path)})
            return
        remove_tree(self.path)


def remove_tree(path: Path) -> None:
    def onexc(func, p, _exc):  # git objects are read-only on Windows
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if path.exists():
        shutil.rmtree(path, onexc=onexc)


class GitClient:
    """Thin wrapper around the git CLI with hardened defaults."""

    def __init__(self, workspace: Workspace, config: AuditorConfig) -> None:
        self.workspace = workspace
        self.config = config
        if shutil.which("git") is None:
            raise RepositoryError("git executable not found on PATH")

    def _env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k in _ENV_PASSTHROUGH}
        env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "",
                "SSH_ASKPASS": "",
                "GIT_LFS_SKIP_SMUDGE": "1",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(self.workspace.empty_gitconfig),
                "HOME": str(self.workspace.path),
                "USERPROFILE": str(self.workspace.path),
            }
        )
        return env

    def _base(self) -> list[str]:
        file_proto = "always" if self.config.allow_local_repositories else "never"
        settings = {
            "core.hooksPath": str(self.workspace.path / "empty-hooks"),
            "core.symlinks": "false",
            "core.fsmonitor": "false",
            "core.protectNTFS": "true",
            "core.protectHFS": "true",
            "core.longpaths": "true",
            "core.autocrlf": "false",
            "protocol.allow": "never",
            "protocol.https.allow": "always",
            "protocol.file.allow": file_proto,
            "transfer.fsckObjects": "true",
            "submodule.recurse": "false",
            "credential.helper": "",
            "advice.detachedHead": "false",
        }
        args = ["git"]
        for key, value in settings.items():
            args += ["-c", f"{key}={value}"]
        return args

    def run(self, args: list[str], cwd: Path | None = None, timeout: int | None = None) -> str:
        cmd = self._base() + args
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                env=self._env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout or self.config.clone_timeout_seconds,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            raise RepositoryError(f"git {args[0]} timed out") from exc
        if proc.returncode != 0:
            raise RepositoryError(f"git {args[0]} failed: {proc.stderr.strip()[:500]}")
        return proc.stdout

    def clone(self, url: str) -> Path:
        dest = self.workspace.path / "repo"
        self.run(["clone", "--no-checkout", "--no-recurse-submodules", "--quiet", "--", url, str(dest)])
        size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
        if size > self.config.max_repo_bytes:
            raise RepositoryError(f"repository exceeds size limit ({size} bytes)")
        return dest

    def resolve(self, repo: Path, requested: str) -> ResolvedRef:
        validate_git_ref(requested)
        candidates: list[str] = []
        if SHORT_SHA_RE.fullmatch(requested):
            candidates.append(requested)
        candidates.append(f"refs/tags/{requested}")
        if not requested.startswith("v"):
            candidates.append(f"refs/tags/v{requested}")
        candidates.append(f"refs/remotes/origin/{requested}")
        for candidate in candidates:
            try:
                sha = self.run(["rev-parse", "--verify", "--quiet", "--end-of-options", f"{candidate}^{{commit}}"], cwd=repo).strip()
            except RepositoryError:
                continue
            if sha:
                return ResolvedRef(requested=requested, resolved_ref=candidate, commit=sha)
        raise RepositoryError(f"version {requested!r} not found as tag, branch or commit")

    def checkout(self, repo: Path, commit: str, name: str) -> Path:
        dest = self.workspace.path / name
        self.run(["worktree", "add", "--detach", "--quiet", "--", str(dest), commit], cwd=repo)
        head = self.run(["rev-parse", "HEAD"], cwd=dest).strip()
        if head != commit:
            raise RepositoryError(f"checked out commit {head} does not match expected {commit}")
        return dest

    def file_modes(self, worktree: Path) -> dict[str, str]:
        out = self.run(["ls-files", "-s", "-z"], cwd=worktree)
        modes: dict[str, str] = {}
        for record in out.split("\0"):
            if not record:
                continue
            meta, _, path = record.partition("\t")
            modes[path] = meta.split(" ")[0]
        return modes

    def commit_metadata(self, repo: Path, commit: str) -> CommitMetadata:
        out = self.run(["log", "-1", "--format=%H%x1f%cI%x1f%an%x1f%s", commit, "--"], cwd=repo)
        sha, committed_at, author, subject = (out.strip().split("\x1f") + ["", "", "", ""])[:4]
        return CommitMetadata(commit=sha, committed_at=committed_at, author=author[:200], subject=subject[:200])

    def ls_remote(self, url: str) -> dict[str, str]:
        """Return ref -> commit for remote tags and branches (annotated tags peeled)."""
        out = self.run(["ls-remote", "--tags", "--heads", "--", url], timeout=120)
        refs: dict[str, str] = {}
        peeled: dict[str, str] = {}
        for line in out.splitlines():
            sha, _, ref = line.partition("\t")
            if ref.endswith("^{}"):
                peeled[ref[:-3]] = sha
            elif ref:
                refs[ref] = sha
        refs.update(peeled)
        return refs
