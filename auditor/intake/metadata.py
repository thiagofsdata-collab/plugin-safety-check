"""Validation of user-supplied intake metadata.

Plugin names are used to build filesystem paths (registry entries, review
folders), so they are restricted to a conservative slug format.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PLUGIN_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$")
GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$")
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SHORT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")
PERMISSION_RE = re.compile(r"^[\w.:*()/ @,\[\]-]{1,200}$")
_FREE_TEXT_MAX = 2000


class IntakeValidationError(ValueError):
    """Raised when intake metadata is invalid."""


def validate_plugin_name(name: str) -> str:
    if not isinstance(name, str) or not PLUGIN_NAME_RE.fullmatch(name) or ".." in name:
        raise IntakeValidationError(
            "plugin name must be 1-64 chars of lowercase letters, digits, '.', '_' or '-', "
            "starting and ending with a letter or digit"
        )
    return name


def validate_git_ref(ref: str) -> str:
    """Validate a version / tag / branch / commit reference supplied by a user.

    The ref is always passed to git as a separate argv element after option
    parsing has ended, but it is still restricted to reject option injection
    (leading '-'), revision-range syntax and reflog syntax.
    """
    if (
        not isinstance(ref, str)
        or not GIT_REF_RE.fullmatch(ref)
        or ".." in ref
        or "//" in ref
        or ref.endswith((".lock", "/", "."))
        or "@{" in ref
    ):
        raise IntakeValidationError(f"invalid version / git reference: {ref!r}")
    return ref


def validate_commit_sha(sha: str) -> str:
    if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
        raise IntakeValidationError("commit must be a full 40 (or 64) character lowercase hex SHA")
    return sha


def validate_free_text(value: str | None, field_name: str, required: bool = False) -> str:
    value = (value or "").strip()
    if required and not value:
        raise IntakeValidationError(f"{field_name} is required")
    if len(value) > _FREE_TEXT_MAX:
        raise IntakeValidationError(f"{field_name} exceeds {_FREE_TEXT_MAX} characters")
    if any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise IntakeValidationError(f"{field_name} contains control characters")
    return value


def validate_permissions(values: list[str] | None) -> list[str]:
    result = []
    for value in values or []:
        value = value.strip()
        if not PERMISSION_RE.fullmatch(value):
            raise IntakeValidationError(f"invalid requested permission: {value!r}")
        result.append(value)
    return sorted(set(result))


@dataclass
class IntakeRequest:
    name: str
    repo_url: str
    version: str
    publisher: str
    expected_functionality: str
    requested_permissions: list[str] = field(default_factory=list)
    marketplace: str = ""

    def validated(self) -> "IntakeRequest":
        return IntakeRequest(
            name=validate_plugin_name(self.name),
            repo_url=self.repo_url,  # validated separately against configured hosts
            version=validate_git_ref(self.version),
            publisher=validate_free_text(self.publisher, "publisher", required=True),
            expected_functionality=validate_free_text(
                self.expected_functionality, "expected functionality", required=True
            ),
            requested_permissions=validate_permissions(self.requested_permissions),
            marketplace=validate_free_text(self.marketplace, "marketplace"),
        )
