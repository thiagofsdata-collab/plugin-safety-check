import pytest

from auditor.intake.metadata import (
    IntakeRequest,
    IntakeValidationError,
    validate_commit_sha,
    validate_git_ref,
    validate_plugin_name,
)
from auditor.intake.repository import validate_repo_url

HOSTS = ("github.com", "gitlab.com")


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/vendor/plugin", "https://github.com/vendor/plugin"),
    ("https://github.com/vendor/plugin.git", "https://github.com/vendor/plugin"),
    ("https://GitHub.com/vendor/plugin/", "https://github.com/vendor/plugin"),
    ("https://gitlab.com/group/sub/repo", "https://gitlab.com/group/sub/repo"),
])
def test_valid_urls(url, expected):
    assert validate_repo_url(url, HOSTS) == expected


@pytest.mark.parametrize("url", [
    "http://github.com/vendor/plugin",                 # not https
    "git@github.com:vendor/plugin.git",                # ssh
    "ssh://github.com/vendor/plugin",
    "file:///etc/passwd",                              # local, not enabled
    "https://user:token@github.com/vendor/plugin",     # credentials
    "https://token@github.com/vendor/plugin",
    "https://github.com/vendor/plugin?ref=x",          # query
    "https://github.com/vendor/plugin#frag",
    "https://evil.example.com/vendor/plugin",          # host not allowlisted
    "https://github.com.evil.com/vendor/plugin",
    "https://github.com:8443/vendor/plugin",           # port
    "https://github.com/vendor",                       # too short
    "https://github.com/vendor/../etc",                # traversal
    "https://github.com/vendor/plugin name",           # whitespace
    "--upload-pack=touch /tmp/x",                      # option injection
    "https://github.com/vendor/-plugin",               # segment starting with dash
    "https://github.com/vendor/plu\x00gin",            # control char
    "",
    "https://github.com/" + "a" * 600 + "/b",          # too long
])
def test_invalid_urls(url):
    with pytest.raises(IntakeValidationError):
        validate_repo_url(url, HOSTS)


def test_local_repositories_require_explicit_opt_in(tmp_path):
    with pytest.raises(IntakeValidationError):
        validate_repo_url(str(tmp_path), HOSTS)
    assert validate_repo_url(str(tmp_path), HOSTS, allow_local=True) == tmp_path.resolve().as_posix()


@pytest.mark.parametrize("name", ["plugin", "my-plugin", "a.b_c-1", "x"])
def test_valid_names(name):
    assert validate_plugin_name(name) == name


@pytest.mark.parametrize("name", ["", "Plugin", "../etc", "a/b", "-x", "x-", "a..b", "a" * 65, "name with space", "con\\x"])
def test_invalid_names(name):
    with pytest.raises(IntakeValidationError):
        validate_plugin_name(name)


@pytest.mark.parametrize("ref", ["1.2.0", "v1.2.0", "release/1.x", "main", "abc1234", "a" * 40])
def test_valid_refs(ref):
    assert validate_git_ref(ref) == ref


@pytest.mark.parametrize("ref", ["-x", "--output=/tmp/x", "a..b", "HEAD@{1}", "x.lock", "a//b", "a b", "", "x/"])
def test_invalid_refs(ref):
    with pytest.raises(IntakeValidationError):
        validate_git_ref(ref)


def test_commit_sha_must_be_full():
    assert validate_commit_sha("a" * 40)
    for bad in ("abc123", "A" * 40, "g" * 40):
        with pytest.raises(IntakeValidationError):
            validate_commit_sha(bad)


def test_intake_request_validation():
    req = IntakeRequest(name="p", repo_url="https://github.com/a/b", version="1.0.0", publisher="Vendor",
                        expected_functionality="Formats SQL", requested_permissions=["Read", "Read", "Bash(git status:*)"])
    assert req.validated().requested_permissions == ["Bash(git status:*)", "Read"]
    with pytest.raises(IntakeValidationError):
        IntakeRequest(name="p", repo_url="", version="1", publisher="", expected_functionality="x").validated()
    with pytest.raises(IntakeValidationError):
        IntakeRequest(name="p", repo_url="", version="1", publisher="v", expected_functionality="x",
                      requested_permissions=["Read; rm -rf /"]).validated()
