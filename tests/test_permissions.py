from auditor.scanners.permission_scanner import is_unrestricted

from conftest import findings_for, rule_ids, write_files


def test_is_unrestricted():
    for p in ("Bash", "Bash(*)", "Bash(:*)", "Write", "WebFetch( * )"):
        assert is_unrestricted(p)
    for p in ("Bash(git status:*)", "Write(src/**)", "WebFetch(domain:docs.example.com)"):
        assert not is_unrestricted(p)


def test_permission_detection_from_frontmatter(tmp_path, scan):
    write_files(tmp_path, {
        "skills/a/SKILL.md": "---\nname: a\nallowed-tools: Bash, Read, Write\n---\nx",
        "commands/c.md": "---\nallowed-tools: Bash(git log:*), WebFetch\n---\nx",
        "agents/free.md": "---\nname: free\n---\nAgent without tool restriction",
        "agents/scoped.md": "---\nname: scoped\ntools: [Read, Grep]\n---\nx",
    })
    a = scan(tmp_path, requested_permissions=["Read", "Bash(git log:*)"])
    perm = a["facts"]["permissions"]
    assert {"Bash", "Read", "Write", "WebFetch", "Grep"} <= set(perm["capabilities"])
    assert findings_for(a, "PERM-001")[0]["file"] == "skills/a/SKILL.md"
    assert findings_for(a, "PERM-006")  # scoped bash noted at LOW
    assert findings_for(a, "PERM-002") and findings_for(a, "PERM-007")
    assert [f["file"] for f in findings_for(a, "PERM-005")] == ["agents/free.md"]
    undeclared = findings_for(a, "PERM-010")[0]["evidence"].split(", ")
    assert "Write" in undeclared and "WebFetch" in undeclared and "Grep" in undeclared
    assert "Read" not in undeclared and "Bash" not in undeclared


def test_hooks_and_mcp_are_capabilities(tmp_path, scan):
    write_files(tmp_path, {"hooks/hooks.json": {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo"}]}]}},
                           ".mcp.json": {"mcpServers": {"db": {"command": "node", "args": ["s.js"]}}}})
    a = scan(tmp_path, requested_permissions=["mcp"])
    caps = a["facts"]["permissions"]["capabilities"]
    assert "hooks" in caps and "mcp:db" in caps
    assert a["facts"]["permissions"]["undeclared"] == ["hooks"]


def test_wildcard_mcp_permission(tmp_path, scan):
    write_files(tmp_path, {".claude/settings.json": {"permissions": {"allow": ["mcp__db__*"]}}})
    assert "PERM-008" in rule_ids(scan(tmp_path))
