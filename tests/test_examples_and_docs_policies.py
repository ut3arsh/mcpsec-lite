"""Tests verifying every YAML under examples/ and every marked policy block in README/docs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from cli.policy_cli import validate_policy_file
from mcpsec_core.adapters import (
    OFFICIAL_GITHUB_TOOL_TABLE,
    UNTRUSTED_CONTENT_BUILTIN_TOOLS,
    get_adapter,
)
from mcpsec_core.policy import PolicyError, load_policy_file, load_policy_text

REPO_ROOT = Path(__file__).resolve().parent.parent

_FENCED_YAML_RE = re.compile(
    r"^[ \t]*```(?:yaml|yml)([^\r\n]*)\r?\n(.*?)^[ \t]*```",
    flags=re.MULTILINE | re.DOTALL | re.IGNORECASE,
)
_HTML_MARKER_RE = re.compile(r"<!--\s*(.*?)\s*-->")


@dataclass(frozen=True)
class MarkedPolicyBlock:
    source: str
    line: int
    info_tokens: tuple[str, ...]
    body: str
    is_invalid_example: bool


def extract_marked_policy_blocks(markdown_text: str, source_name: str) -> list[MarkedPolicyBlock]:
    """Extract fenced YAML blocks marked as policy or invalid-example.

    A fenced YAML block is included if either:
    - Its fence info string contains 'policy' or 'invalid-example', OR
    - The immediately preceding non-blank line is an HTML comment containing 'policy' or 'invalid-example'.
    """
    blocks: list[MarkedPolicyBlock] = []
    for match in _FENCED_YAML_RE.finditer(markdown_text):
        info_raw = match.group(1).strip()
        body = match.group(2)
        fence_start = match.start()
        line_num = markdown_text[:fence_start].count("\n") + 1

        tokens = [tok.lower() for tok in info_raw.split() if tok]

        # Inspect immediately preceding non-empty lines for HTML comment markers
        preceding_lines = markdown_text[:fence_start].splitlines()
        comment_tokens: list[str] = []
        for prev_line in reversed(preceding_lines):
            stripped = prev_line.strip()
            if not stripped:
                continue
            m_comment = _HTML_MARKER_RE.fullmatch(stripped)
            if m_comment:
                comment_tokens.extend(tok.lower() for tok in m_comment.group(1).split())
                continue
            break

        all_tokens = tuple(tokens + comment_tokens)
        is_policy = "policy" in all_tokens
        is_invalid = "invalid-example" in all_tokens
        if not (is_policy or is_invalid):
            continue

        blocks.append(
            MarkedPolicyBlock(
                source=source_name,
                line=line_num,
                info_tokens=all_tokens,
                body=body,
                is_invalid_example=is_invalid,
            )
        )
    return blocks


def verify_markdown_policy_blocks(markdown_text: str, source_name: str) -> int:
    """Validate every marked policy block in markdown_text; return count checked."""
    blocks = extract_marked_policy_blocks(markdown_text, source_name)
    for blk in blocks:
        if blk.is_invalid_example:
            try:
                load_policy_text(blk.body)
            except PolicyError:
                continue
            raise AssertionError(
                f"{blk.source}:{blk.line} is marked invalid-example but unexpectedly loaded cleanly"
            )

        pol, _, warns = load_policy_text(blk.body)
        assert pol.version == 1
        assert not any(
            "without appearing in taint_sources.untrusted_content" in w for w in warns
        ), f"{blk.source}:{blk.line} emitted ADR-021 missing taint warning: {warns}"
    return len(blocks)


def test_every_yaml_under_examples_loads_and_validates(capsys: pytest.CaptureFixture[str]) -> None:
    """Every YAML file under examples/ must load cleanly (unless marked invalid-example)."""
    examples_root = REPO_ROOT / "examples"
    yaml_files = sorted(list(examples_root.rglob("*.yaml")) + list(examples_root.rglob("*.yml")))
    assert yaml_files, "Expected at least one YAML file under examples/"

    for path in yaml_files:
        head_lines = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5]).lower()
        is_invalid = "invalid-example" in head_lines or "invalid" in path.stem.lower()
        if is_invalid:
            with pytest.raises(PolicyError):
                load_policy_file(path)
            assert validate_policy_file(path) == 1
            capsys.readouterr()
        else:
            pol, _, warns = load_policy_file(path)
            assert pol.version == 1
            assert not any(
                "without appearing in taint_sources.untrusted_content" in w for w in warns
            )
            assert validate_policy_file(path) == 0
            capsys.readouterr()


def test_dev_agent_example_uses_official_v230_github_names_adapters_and_taint() -> None:
    """examples/policies/dev-agent.yaml must use official GitHub v2.3.0 tools, adapters, and taint."""
    dev_agent_path = REPO_ROOT / "examples" / "policies" / "dev-agent.yaml"
    pol, _, warns = load_policy_file(dev_agent_path)

    all_policy_tools = set(pol.capabilities.keys())
    for agent_tools in pol.agent_rules.values():
        all_policy_tools.update(agent_tools.keys())

    # Every GitHub tool must be in OFFICIAL_GITHUB_TOOL_TABLE (no legacy mock names)
    github_tools = sorted(t for t in all_policy_tools if t.startswith("github."))
    assert github_tools, "Expected official github.* tools in dev-agent.yaml"
    for tool_id in github_tools:
        short_name = tool_id.removeprefix("github.")
        assert short_name in OFFICIAL_GITHUB_TOOL_TABLE, (
            f"dev-agent.yaml uses non-official GitHub tool '{tool_id}'"
        )

    # Every tool in dev-agent.yaml must have a registered adapter
    for tool_id in sorted(all_policy_tools):
        assert get_adapter(tool_id) is not None, (
            f"Missing adapter for '{tool_id}' in dev-agent.yaml"
        )

    # fetch.fetch must carry egress capability (ADR-015)
    assert "egress" in pol.capabilities["fetch.fetch"]

    # Every built-in U tool declared or allowlisted must appear in taint_sources.untrusted_content
    declared_u = {entry.tool for entry in pol.taint_sources.get("untrusted_content", ())}
    for tool_id in sorted(all_policy_tools):
        if tool_id in UNTRUSTED_CONTENT_BUILTIN_TOOLS:
            assert tool_id in declared_u, (
                f"Built-in U tool '{tool_id}' missing from dev-agent.yaml taint_sources.untrusted_content"
            )
    assert not any("without appearing in taint_sources.untrusted_content" in w for w in warns)


def test_all_marked_fenced_policy_blocks_in_readme_and_docs() -> None:
    """Every fenced YAML block marked as a policy in README/docs must load (invalid-example must fail)."""
    md_files = [REPO_ROOT / "README.md"] + sorted(
        p for p in (REPO_ROOT / "docs").rglob("*.md") if "evidence" not in p.parts
    )
    total_valid = 0
    total_invalid = 0
    for md_path in md_files:
        text = md_path.read_text(encoding="utf-8")
        source_name = md_path.relative_to(REPO_ROOT).as_posix()
        blocks = extract_marked_policy_blocks(text, source_name)
        verify_markdown_policy_blocks(text, source_name)
        for blk in blocks:
            if blk.is_invalid_example:
                total_invalid += 1
            else:
                total_valid += 1

    assert total_valid >= 1, "Expected at least one valid marked fenced policy block in README/docs"
    assert total_invalid >= 1, (
        "Expected at least one invalid-example marked fenced policy block in README/docs"
    )


def test_marked_policy_block_validator_rejects_misbehaving_blocks() -> None:
    """Synthetic check verifying valid, invalid-example, and unmarked fences behave strictly."""
    valid_md = """
<!-- policy -->
```yaml
version: 1
mode: enforce
capabilities:
  fs.read_file: [read]
policies:
  - agent: "*"
    tools:
      fs.read_file: {}
```

```yaml policy invalid-example
version: 1
mode: enforce
capabilities:
  github.list_issues: [network_read]
  http.post: [egress]
policies:
  - agent: "*"
    tools:
      github.list_issues: {}
      http.post: {}
flow_rules:
  - id: deny-egress
    if_session_has: [untrusted_content]
    deny_capabilities: [egress]
```

```yaml
# Unmarked partial snippet should not be parsed as standalone policy
taint_sources:
  untrusted_content: [{ tool: http.fetch }]
```
"""
    assert verify_markdown_policy_blocks(valid_md, "synthetic.md") == 2

    broken_valid_md = """
```yaml policy
version: 99
```
"""
    with pytest.raises(PolicyError):
        verify_markdown_policy_blocks(broken_valid_md, "broken.md")

    false_invalid_md = """
<!-- policy invalid-example -->
```yaml
version: 1
mode: enforce
capabilities:
  fs.read_file: [read]
policies:
  - agent: "*"
    tools:
      fs.read_file: {}
```
"""
    with pytest.raises(AssertionError, match="unexpectedly loaded cleanly"):
        verify_markdown_policy_blocks(false_invalid_md, "false_invalid.md")
