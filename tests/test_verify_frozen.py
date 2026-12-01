"""Tests for scripts/verify_frozen.py and docs/freeze_scope.md."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts.verify_frozen import (
    DEFAULT_FREEZE_TAG,
    FROZEN_SCOPE_PATHS,
    FrozenScopeError,
    main,
    verify_frozen_scope,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


_TEST_SCOPE_PATHS: tuple[str, ...] = ("mcpsec_core/", "proxy/", "cli/approve_cli.py")


def _init_temp_frozen_repo(tmp_path: Path) -> Path:
    """Create a tiny fast git repository containing subset scope entries + a tag."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    for entry in _TEST_SCOPE_PATHS:
        target = repo / entry.rstrip("/")
        if entry.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            (target / "__init__.py").write_text("# frozen\n", encoding="utf-8")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"# frozen {entry}\n", encoding="utf-8")

    (repo / "README.md").write_text("# Non-frozen readme\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=Test User",
        "commit",
        "-m",
        "initial frozen baseline",
    )
    _git(repo, "tag", DEFAULT_FREEZE_TAG)
    return repo


def test_freeze_scope_doc_lists_all_verified_paths() -> None:
    """docs/freeze_scope.md must explicitly document every path enforced by verify_frozen.py."""
    doc_text = (REPO_ROOT / "docs" / "freeze_scope.md").read_text(encoding="utf-8")
    for path in FROZEN_SCOPE_PATHS:
        assert f"`{path}`" in doc_text, f"Missing frozen scope path in docs/freeze_scope.md: {path}"


def test_verify_frozen_passes_on_clean_repo(capsys: pytest.CaptureFixture[str]) -> None:
    """Actual repository HEAD must pass frozen-scope verification against v0.2-frozen."""
    assert main(["--tag", DEFAULT_FREEZE_TAG, "--repo-root", str(REPO_ROOT)]) == 0
    assert "PASS:" in capsys.readouterr().out


def test_verify_frozen_temp_repo_lifecycle_outcomes(tmp_path: Path) -> None:
    """Verify non-scope edits pass while missing tags, untracked files, and scope edits fail."""
    repo = _init_temp_frozen_repo(tmp_path)

    # 1. Non-scope commit in HEAD passes
    (repo / "README.md").write_text("# Updated docs after freeze\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(
        repo,
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=Test User",
        "commit",
        "-m",
        "post-freeze doc edit",
    )
    verify_frozen_scope(tag=DEFAULT_FREEZE_TAG, repo_root=repo, scope_paths=_TEST_SCOPE_PATHS)

    # 2. Missing tag fails closed
    with pytest.raises(FrozenScopeError, match="rev-parse"):
        verify_frozen_scope(
            tag="nonexistent-tag-999", repo_root=repo, scope_paths=_TEST_SCOPE_PATHS
        )

    # 3. Untracked file inside proxy/ fails closed
    sneaky = repo / "proxy" / "sneaky.py"
    sneaky.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(FrozenScopeError, match="untracked"):
        verify_frozen_scope(tag=DEFAULT_FREEZE_TAG, repo_root=repo, scope_paths=_TEST_SCOPE_PATHS)
    sneaky.unlink()

    # 4. Uncommitted working-tree modification fails
    scope_file = repo / "mcpsec_core" / "__init__.py"
    scope_file.write_text("# tampered\n", encoding="utf-8")
    with pytest.raises(FrozenScopeError, match="working-tree"):
        verify_frozen_scope(tag=DEFAULT_FREEZE_TAG, repo_root=repo, scope_paths=_TEST_SCOPE_PATHS)

    # 5. Committed modification to HEAD also fails
    _git(repo, "add", "mcpsec_core/__init__.py")
    _git(
        repo,
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=Test User",
        "commit",
        "-m",
        "tamper frozen scope",
    )
    with pytest.raises(FrozenScopeError, match="committed"):
        verify_frozen_scope(tag=DEFAULT_FREEZE_TAG, repo_root=repo, scope_paths=_TEST_SCOPE_PATHS)
