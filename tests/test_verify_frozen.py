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


def _init_temp_frozen_repo(tmp_path: Path) -> Path:
    """Create a tiny fast git repository containing every frozen scope entry + a tag."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    for entry in FROZEN_SCOPE_PATHS:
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


def _copy_baseline(baseline: Path, dest: Path) -> Path:
    import shutil

    shutil.copytree(baseline, dest)
    return dest


@pytest.fixture(scope="module")
def baseline_frozen_repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _init_temp_frozen_repo(tmp_path_factory.mktemp("frozen_baseline"))


def test_freeze_scope_doc_lists_all_verified_paths() -> None:
    """docs/freeze_scope.md must explicitly document every path enforced by verify_frozen.py."""
    doc_text = (REPO_ROOT / "docs" / "freeze_scope.md").read_text(encoding="utf-8")
    for path in FROZEN_SCOPE_PATHS:
        assert f"`{path}`" in doc_text, f"Missing frozen scope path in docs/freeze_scope.md: {path}"


def test_verify_frozen_passes_on_clean_repo(capsys: pytest.CaptureFixture[str]) -> None:
    """Actual repository HEAD must pass frozen-scope verification against v0.2-frozen."""
    assert main(["--tag", DEFAULT_FREEZE_TAG, "--repo-root", str(REPO_ROOT)]) == 0
    assert "PASS:" in capsys.readouterr().out


def test_verify_frozen_allows_non_scope_changes(baseline_frozen_repo: Path, tmp_path: Path) -> None:
    """Modifying a non-scope file in HEAD or worktree must still pass."""
    repo = _copy_baseline(baseline_frozen_repo, tmp_path / "repo")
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

    assert main(["--tag", DEFAULT_FREEZE_TAG, "--repo-root", str(repo)]) == 0


def test_verify_frozen_fails_on_modified_scope_in_worktree_and_head(
    baseline_frozen_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Modifying any scope file in worktree or HEAD must fail closed."""
    repo = _copy_baseline(baseline_frozen_repo, tmp_path / "repo")
    scope_file = repo / "mcpsec_core" / "__init__.py"
    scope_file.write_text("# tampered\n", encoding="utf-8")

    # 1. Uncommitted working-tree modification fails
    assert main(["--tag", DEFAULT_FREEZE_TAG, "--repo-root", str(repo)]) == 1
    assert "working-tree" in capsys.readouterr().err

    # 2. Committed modification to HEAD also fails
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
        verify_frozen_scope(tag=DEFAULT_FREEZE_TAG, repo_root=repo)


def test_verify_frozen_fails_on_untracked_file_and_missing_tag(
    baseline_frozen_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Untracked files in frozen directories and missing tags must fail closed."""
    repo = _copy_baseline(baseline_frozen_repo, tmp_path / "repo")

    # Missing tag fails closed
    with pytest.raises(FrozenScopeError, match="rev-parse"):
        verify_frozen_scope(tag="nonexistent-tag-999", repo_root=repo)

    # Untracked file inside proxy/ fails closed
    (repo / "proxy" / "sneaky.py").write_text("x = 1\n", encoding="utf-8")
    assert main(["--tag", DEFAULT_FREEZE_TAG, "--repo-root", str(repo)]) == 1
    assert "untracked" in capsys.readouterr().err
