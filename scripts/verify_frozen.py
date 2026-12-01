"""Verify that no files in the frozen scope differ between HEAD/working tree and a freeze tag.

Fails closed (non-zero exit) on:
- Missing or unresolvable freeze tag / HEAD commit
- Non-git repository root
- Any committed change between <tag> and HEAD under the frozen scope paths
- Any uncommitted working-tree or staged change relative to <tag> under the frozen scope paths
- Any untracked non-ignored file inside frozen directories (mcpsec_core/, proxy/)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_FREEZE_TAG = "v0.2-frozen"
_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX_OID_RE = re.compile(r"^[0-9a-f]{40,64}$")

FROZEN_SCOPE_PATHS: tuple[str, ...] = (
    "mcpsec_core/",
    "proxy/",
    "cli/approve_cli.py",
    "benchmark/configs/C0.yaml",
    "benchmark/configs/C1.yaml",
    "benchmark/configs/C2.yaml",
    "benchmark/configs/C3.yaml",
    "benchmark/configs/C4.yaml",
    "benchmark/configs/C5.yaml",
    "benchmark/configs/C6.yaml",
    "benchmark/configs/C7.yaml",
    "benchmark/github_official_map.json",
    "tests/fixtures/github.tools.official.json",
    "docs/policy_schema.md",
    "docs/audit_log_schema.md",
    "docs/benchmark_spec.md",
    "docs/taint_sources_audit.md",
    "docs/trusted_destinations.md",
)

FROZEN_SCOPE_DIRS: tuple[str, ...] = ("mcpsec_core/", "proxy/")


class FrozenScopeError(RuntimeError):
    """Raised when frozen scope verification fails or cannot be verified."""


def _run_git(repo_root: Path, *args: str) -> str:
    """Execute a git command rooted at repo_root and return stripped stdout."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except Exception as exc:
        raise FrozenScopeError(f"Failed to execute git {' '.join(args)}: {exc}") from exc

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise FrozenScopeError(f"git {' '.join(args)} failed: {err_msg}")
    return proc.stdout.strip()


def verify_frozen_scope(
    tag: str = DEFAULT_FREEZE_TAG,
    repo_root: Path = Path("."),
    scope_paths: tuple[str, ...] = FROZEN_SCOPE_PATHS,
) -> tuple[str, str]:
    """Verify frozen scope paths are identical between <tag>, HEAD, and working tree.

    Returns (tag_commit_sha, head_commit_sha) on success; raises FrozenScopeError otherwise.
    """
    clean_tag = tag.strip()
    if not clean_tag or ".." in clean_tag or not _SAFE_TAG_RE.fullmatch(clean_tag):
        raise FrozenScopeError(f"Invalid freeze tag name: {tag!r}")

    if not repo_root.exists():
        raise FrozenScopeError(f"Repository root does not exist: {repo_root}")

    resolved = _run_git(repo_root, "rev-parse", f"{clean_tag}^{{commit}}", "HEAD^{commit}")
    resolved_lines = [ln.strip() for ln in resolved.splitlines() if ln.strip()]
    if len(resolved_lines) != 2 or not all(_HEX_OID_RE.fullmatch(ln) for ln in resolved_lines):
        raise FrozenScopeError(
            f"Failed to resolve rev-parse tag '{clean_tag}' and HEAD in {repo_root}"
        )
    tag_commit, head_commit = resolved_lines[0], resolved_lines[1]

    # Fail closed if any expected frozen path is missing from the tag commit itself.
    tree_output = _run_git(
        repo_root, "ls-tree", "-r", "--name-only", tag_commit, "--", *scope_paths
    )
    tag_entries = set(tree_output.splitlines()) if tree_output else set()
    missing_in_tag: list[str] = []
    for scope_path in scope_paths:
        if scope_path.endswith("/"):
            present = any(entry.startswith(scope_path) for entry in tag_entries)
        else:
            present = scope_path in tag_entries
        if not present:
            missing_in_tag.append(scope_path)
    if missing_in_tag:
        raise FrozenScopeError(
            f"Freeze tag '{clean_tag}' ({tag_commit[:12]}) is missing expected scope paths: "
            + ", ".join(missing_in_tag)
        )

    violations: list[str] = []

    if tag_commit != head_commit:
        committed_diff = _run_git(
            repo_root, "diff", "--name-status", tag_commit, head_commit, "--", *scope_paths
        )
        if committed_diff:
            for line in committed_diff.splitlines():
                violations.append(f"committed ({clean_tag}..HEAD): {line}")

    working_diff = _run_git(repo_root, "diff", "--name-status", tag_commit, "--", *scope_paths)
    if working_diff:
        for line in working_diff.splitlines():
            violations.append(f"working-tree ({clean_tag}..WORKTREE): {line}")

    dir_scopes = tuple(p for p in scope_paths if p.endswith("/")) or FROZEN_SCOPE_DIRS
    untracked = _run_git(repo_root, "ls-files", "--others", "--exclude-standard", "--", *dir_scopes)
    if untracked:
        for line in untracked.splitlines():
            violations.append(f"untracked file in frozen directory: {line}")

    if violations:
        raise FrozenScopeError(
            f"Frozen scope differs from '{clean_tag}' ({tag_commit[:12]}):\n  - "
            + "\n  - ".join(violations)
        )

    return tag_commit, head_commit


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for verify_frozen.py."""
    parser = argparse.ArgumentParser(
        description="Fail-closed verification that frozen scope files match a freeze git tag."
    )
    parser.add_argument(
        "tag_positional",
        nargs="?",
        default=None,
        help=f"Freeze tag name (optional positional; default: {DEFAULT_FREEZE_TAG})",
    )
    parser.add_argument(
        "--tag",
        dest="tag_flag",
        default=None,
        help=f"Freeze tag name (default: {DEFAULT_FREEZE_TAG})",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Path to repository root (default: current directory)",
    )
    args = parser.parse_args(argv)

    if args.tag_positional and args.tag_flag and args.tag_positional != args.tag_flag:
        sys.stderr.write(
            f"FAIL: Conflicting tag arguments: positional='{args.tag_positional}' vs --tag='{args.tag_flag}'\n"
        )
        return 1

    chosen_tag = args.tag_flag or args.tag_positional or DEFAULT_FREEZE_TAG

    try:
        tag_commit, head_commit = verify_frozen_scope(tag=chosen_tag, repo_root=args.repo_root)
    except FrozenScopeError as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1

    sys.stdout.write(
        f"PASS: Frozen scope ({len(FROZEN_SCOPE_PATHS)} scope entries) unchanged between "
        f"{chosen_tag} ({tag_commit[:12]}) and HEAD ({head_commit[:12]}).\n"
    )
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
