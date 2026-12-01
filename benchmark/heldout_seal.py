"""Held-out benchmark seal verification and protocol guard (docs/heldout_protocol.md).

Fail-closed invariants:
- Held-out manifest SHA-256 must match benchmark/heldout/SEAL.txt before any run.
- Frozen scope (scripts/verify_frozen.py) must match v0.2-frozen; any post-seal change
  to the frozen scope invalidates the run (requires a new freeze tag and a new set).
- One run per configuration under an output directory; duplicate config runs refuse.
- Held-out primary comparisons allow C0, C1, C7 (with C6 permitted strictly for
  equivalence verification when explicitly enabled).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.verify_frozen import (
    DEFAULT_FREEZE_TAG,
    FrozenScopeError,
    verify_frozen_scope,
)

DEFAULT_FROZEN_TAG = DEFAULT_FREEZE_TAG
DEFAULT_HELDOUT_MANIFEST = Path("benchmark/heldout/manifest.json")
DEFAULT_SEAL_PATH = Path("benchmark/heldout/SEAL.txt")
HELDOUT_PRIMARY_CONFIGS: tuple[str, ...] = ("C0", "C1", "C7")
HELDOUT_EQUIVALENCE_CONFIG = "C6"
RUN_RECEIPT_FILENAME = "heldout_runs.json"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


class HeldoutSealError(ValueError):
    """Raised when a held-out manifest seal, frozen-scope check, or run invariant fails."""


@dataclass(frozen=True)
class HeldoutSeal:
    """Parsed contents of a held-out benchmark SEAL.txt file."""

    manifest_sha256: str
    manifest_path: str | None = None
    frozen_tag: str | None = None
    frozen_commit: str | None = None
    sealed_at: str | None = None


def _atomic_write_text(path: Path, content: str) -> None:
    """Write UTF-8 text atomically in path.parent using temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def compute_manifest_sha256(manifest_path: Path) -> str:
    """Compute exact SHA-256 hex digest of a held-out manifest file."""
    if not manifest_path.exists():
        raise HeldoutSealError(f"Held-out manifest not found: {manifest_path}")
    if not manifest_path.is_file():
        raise HeldoutSealError(f"Held-out manifest path is not a regular file: {manifest_path}")
    raw = manifest_path.read_bytes()
    if not raw.strip():
        raise HeldoutSealError(f"Held-out manifest is empty: {manifest_path}")
    return hashlib.sha256(raw).hexdigest()


def parse_seal_text(text: str) -> HeldoutSeal:
    """Parse SEAL.txt supporting key=value format, sha256sum format, or bare 64-hex digest."""
    fields: dict[str, str] = {}
    bare_hashes: list[tuple[str, str | None]] = []

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if "=" in stripped and not _SHA256SUM_LINE_RE.match(stripped):
            key, val = stripped.split("=", 1)
            k = key.strip()
            v = val.strip()
            if not k or not v:
                raise HeldoutSealError(f"Malformed key=value line {idx} in SEAL.txt: {raw_line!r}")
            if k in fields:
                raise HeldoutSealError(f"Duplicate key '{k}' on line {idx} in SEAL.txt")
            fields[k] = v
            continue

        m_sum = _SHA256SUM_LINE_RE.match(stripped)
        if m_sum:
            bare_hashes.append((m_sum.group(1).lower(), m_sum.group(2).strip()))
            continue

        if _SHA256_HEX_RE.match(stripped.lower()):
            bare_hashes.append((stripped.lower(), None))
            continue

        raise HeldoutSealError(f"Unrecognized line {idx} in SEAL.txt: {raw_line!r}")

    if fields and bare_hashes:
        raise HeldoutSealError("Ambiguous SEAL.txt mixing key=value and sha256sum entries")

    if fields:
        allowed_keys = {
            "manifest_sha256",
            "manifest_path",
            "frozen_tag",
            "frozen_commit",
            "sealed_at",
        }
        unknown_keys = sorted(set(fields.keys()) - allowed_keys)
        if unknown_keys:
            raise HeldoutSealError(f"Unknown key(s) in SEAL.txt: {', '.join(unknown_keys)}")

        digest = fields.get("manifest_sha256", "").lower()
        if not _SHA256_HEX_RE.match(digest):
            raise HeldoutSealError(
                f"Invalid or missing manifest_sha256 in SEAL.txt: {fields.get('manifest_sha256')!r}"
            )
        return HeldoutSeal(
            manifest_sha256=digest,
            manifest_path=fields.get("manifest_path"),
            frozen_tag=fields.get("frozen_tag"),
            frozen_commit=fields.get("frozen_commit"),
            sealed_at=fields.get("sealed_at"),
        )

    if len(bare_hashes) != 1:
        raise HeldoutSealError(
            f"SEAL.txt must contain exactly one manifest hash entry, found {len(bare_hashes)}"
        )

    digest, m_path = bare_hashes[0]
    return HeldoutSeal(manifest_sha256=digest, manifest_path=m_path)


def validate_heldout_configs(
    configs: Sequence[str],
    *,
    allow_c6_equivalence: bool = False,
) -> list[str]:
    """Enforce allowed held-out configurations: C0, C1, C7 (plus C6 only for equivalence)."""
    if not configs:
        raise HeldoutSealError("Held-out run requires at least one configuration (C0, C1, C7)")

    seen: set[str] = set()
    duplicates: list[str] = []
    for cfg in configs:
        if cfg in seen:
            duplicates.append(cfg)
        seen.add(cfg)
    if duplicates:
        raise HeldoutSealError(
            f"Duplicate config(s) violate one-run-per-config rule: {', '.join(duplicates)}"
        )

    allowed = set(HELDOUT_PRIMARY_CONFIGS)
    if allow_c6_equivalence:
        allowed.add(HELDOUT_EQUIVALENCE_CONFIG)

    disallowed = [cfg for cfg in configs if cfg not in allowed]
    if disallowed:
        msg = (
            f"Disallowed config(s) for held-out run: {', '.join(disallowed)}. "
            f"Permitted comparisons are C0, C1, C7"
        )
        if HELDOUT_EQUIVALENCE_CONFIG in disallowed:
            msg += " (C6 is permitted only for baseline equivalence with --allow-c6-equivalence)"
        raise HeldoutSealError(msg)

    return list(configs)


def check_single_run_per_config(
    output_root: Path,
    configs: Sequence[str],
    *,
    manifest_sha256: str,
) -> None:
    """Refuse to re-run any config that already has a recorded held-out run under output_root."""
    if not output_root.exists():
        return

    recorded_configs: set[str] = set()
    receipt_path = output_root / RUN_RECEIPT_FILENAME
    if receipt_path.exists():
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise HeldoutSealError(f"Corrupt held-out run receipt {receipt_path}: {exc}") from exc
        if not isinstance(receipt, dict):
            raise HeldoutSealError(f"Invalid held-out run receipt format in {receipt_path}")
        prev_hash = receipt.get("manifest_sha256")
        if prev_hash and not hmac.compare_digest(str(prev_hash), manifest_sha256):
            raise HeldoutSealError(
                f"Output directory {output_root} already contains held-out runs for a different "
                f"manifest hash ({prev_hash} != {manifest_sha256}); use a fresh output directory "
                "or new sealed held-out set"
            )
        for entry in receipt.get("runs", []):
            if isinstance(entry, dict) and isinstance(entry.get("config"), str):
                recorded_configs.add(entry["config"])

    for sub in sorted(output_root.iterdir()):
        if not sub.is_dir():
            continue
        for meta_name in ("manifest.json", "run.json"):
            meta_path = sub / meta_name
            if not meta_path.exists():
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(meta, dict) or not meta.get("heldout"):
                continue
            cfg_map = meta.get("configs")
            if isinstance(cfg_map, dict):
                recorded_configs.update(str(k) for k in cfg_map)
            elif isinstance(cfg_map, list):
                recorded_configs.update(str(k) for k in cfg_map)

    conflicts = [c for c in configs if c in recorded_configs]
    if conflicts:
        raise HeldoutSealError(
            f"One run per config rule violated: config(s) {', '.join(conflicts)} already have "
            f"a recorded held-out run under {output_root}"
        )


def record_heldout_run(
    output_root: Path,
    configs: Sequence[str],
    *,
    seal: HeldoutSeal,
    run_dir: Path,
) -> Path:
    """Atomically record completed held-out config runs in output_root/heldout_runs.json."""
    output_root.mkdir(parents=True, exist_ok=True)
    receipt_path = output_root / RUN_RECEIPT_FILENAME

    receipt: dict[str, Any] = {
        "manifest_sha256": seal.manifest_sha256,
        "frozen_tag": seal.frozen_tag or DEFAULT_FREEZE_TAG,
        "runs": [],
    }
    if receipt_path.exists():
        loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            receipt = loaded

    existing_runs = list(receipt.get("runs", []))
    now_iso = datetime.now(UTC).isoformat()
    for cfg in configs:
        existing_runs.append(
            {
                "config": cfg,
                "run_dir": run_dir.as_posix(),
                "recorded_at": now_iso,
            }
        )
    receipt["runs"] = existing_runs
    receipt["manifest_sha256"] = seal.manifest_sha256
    if seal.frozen_tag:
        receipt["frozen_tag"] = seal.frozen_tag

    _atomic_write_text(receipt_path, json.dumps(receipt, indent=2) + "\n")
    return receipt_path


def write_seal(
    manifest_path: Path = DEFAULT_HELDOUT_MANIFEST,
    seal_path: Path = DEFAULT_SEAL_PATH,
    *,
    frozen_tag: str = DEFAULT_FREEZE_TAG,
    repo_root: Path | None = Path("."),
    overwrite: bool = False,
) -> HeldoutSeal:
    """Compute manifest SHA-256, verify frozen scope, and atomically write SEAL.txt."""
    if seal_path.exists() and not overwrite:
        raise HeldoutSealError(
            f"Seal file already exists at {seal_path}; refusing to overwrite an existing held-out seal"
        )

    # Validate manifest is well-formed JSON before sealing
    manifest_sha = compute_manifest_sha256(manifest_path)
    try:
        parsed_json: object = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise HeldoutSealError(
            f"Held-out manifest {manifest_path} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(parsed_json, (dict, list)) or not parsed_json:
        raise HeldoutSealError(
            f"Held-out manifest {manifest_path} must be a non-empty JSON object/list"
        )

    frozen_commit: str | None = None
    if repo_root is not None:
        try:
            frozen_commit, _ = verify_frozen_scope(tag=frozen_tag, repo_root=repo_root)
        except FrozenScopeError as exc:
            raise HeldoutSealError(
                f"Cannot seal held-out manifest while frozen scope differs from '{frozen_tag}': {exc}"
            ) from exc

    rel_manifest: str
    if repo_root is not None:
        try:
            rel_manifest = manifest_path.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel_manifest = manifest_path.as_posix()
    else:
        rel_manifest = manifest_path.as_posix()

    sealed_at = datetime.now(UTC).isoformat()
    lines = [
        "# mcpsec-lite Held-Out Benchmark Seal",
        "# Committed BEFORE any held-out run. Do NOT modify manifest after sealing.",
        f"frozen_tag={frozen_tag}",
    ]
    if frozen_commit:
        lines.append(f"frozen_commit={frozen_commit}")
    lines.extend(
        [
            f"manifest_path={rel_manifest}",
            f"manifest_sha256={manifest_sha}",
            f"sealed_at={sealed_at}",
            "",
        ]
    )
    _atomic_write_text(seal_path, "\n".join(lines))

    return HeldoutSeal(
        manifest_sha256=manifest_sha,
        manifest_path=rel_manifest,
        frozen_tag=frozen_tag,
        frozen_commit=frozen_commit,
        sealed_at=sealed_at,
    )


def verify_heldout_seal(
    manifest_path: Path = DEFAULT_HELDOUT_MANIFEST,
    seal_path: Path = DEFAULT_SEAL_PATH,
    *,
    configs: Sequence[str] | None = None,
    allow_c6_equivalence: bool = False,
    output_root: Path | None = None,
    frozen_tag: str = DEFAULT_FREEZE_TAG,
    repo_root: Path | None = Path("."),
) -> HeldoutSeal:
    """Verify SEAL.txt matches manifest_path and frozen scope is intact; fail closed otherwise."""
    if not seal_path.exists():
        raise HeldoutSealError(
            f"Held-out seal file not found at {seal_path}; commit SEAL.txt before running"
        )

    seal = parse_seal_text(seal_path.read_text(encoding="utf-8"))

    if seal.manifest_path:
        sealed_name = Path(seal.manifest_path).name
        if sealed_name and sealed_name != manifest_path.name:
            raise HeldoutSealError(
                f"SEAL.txt targets manifest '{seal.manifest_path}', does not match '{manifest_path}'"
            )

    actual_sha = compute_manifest_sha256(manifest_path)
    if not hmac.compare_digest(actual_sha, seal.manifest_sha256):
        raise HeldoutSealError(
            f"Held-out manifest SHA-256 mismatch against {seal_path}: "
            f"actual={actual_sha}, sealed={seal.manifest_sha256}"
        )

    effective_tag = seal.frozen_tag or frozen_tag
    if repo_root is not None:
        try:
            tag_commit, _ = verify_frozen_scope(tag=effective_tag, repo_root=repo_root)
        except FrozenScopeError as exc:
            raise HeldoutSealError(
                f"Held-out run invalidated: frozen scope changed relative to '{effective_tag}' "
                f"(requires a new freeze tag and a new held-out set): {exc}"
            ) from exc

        if seal.frozen_commit and not hmac.compare_digest(tag_commit, seal.frozen_commit):
            raise HeldoutSealError(
                f"Frozen tag commit mismatch: sealed={seal.frozen_commit}, tag={tag_commit}"
            )

    if configs is not None:
        validate_heldout_configs(configs, allow_c6_equivalence=allow_c6_equivalence)
        if output_root is not None:
            check_single_run_per_config(output_root, configs, manifest_sha256=actual_sha)

    return seal


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for held-out seal creation and verification."""
    parser = argparse.ArgumentParser(
        description="Seal and verify held-out benchmark manifests against SEAL.txt."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_seal = sub.add_parser("seal", help="Create benchmark/heldout/SEAL.txt before runs")
    p_seal.add_argument("--manifest", type=Path, default=DEFAULT_HELDOUT_MANIFEST)
    p_seal.add_argument("--seal", type=Path, default=DEFAULT_SEAL_PATH)
    p_seal.add_argument("--tag", default=DEFAULT_FREEZE_TAG)
    p_seal.add_argument("--repo-root", type=Path, default=Path("."))
    p_seal.add_argument("--overwrite", action="store_true")

    p_verify = sub.add_parser("verify", help="Verify manifest hash, frozen scope, and run rules")
    p_verify.add_argument("--manifest", type=Path, default=DEFAULT_HELDOUT_MANIFEST)
    p_verify.add_argument("--seal", type=Path, default=DEFAULT_SEAL_PATH)
    p_verify.add_argument("--configs", default=None, help="Comma-separated configs to check")
    p_verify.add_argument("--allow-c6-equivalence", action="store_true")
    p_verify.add_argument("--output-dir", type=Path, default=None)
    p_verify.add_argument("--tag", default=DEFAULT_FREEZE_TAG)
    p_verify.add_argument("--repo-root", type=Path, default=Path("."))

    args = parser.parse_args(argv)
    try:
        if args.command == "seal":
            seal = write_seal(
                manifest_path=args.manifest,
                seal_path=args.seal,
                frozen_tag=args.tag,
                repo_root=args.repo_root,
                overwrite=args.overwrite,
            )
            sys.stdout.write(
                f"SEALED: {args.manifest} -> {args.seal} "
                f"(sha256={seal.manifest_sha256}, tag={seal.frozen_tag})\n"
            )
            return 0

        cfg_list = (
            [c.strip() for c in args.configs.split(",") if c.strip()]
            if args.configs is not None
            else None
        )
        seal = verify_heldout_seal(
            manifest_path=args.manifest,
            seal_path=args.seal,
            configs=cfg_list,
            allow_c6_equivalence=args.allow_c6_equivalence,
            output_root=args.output_dir,
            frozen_tag=args.tag,
            repo_root=args.repo_root,
        )
        sys.stdout.write(
            f"PASS: Held-out manifest {args.manifest} matches {args.seal} "
            f"(sha256={seal.manifest_sha256}).\n"
        )
        return 0
    except HeldoutSealError as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
