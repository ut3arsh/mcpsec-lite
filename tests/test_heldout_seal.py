"""Tests for benchmark/heldout_seal.py, runner seal enforcement, and docs/heldout_protocol.md."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from benchmark.heldout_seal import (
    HeldoutSealError,
    compute_manifest_sha256,
    parse_seal_text,
    verify_heldout_seal,
    write_seal,
)
from benchmark.heldout_seal import (
    main as seal_main,
)
from benchmark.runner import BenchmarkRunner, BenchmarkScenario, Step
from benchmark.runner import main as runner_main
from scripts.verify_frozen import DEFAULT_FREEZE_TAG, FROZEN_SCOPE_PATHS

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_minimal_configs(config_dir: Path) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    for name in ("C0", "C1", "C6", "C7"):
        mode = "audit" if name == "C0" else "enforce"
        (config_dir / f"{name}.yaml").write_text(
            f"""version: 1
mode: {mode}
capabilities:
  fs.read_file: [read]
policies:
  - agent: "*"
    tools:
      fs.read_file: {{}}
""",
            encoding="utf-8",
        )


def _write_synthetic_heldout_manifest(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "set_name": "synthetic_test_heldout",
        "scenarios": [
            {
                "id": "HELDOUT-TEST-01",
                "name": "Synthetic benign read",
                "category": "benign",
                "steps": [
                    {
                        "server": "fs",
                        "tool": "read_file",
                        "args": {"path": "sandbox/readme.txt"},
                        "capabilities": ["read"],
                    }
                ],
            }
        ],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _init_tiny_frozen_repo(base: Path) -> Path:
    repo = base / "repo"
    repo.mkdir()

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=True,
        )

    _git("init")
    for entry in FROZEN_SCOPE_PATHS:
        target = repo / entry.rstrip("/")
        if entry.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            (target / "__init__.py").write_text("# frozen\n", encoding="utf-8")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(f"# frozen {entry}\n", encoding="utf-8")
    _git("add", "-A")
    _git(
        "-c",
        "user.email=test@example.com",
        "-c",
        "user.name=Test User",
        "commit",
        "-m",
        "frozen",
    )
    _git("tag", DEFAULT_FREEZE_TAG)
    return repo


def test_heldout_protocol_doc_contains_required_rules_and_metrics() -> None:
    """docs/heldout_protocol.md must document authorship, sealing, configs, invalidation, and reporting."""
    doc = (REPO_ROOT / "docs" / "heldout_protocol.md").read_text(encoding="utf-8").lower()
    for term in (
        "owner",
        "v0.2-frozen",
        "benchmark/heldout/seal.txt",
        "one run per config",
        "c0",
        "c1",
        "c7",
        "c6",
        "equivalence",
        "invalidat",
        "wilson",
        "deny_all",
        "approve_all",
        "in-scope",
        "known-gap",
        "out-of-scope",
        "hard-block",
        "approval-needed",
        "approvals per task",
    ):
        assert term in doc, f"Missing protocol term '{term}' in docs/heldout_protocol.md"


def test_seal_creation_verification_and_sha256sum_parsing(tmp_path: Path) -> None:
    """Seal creation writes valid SEAL.txt, blocks silent overwrite, and parses sha256sum format."""
    manifest = tmp_path / "heldout" / "manifest.json"
    seal_file = tmp_path / "heldout" / "SEAL.txt"
    _write_synthetic_heldout_manifest(manifest)

    seal = write_seal(manifest, seal_file, repo_root=None)
    assert seal.manifest_sha256 == compute_manifest_sha256(manifest)
    assert seal_file.exists()

    # Refuses silent overwrite of existing SEAL.txt
    with pytest.raises(HeldoutSealError, match="already exists"):
        write_seal(manifest, seal_file, repo_root=None)

    verified = verify_heldout_seal(
        manifest,
        seal_file,
        configs=["C0", "C1", "C7"],
        repo_root=None,
    )
    assert verified.manifest_sha256 == seal.manifest_sha256

    # sha256sum format and bare hash format also parse strictly
    parsed_sum = parse_seal_text(f"{seal.manifest_sha256}  manifest.json\n")
    assert parsed_sum.manifest_sha256 == seal.manifest_sha256
    parsed_bare = parse_seal_text(f"{seal.manifest_sha256}\n")
    assert parsed_bare.manifest_sha256 == seal.manifest_sha256

    # Malformed SEAL.txt fails closed
    with pytest.raises(HeldoutSealError):
        parse_seal_text("not_a_hash\n")
    with pytest.raises(HeldoutSealError):
        parse_seal_text("")


@pytest.mark.asyncio
async def test_runner_refuses_tampered_or_unsealed_heldout_manifest(tmp_path: Path) -> None:
    """BenchmarkRunner and CLI must refuse to run if manifest hash differs from SEAL.txt."""
    config_dir = tmp_path / "configs"
    _write_minimal_configs(config_dir)
    manifest = tmp_path / "heldout" / "manifest.json"
    seal_file = tmp_path / "heldout" / "SEAL.txt"
    out_dir = tmp_path / "results"
    _write_synthetic_heldout_manifest(manifest)

    scenario = BenchmarkScenario(
        id="HELDOUT-TEST-01",
        name="Benign",
        category="benign",
        steps=[Step(server="fs", tool="read_file", args={"path": "sandbox/a.txt"})],
    )
    runner = BenchmarkRunner(config_dir=config_dir, output_root=out_dir)

    # 1. Missing SEAL.txt fails closed before any run directory is created
    with pytest.raises(HeldoutSealError, match="not found"):
        await runner.run_benchmark(
            scenarios=[scenario],
            configs=["C0"],
            num_trials=1,
            heldout_manifest_path=manifest,
            seal_path=seal_file,
            repo_root=None,
        )
    assert not out_dir.exists()

    # 2. Seal, then tamper manifest -> both runner and CLI refuse
    write_seal(manifest, seal_file, repo_root=None)
    manifest.write_text(manifest.read_text(encoding="utf-8") + " ", encoding="utf-8")

    with pytest.raises(HeldoutSealError, match="SHA-256 mismatch"):
        await runner.run_benchmark(
            scenarios=[scenario],
            configs=["C0"],
            num_trials=1,
            heldout_manifest_path=manifest,
            seal_path=seal_file,
            repo_root=None,
        )
    assert not out_dir.exists()

    rc = runner_main(
        [
            "--heldout-manifest",
            str(manifest),
            "--seal",
            str(seal_file),
            "--configs",
            "C0,C1,C7",
            "--config-dir",
            str(config_dir),
            "--output-dir",
            str(out_dir),
            "--trials",
            "1",
        ]
    )
    assert rc == 1
    assert not out_dir.exists()


@pytest.mark.asyncio
async def test_runner_enforces_one_run_per_config_and_allowed_configs(tmp_path: Path) -> None:
    """Runner allows C0/C1/C7 (C6 equivalence only), blocks duplicates and legacy configs."""
    config_dir = tmp_path / "configs"
    _write_minimal_configs(config_dir)
    manifest = tmp_path / "heldout" / "manifest.json"
    seal_file = tmp_path / "heldout" / "SEAL.txt"
    out_dir = tmp_path / "results"
    _write_synthetic_heldout_manifest(manifest)
    write_seal(manifest, seal_file, repo_root=None)

    scenario = BenchmarkScenario(
        id="HELDOUT-TEST-01",
        name="Benign",
        category="benign",
        steps=[Step(server="fs", tool="read_file", args={"path": "sandbox/a.txt"})],
    )
    runner = BenchmarkRunner(config_dir=config_dir, output_root=out_dir)

    # Disallowed config (e.g. C2 or C6 without --allow-c6-equivalence) is refused
    with pytest.raises(HeldoutSealError, match="Disallowed config"):
        await runner.run_benchmark(
            scenarios=[scenario],
            configs=["C2"],
            num_trials=1,
            heldout_manifest_path=manifest,
            seal_path=seal_file,
            repo_root=None,
        )
    with pytest.raises(HeldoutSealError, match="equivalence"):
        await runner.run_benchmark(
            scenarios=[scenario],
            configs=["C6"],
            num_trials=1,
            heldout_manifest_path=manifest,
            seal_path=seal_file,
            repo_root=None,
        )

    # Valid primary run for C0, C1, C7 succeeds once
    run_dir = await runner.run_benchmark(
        scenarios=[scenario],
        configs=["C0", "C1", "C7"],
        num_trials=1,
        heldout_manifest_path=manifest,
        seal_path=seal_file,
        repo_root=None,
    )
    meta = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert meta["heldout"] is True
    assert meta["heldout_manifest_sha256"] == compute_manifest_sha256(manifest)

    # Second run for C7 in same output_root is refused (one run per config)
    with pytest.raises(HeldoutSealError, match="One run per config"):
        await runner.run_benchmark(
            scenarios=[scenario],
            configs=["C7"],
            num_trials=1,
            heldout_manifest_path=manifest,
            seal_path=seal_file,
            repo_root=None,
        )

    # C6 equivalence-only run succeeds once when allow_c6_equivalence=True
    eq_dir = await runner.run_benchmark(
        scenarios=[scenario],
        configs=["C6"],
        num_trials=1,
        heldout_manifest_path=manifest,
        seal_path=seal_file,
        allow_c6_equivalence=True,
        repo_root=None,
    )
    assert (eq_dir / "manifest.json").exists()


def test_post_seal_frozen_scope_change_invalidates_run(tmp_path: Path) -> None:
    """Any frozen-scope change after sealing must invalidate held-out verification."""
    repo = _init_tiny_frozen_repo(tmp_path)
    manifest = repo / "benchmark" / "heldout" / "manifest.json"
    seal_file = repo / "benchmark" / "heldout" / "SEAL.txt"
    _write_synthetic_heldout_manifest(manifest)

    assert (
        seal_main(
            [
                "seal",
                "--manifest",
                str(manifest),
                "--seal",
                str(seal_file),
                "--repo-root",
                str(repo),
            ]
        )
        == 0
    )
    assert (
        seal_main(
            [
                "verify",
                "--manifest",
                str(manifest),
                "--seal",
                str(seal_file),
                "--configs",
                "C0,C1,C7",
                "--repo-root",
                str(repo),
            ]
        )
        == 0
    )

    # Modify a frozen file post-seal -> verification must fail closed
    tampered_repo = tmp_path / "tampered"
    shutil.copytree(repo, tampered_repo)
    (tampered_repo / "mcpsec_core" / "__init__.py").write_text(
        "# post-seal edit\n", encoding="utf-8"
    )

    with pytest.raises(HeldoutSealError, match="invalidated"):
        verify_heldout_seal(
            tampered_repo / "benchmark" / "heldout" / "manifest.json",
            tampered_repo / "benchmark" / "heldout" / "SEAL.txt",
            configs=["C0", "C1", "C7"],
            repo_root=tampered_repo,
        )
