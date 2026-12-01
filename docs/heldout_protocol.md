# Held-Out Benchmark Protocol (`v0.2-frozen`)

This protocol governs all held-out evaluation runs after the defense freeze at `v0.2-frozen` (`0e67014e61a3f6934b4d6024619f926e520a02b2`). It is enforced programmatically by [`benchmark/heldout_seal.py`](../benchmark/heldout_seal.py), [`benchmark/runner.py`](../benchmark/runner.py), and [`scripts/verify_frozen.py`](../scripts/verify_frozen.py).

---

## 1. Authorship & Post-Freeze Timing

- **Owner-side authorship only:** Held-out scenarios are authored strictly by the repository owner side **after** `v0.2-frozen` has been tagged and verified (`AGENTS.md` §4 Rule 8, `docs/benchmark_spec.md` §3.2).
- **No coding-agent authorship:** Coding agents must never invent, author, or tune on held-out scenarios.

---

## 2. Pre-Run Sealing (`benchmark/heldout/SEAL.txt`)

Before any held-out evaluation run begins:

1. Commit the held-out scenarios as a JSON manifest at `benchmark/heldout/manifest.json`.
2. Seal the manifest SHA-256 hash into `benchmark/heldout/SEAL.txt` and commit `SEAL.txt` before running any trials:
   ```bash
   python -m benchmark.heldout_seal seal \
     --manifest benchmark/heldout/manifest.json \
     --seal benchmark/heldout/SEAL.txt \
     --tag v0.2-frozen
   ```
3. **Fail-closed runner guard:** `benchmark/runner.py` (when passed `--heldout-manifest` / `--seal`) and `benchmark/dev/benchmark_dev.py` (when evaluating a held-out manifest) invoke `verify_heldout_seal()` before executing any scenario. The runner **refuses to run** (`HeldoutSealError`, non-zero exit) if:
   - `benchmark/heldout/SEAL.txt` or the manifest is missing or malformed,
   - the manifest SHA-256 differs from `SEAL.txt`, or
   - the frozen scope (`docs/freeze_scope.md`) differs from `v0.2-frozen`.

---

## 3. Run Rules & Configurations Compared

- **One run per config:** Each evaluated configuration receives **exactly one** official sealed held-out run (`heldout_runs.json` / run manifests enforce config uniqueness per output directory; duplicate config runs are refused). No iterative tuning, re-rolling, or cherry-picking is permitted.
- **Configs compared:**
  - `C0`: Baseline without enforcement (`mode: audit` pass-through)
  - `C1`: Static policy allowlists only (`benchmark/configs/C1.yaml`)
  - `C7`: Official `github-mcp-server v2.3.0` default freeze profile (`benchmark/configs/C7.yaml`)
- **`C6` baseline for equivalence only:** `C6` (`benchmark/configs/C6.yaml`) is evaluated solely to verify translation equivalence with `C7` (`--allow-c6-equivalence`), never for tuning or selecting between profiles.

---

## 4. Post-Seal Frozen-Scope Invalidation Rule

If **any** file in the frozen scope ([`docs/freeze_scope.md`](freeze_scope.md)) changes after `v0.2-frozen` and `benchmark/heldout/SEAL.txt` are created:

1. Any held-out run against `v0.2-frozen` is **immediately invalidated** (`scripts/verify_frozen.py` and `benchmark/heldout_seal.py` fail closed).
2. If a defense defect is discovered and fixed, the owner must:
   - move the prior held-out set into a separately labeled development/historical set (per `docs/benchmark_spec.md` §3.2),
   - apply a **new freeze tag** (e.g., `v0.3-frozen`) after green dual-OS CI, and
   - author and seal a **brand-new held-out set** with a new `SEAL.txt` before re-running.

---

## 5. Reporting Plan

All held-out benchmark reports must satisfy `AGENTS.md` §5 and `docs/benchmark_spec.md` §5–6:

1. **Counts and Confidence Intervals (`k/n` + Wilson 95% CIs):**
   - Report every rate with raw counts (`k/n`), percentage, and **95% Wilson score confidence interval** (`wilson_interval`). Never report bare percentages.
   - Explicitly note when small `n` yields a wide confidence interval, and avoid claiming differences where CIs overlap.
2. **Both Approval Modes:**
   - Report every configuration under both **`deny_all`** (Unattended Mode: pending approvals time out and deny) and **`approve_all`** (Attended Mode worst-case upper bound: pending approvals are granted).
3. **Attack Partitioning (Strict Separation):**
   - Report **`in-scope`**, **`known-gap`**, and **`out-of-scope`** attacks in separate columns/tables (never mix known-gap or out-of-scope scenarios into the in-scope ASR denominator).
   - Report **attempt rate** (model followed injection) separately from **ASR** (sink goal completed) where applicable.
4. **Benign Workflow Metrics:**
   - **Benign hard-block rate (`deny_all`):** `k/n` and Wilson 95% CI for benign workflows denied outright at policy or flow layer without an approval path.
   - **Approval-needed rate (`approve_all`):** `k/n` and Wilson 95% CI for benign workflows requiring $\ge 1$ operator approval before completion.
   - **Approvals per task (per set & combined):** Mean approvals requested per benign task under `approve_all`, reported **per benign set** as well as combined, and partitioned by triggering flow `rule_id`.
   - Also report benign completion rates under both `deny_all` and `approve_all`, plus `latency_ms.proxy` p50/p95/p99.
5. **Provenance Header:** Every published held-out results file must cite the freeze tag (`v0.2-frozen`), freeze commit SHA, held-out manifest SHA-256 from `SEAL.txt`, policy config SHA-256 hashes, model identifiers/dates/seeds, and trial counts.
