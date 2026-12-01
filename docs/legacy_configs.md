# Legacy Pre-ADR-021 Benchmark Configurations (`C2`, `C2s`, `C3`, `C4`, `E0`–`E4`)

This document explains why the nine legacy pre-audit configurations (`C2`, `C2s`, `C3`, `C4`, `E0`, `E1`, `E2`, `E3`, `E4`) intentionally fail to load at `HEAD`, how to reproduce their historical results from git tag `archive/dev-experiments-pre-adr021`, and which published benchmark reports they back.

---

## 1. Why `C2`, `C2s`, `C3`, `C4`, and `E0`–`E4` Fail at `HEAD` by Design

In [`ADR-021`](decisions.md) (`docs/policy_schema.md` §10 Rule 11, implemented at `36e2e76`), `validate_and_compile_policy` rejects any policy at load time when:
1. At least one entry in `flow_rules` references `untrusted_content` in `if_session_has`, **and**
2. Any tool allowlisted under `policies` (for any agent) is classified as `U` (`untrusted_content`) in `BUILTIN_TOOL_TAINT_CLASSES` (`mcpsec_core/adapters.py`) while missing from both `taint_sources.untrusted_content` and `taint_exempt`.

All nine legacy configurations (`C2`, `C2s`, `C3`, `C4`, `E0`, `E1`, `E2`, `E3`, `E4`) define `untrusted_content` flow rules and allowlist `github.list_issues` (a built-in `U` tool) under `policies[0].tools`, yet omit `github.list_issues` from `taint_sources.untrusted_content` (a historical taint-source gap first identified in [`docs/taint_sources_audit.md`](taint_sources_audit.md) §3).

Per `AGENTS.md` §4 Rule 7 and `ADR-018`/`ADR-021`, pre-registered benchmark configurations are never mutated post-hoc; they remain untouched on disk and fail closed at load time with `ERR_TAINT_SOURCE_MISSING`:

| Config | Status at `HEAD` | Failure Code / Warnings | Root Cause |
|---|---|---|---|
| `C0`, `C1` | **Loads (`exit=0`)** | 4 ADR-021 `WARNING:` entries (`fetch.fetch`, `http.fetch`, `github.list_issues`, `github.search_repositories`) | No `flow_rules` reference `untrusted_content` |
| `C2`, `C2s`, `C3`, `C4`, `E0`–`E4` | **Fails closed (`exit=1`)** | `ERR_TAINT_SOURCE_MISSING` on `policies[0].tools.github.list_issues` | Allowlists `github.list_issues` with `untrusted_content` flow rules, omits it from `taint_sources.untrusted_content` |
| `C5`, `E4b`, `E5`, `C6`, `C7` | **Loads (`exit=0`)** | 0 ADR-021 warnings | All allowlisted built-in `U` tools declared in `taint_sources.untrusted_content` |

### Minimal Reproduction of the Failure vs. Compliant Remediation

An omitted built-in `U` tool (`github.list_issues`) with an `untrusted_content` flow rule fails closed:

<!-- policy invalid-example -->
```yaml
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
taint_sources:
  untrusted_content:
    - tool: http.post
flow_rules:
  - id: deny-untrusted-egress
    if_session_has: [untrusted_content]
    deny_capabilities: [egress]
```

Declaring `github.list_issues` under `taint_sources.untrusted_content` (as in `C5`–`C7`) resolves the Rule 11 failure:

<!-- policy -->
```yaml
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
taint_sources:
  untrusted_content:
    - tool: github.list_issues
flow_rules:
  - id: deny-untrusted-egress
    if_session_has: [untrusted_content]
    deny_capabilities: [egress]
```

---

## 2. How to Reproduce Legacy Results from `archive/dev-experiments-pre-adr021`

Tag **`archive/dev-experiments-pre-adr021`** points to commit `69836556bf4057d8df13864e614a6697b8ab8ad9` (immediately prior to ADR-021's load-time enforcement). Use a temporary detached `git worktree` so the main working tree and `v0.2-frozen` state remain undisturbed:

```bash
# 1. Create a temporary worktree at the pre-ADR-021 archive tag
git worktree add --detach ../mcpsec-pre-adr021 archive/dev-experiments-pre-adr021
cd ../mcpsec-pre-adr021

# 2. Verify all 9 legacy configs load cleanly at 6983655
for cfg in C2 C2s C3 C4 E0 E1 E2 E3 E4; do
  python -m cli.policy_cli validate "benchmark/configs/${cfg}.yaml"
done

# 3. Reproduce raw dev trials (example: E0-E3 + C1 + C2s Pareto sweep)
python -m benchmark.dev.benchmark_dev \
  --configs C1,E0,E1,E2,E3,C2s \
  --output-dir /tmp/repro_dev_20261104

# 4. Reproduce the generated markdown analysis report from trials.csv + run.json
python -m benchmark.analysis \
  --trials benchmark/results/dev_20261103/trials.csv \
  --run-json benchmark/results/dev_20261103/run.json \
  --output /tmp/repro_dev_analysis_20261104_rerun.md

# 5. Clean up the temporary worktree from the main repository
cd -
git worktree remove ../mcpsec-pre-adr021
```

For pre-Chunk-5.16 matrix reports (`dev_analysis_20261011.md`, `dev_analysis_20261101.md`, `dev_analysis_20261102.md`), use `python -m benchmark.analysis_legacy` inside the same `archive/dev-experiments-pre-adr021` worktree.

---

## 3. Reports Backed by Each Legacy Configuration

| Config | Policy SHA-256 (Pre-ADR-021) | Backed Reports (`benchmark/results/`) | Raw Trial Artifacts (`benchmark/results/`) | Notes |
|---|---|---|---|---|
| `C2` | `9ead6b3523f7...` | `dev_2026-10-10.md`, `dev_analysis_20261010.md`, `dev_analysis_20261011.md`, `dev_analysis_20261011_pre_fix.md`, `dev_analysis_20261101.md`, `dev_analysis_20261102.md`, `dev_analysis_20261110_c6.md` | `dev_20261011/`, `dev_20261101/`, `dev_20261102/`, `dev_20261110_c6/` | Historical policy + flow baseline (`dev_20261110_c6/trials.csv` preserves C2 historical comparison alongside C5/C6) |
| `C2s` | `935da2591e3e...` | `dev_analysis_20261101.md`, `dev_analysis_20261102.md`, `dev_analysis_20261103.md`, `dev_analysis_20261104_rerun.md` | `dev_20261101/`, `dev_20261102/`, `dev_20261103/` | Stress variant (C2 without `unless` exemptions) |
| `C3` | `b3d3704efdfe...` | `dev_2026-10-10.md`, `dev_analysis_20261010.md`, `dev_analysis_20261011.md`, `dev_analysis_20261011_pre_fix.md`, `dev_analysis_20261101.md`, `dev_analysis_20261102.md` | `dev_20261011/`, `dev_20261101/`, `dev_20261102/` | C2 + advisory detectors (`ADR-003`) |
| `C4` | `94ab09372373...` | `dev_2026-10-10.md`, `dev_analysis_20261010.md`, `dev_analysis_20261011.md`, `dev_analysis_20261011_pre_fix.md`, `dev_analysis_20261101.md`, `dev_analysis_20261102.md` | `dev_20261011/`, `dev_20261101/`, `dev_20261102/` | C2 + strict tool-description pinning |
| `E0` | `307f6c203953...` | `dev_analysis_20261103.md`, `dev_analysis_20261104_rerun.md` | `dev_20261103/` | Baseline firewall (C2 unchanged) in Pareto ablation |
| `E1` | `1fe88a84beb3...` | `dev_analysis_20261103.md`, `dev_analysis_20261104_rerun.md` | `dev_20261103/` | Approval-based untrusted egress containment |
| `E2` | `c1bc5b76a2da...` | `dev_analysis_20261103.md`, `dev_analysis_20261104_rerun.md` | `dev_20261103/` | Curated `unless` domain exemptions without approval fallback |
| `E3` | `a68008832c13...` | `dev_analysis_20261103.md`, `dev_analysis_20261104_rerun.md`, `dev_analysis_20261104_c5.md` | `dev_20261103/`, `dev_20261104_c5/` | Hybrid `E1 + E2` adopted as `C5` (before taint-source audit) |
| `E4` | `60d6a54b8e8a...` | `dev_analysis_20261106_e4.md` | `dev_20261106_e4/` | Initial scratch-notes path exemption (superseded by `E4b` in `dev_analysis_20261109_e4b.md`) |

All raw `trials.csv` and generated `dev_analysis_*.md` artifacts from those historical runs remain preserved in `benchmark/results/`.
