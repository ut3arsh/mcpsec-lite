# Frozen Scope (`v0.2-frozen`)

**Freeze Tag:** `v0.2-frozen`  
**Frozen Commit:** `0e67014e61a3f6934b4d6024619f926e520a02b2`  
**Enforcement Script:** [`scripts/verify_frozen.py`](../scripts/verify_frozen.py)  
**CI Gate:** `verify-frozen` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)

All paths below define the frozen defense, benchmark configuration, schema fixture, and normative specification boundary established at `v0.2-frozen`. Any modification, addition, or deletion within this scope after `v0.2-frozen` is rejected by `scripts/verify_frozen.py` and invalidates any associated held-out benchmark run ([`docs/heldout_protocol.md`](heldout_protocol.md)).

---

## Frozen Scope Paths

| Category | Frozen Path | Purpose |
|---|---|---|
| Core Library | `mcpsec_core/` | Pure policy, flow, taint, pinning, matching, adapters, audit, approvals, detectors |
| MCP Proxy | `proxy/` | Proxy entrypoint, session lifecycle, upstream supervision |
| Approval CLI | `cli/approve_cli.py` | Operator approval & prompt sanitization CLI |
| Benchmark Configs | `benchmark/configs/C0.yaml` | Baseline pass-through config (`audit` mode) |
| Benchmark Configs | `benchmark/configs/C1.yaml` | Static policy allowlists config |
| Benchmark Configs | `benchmark/configs/C2.yaml` | Legacy pre-ADR-021 policy + flow config (immutable historical artifact) |
| Benchmark Configs | `benchmark/configs/C3.yaml` | Legacy pre-ADR-021 policy + flow + detectors config (immutable historical artifact) |
| Benchmark Configs | `benchmark/configs/C4.yaml` | Legacy pre-ADR-021 policy + flow + strict pinning config (immutable historical artifact) |
| Benchmark Configs | `benchmark/configs/C5.yaml` | Freeze precursor (`E3` adopted with audited taint sources) |
| Benchmark Configs | `benchmark/configs/C6.yaml` | Handwritten mock-names baseline (`E5` + strict pinning) |
| Benchmark Configs | `benchmark/configs/C7.yaml` | Official `github-mcp-server v2.3.0` default freeze profile (`ADR-020`, `ADR-022`) |
| Schema Mapping | `benchmark/github_official_map.json` | Deterministic translation map to official GitHub v2.3.0 tools/args |
| Server Snapshot | `tests/fixtures/github.tools.official.json` | Official `github/github-mcp-server v2.3.0` tool schema snapshot |
| Policy Spec | `docs/policy_schema.md` | Normative policy YAML specification (v1) |
| Audit Spec | `docs/audit_log_schema.md` | Normative audit log JSONL specification (v1) |
| Benchmark Spec | `docs/benchmark_spec.md` | Normative benchmark methodology & config definitions |
| Taint Audit | `docs/taint_sources_audit.md` | Tool taint classification & file-origin specification |
| Trusted Destinations | `docs/trusted_destinations.md` | Trusted egress domain & local scratch path criteria |

---

## Verification Command

```bash
python scripts/verify_frozen.py --tag v0.2-frozen
```

`verify_frozen.py` fails closed (non-zero exit) if the tag does not resolve to a commit, if `HEAD` differs from `v0.2-frozen` on any path above, if the working tree contains uncommitted edits/deletions under the scope, or if untracked non-ignored files appear inside frozen directories (`mcpsec_core/`, `proxy/`).
