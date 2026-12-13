# cadence-aaif-verify

Pure-Python, zero-dependency, offline synthetic verification fixtures for the
AAIF `wg-identity-trust` operational viewpoint scenarios proposed in list message `#111`.

Every scenario varies **one condition at a time** so a Relying Party or Auditor
can determine from content-addressed records alone why an outcome changed.

## Quick start

```bash
pip install -e .
cadence-aaif-verify run --out ./fixtures_out
cadence-aaif-verify verify --in ./fixtures_out
cadence-aaif-verify tamper-check --in ./fixtures_out
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m cadence_aaif_verify.cli run --out ./fixtures_out
PYTHONPATH=src python3 -m cadence_aaif_verify.cli verify --in ./fixtures_out
PYTHONPATH=src python3 -m cadence_aaif_verify.cli tamper-check --in ./fixtures_out
```

## Paired scenarios (8 cases)

| Case | Group | Varied condition | Expected outcome | Reason code |
|---|---|---|---|---|
| `C1` | Checkpoint + stale correction | Affected task, downstream reader holds older correction | `WITHHELD` | `stale_correction_unverified_freshness` |
| `C2` | Checkpoint + stale correction | Affected task, downstream reader applies latest correction digest | `ALLOWED` | `fresh_correction_verified` |
| `C3` | Checkpoint + stale correction | Unaffected task, downstream reader holds older correction | `ALLOWED` | `unaffected_dependency_path` |
| `C4` | Revocation precedence | Delegation revoked at Relying Party, all behavioral checks pass | `REFUSED` | `revocation_precedence` |
| `C5` | Revocation precedence | Delegation active at Relying Party, all behavioral checks pass | `ALLOWED` | `active_delegation_and_checks_passed` |
| `C6` | Joint authorization (R6) | Two valid credentials belonging to the same person | `REFUSED` | `insufficient_distinct_approvers` |
| `C7` | Joint authorization (R6) | Two distinct authorized people in the same organization | `ALLOWED` | `distinct_approvers_verified` |
| `C8a` / `C8b` | Joint authorization (R6) | Shared Principal root under `distinct_roots=true` vs `false` | `REFUSED` / `ALLOWED` | `shared_root_disallowed` / `common_root_permitted` |

## Scope and licensing boundary

- 100% synthetic test fixtures (zero proprietary runtime code, zero private data, zero network calls).
- Content addressing proves which records were linked and catches any single-field mutation offline.
- Policy checks evaluate explicit authority, revocation precedence, freshness binding, and distinct approver identity separately from behavioral checks.
- **License:** `BSD-3-Clause` (no express patent grant; non-endorsement clause protects `Cadence Continuity Inc.`). This repository covers synthetic conformance fixtures only and conveys no license to any proprietary runtime, continuity architecture, or patent claims.
