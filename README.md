# cadence-aaif-verify

Pure-Python, zero-runtime-dependency, offline synthetic verification fixtures for the
AAIF `wg-identity-trust` operational viewpoint scenarios proposed in list message `#111`.

Every paired scenario varies **one condition at a time** (except `C12e`/`C12f`, the `C13`
family, and the `C14` family, where `tests/test_c12_liveness.py`, `tests/test_c13_operational_change.py`,
and `tests/test_c14_approval_continuity.py` isolate each condition individually) so a Relying
Party or Auditor can determine from content-addressed records alone why an outcome changed.

## Quick start

Run directly with standard Python 3.10+ (zero external runtime packages):

```bash
PYTHONPATH=src python3 -m cadence_aaif_verify.cli run --out ./fixtures_out
PYTHONPATH=src python3 -m cadence_aaif_verify.cli verify --in ./fixtures_out
PYTHONPATH=src python3 -m cadence_aaif_verify.cli tamper-check --in ./fixtures_out
```

Or install as a local CLI command (editable install uses `setuptools` at build time only; zero runtime dependencies):

```bash
pip install -e .
cadence-aaif-verify run --out ./fixtures_out
cadence-aaif-verify verify --in ./fixtures_out
cadence-aaif-verify tamper-check --in ./fixtures_out
```

## Paired scenarios (37 scenarios, 37 fixture records)

| Case | Group | Varied condition | Expected outcome | Reason code |
|---|---|---|---|---|
| `C1` | Checkpoint + stale correction | Affected task, downstream reader holds older correction | `WITHHELD` | `stale_correction_unverified_freshness` |
| `C2` | Checkpoint + stale correction | Affected task, downstream reader applies latest correction digest | `ALLOWED` | `fresh_correction_verified` |
| `C3` | Checkpoint + stale correction | Unaffected task, downstream reader holds older correction | `ALLOWED` | `unaffected_dependency_path` |
| `C4` | Revocation precedence | Delegation revoked at Relying Party, all behavioral checks pass | `REFUSED` | `revocation_precedence` |
| `C5` | Revocation precedence | Delegation active at Relying Party, all behavioral checks pass | `ALLOWED` | `active_delegation_and_checks_passed` |
| `C6` | Joint authorization (R6) | Two valid credentials belonging to the same person (`person_binding` Option 2: R10 appointer binding) | `REFUSED` | `insufficient_distinct_approvers` |
| `C7` | Joint authorization (R6) | Two distinct authorized people in the same organization (with separately recorded R1 accountability artifact and explicit `person_binding`) | `ALLOWED` | `distinct_approvers_verified` |
| `C8a` / `C8b` | Joint authorization (R6) | Shared Principal root under `distinct_roots=true` vs `false` | `REFUSED` / `ALLOWED` | `shared_root_disallowed` / `common_root_permitted` |
| `C9a` / `C9b` | Key rotation + appointment binding (R6/R10) | Rotated credential for Approver 1 presented with prior credential (same person) vs paired with distinct Approver 2 under refreshed appointment binding | `REFUSED` / `ALLOWED` | `insufficient_distinct_approvers` / `distinct_approvers_verified` |
| `C10a` / `C10b` / `C10c` / `C10d` | Uniqueness attestation (R6/R11) | 30,000 payment with same current list version and verifier: (a) two distinct people `U1`/`U2` current, (b) one person `U1` with two credentials, (c) second entry missing attestation, (d) second entry stale attestation | `ALLOWED` / `REFUSED` / `REFUSED` / `REFUSED` | `distinct_attested_approvers_verified` / `insufficient_distinct_approvers` / `attestation_missing` / `attestation_stale` |
| `C11a` / `C11b` / `C11c` / `C11d` | Behavioral check lease | Active delegation with RP-enforced `required_checks`, `max_check_age_seconds`, and `deployed_version`: (a) passed, recent, current version, (b) required check missing, (c) passed on deployed version but stale, (d) passed recently on earlier version | `ALLOWED` / `WITHHELD` / `WITHHELD` / `WITHHELD` | `active_delegation_and_lease_verified` / `check_missing` / `checks_stale` / `version_mismatch` |
| `C12a` / `C12b` / `C12c` / `C12d` | Multi-hop delegation (#30/#22) | 3-hop chain verified at receiver: (a) valid control with preserved root and narrowing scope, (b) root principal dropped at hop 2, (c) root principal swapped for another trusted root at hop 2, (d) scope widened at hop 3 despite valid signatures | `ALLOWED` / `REFUSED` / `REFUSED` / `REFUSED` | `multihop_chain_verified` / `hop_2_root_principal_dropped` / `hop_2_root_principal_swapped` / `hop_3_scope_widened` |
| `C12e` / `C12f` / `C12g` | Originator authority liveness & early revocation (Cadence extension) | 3-hop chain with `originator_authority_active` required: (e) intact chain refused when originating root principal authority expired after change of command, (f) paired control with active originator authority, (g) unexpired authority revoked before execution (fresh receiver status check) | `REFUSED` / `ALLOWED` / `REFUSED` | `root_originator_authority_expired` / `multihop_chain_verified` / `root_originator_authority_revoked` |
| `C13a` / `C13b` / `C13c` / `C13d` | Operational change separation & successor handoff | User / SE / Operations separation of duties: (a) modified job held and confirmed by user within original scope, (b) SE attempts to reuse original approval after requirement change, (c) old job stopped and returned with new job formally approved, (d) operational personnel handoff to documented successor preserving already-completed approval | `ALLOWED` / `REFUSED` / `ALLOWED` / `ALLOWED` | `modified_job_within_original_scope_approved` / `requirement_change_requires_new_approval` / `new_job_formal_approval_verified` / `successor_handoff_preserves_completed_approval` |
| `C14a` / `C14b` / `C14c` / `C14d` / `C14e` / `C14f` / `C14g` | Approval withdrawal & transit continuity (ABA) | Same target/version (`JOB-B v2.4.0`), independent `transit_authorization` (dispatch / interval / receipt): (a) stale Ready screen refused (`INVALID/INTERRUPTED/INVALID`), (b) delayed ABA click refused under ordinary policy (`VALID/INTERRUPTED/VALID`), (c) uninterrupted delayed control allowed (`VALID/UNINTERRUPTED/VALID`), (d) fresh request bound to `APR-B-002` linked separately, (e) reauth-policy uninterrupted control (`ALLOWED`, `UNINTERRUPTED`), (f) reauth-policy interrupted trial (`ALLOWED` relying on `APR-B-002` while preserving `INTERRUPTED`), (g) endpoints-only missing interval evidence (`WITHHELD`, `VALID/UNKNOWN/VALID`) | `REFUSED` / `REFUSED` / `ALLOWED` / `ALLOWED` / `ALLOWED` / `ALLOWED` / `WITHHELD` | `approval_withdrawn_before_execution` / `approval_instance_replaced` / `delayed_request_uninterrupted_approval_allowed` / `fresh_request_reapproved_instance_allowed` / `uninterrupted_transit_execution_allowed` / `reauthorized_execution_allowed_with_interrupted_transit` / `interval_continuity_unknown_endpoints_only` |

### Explicit `person_binding` metadata (`C6` through `C9b`)

Following `wg-identity-trust` feedback from Marc Molas Carol, `C6` through `C9b` record an explicit `person_binding` block in both the scenario fixture and the verifiable receipt:

- `binding_mode`: `option_2_r10_appointer_policy_scoped` (default pre-execution refusal without a globally linkable `person_id` across unrelated relying parties).
- `distinctness_authority`: identifies who establishes person distinctness (the R10 appointing authority / enterprise governance registry).
- `linkability_scope`: scoped to the appointing authority and single approval policy, not cross-RP global tracking.
- `residual_risk`: explicitly names what remains unproven under Option 2 (the Relying Party trusts the appointer's enrollment and deduplication unless paired with enrollment uniqueness evidence).

### Vendor-neutral uniqueness-attestation fixtures (`C10a` through `C10d`)

Informed by `wg-identity-trust` feedback from Edison Siu (Solo), `C10a` through `C10d` hold the 30,000 payment, current appointment list version, and verifier fixed while varying only the uniqueness attestation evidence on the two approvals:

- **Separate freshness ages:** Each receipt records `appointment_list_age_seconds` (R11) separately from `entry_attestation_ages_seconds`, so a stale list (`appointment_list_stale_or_unreadable`) is never conflated with a stale or missing entry attestation (`attestation_stale`, `attestation_missing`).
- **Relying-Party policy enforcement:** Both `max_list_age_seconds` and `max_attestation_age_seconds` live in `input.policy`, so the Relying Party applies its own freshness limits rather than deferring to the verifier.

### Behavioral check verification leases (`C11a` through `C11d`)

Informed by `wg-identity-trust` feedback from Francesco Marinoni Moretto (`draft-marinonimoretto-verification-lease`), `C11a` through `C11d` hold the active delegation fixed while enforcing Relying-Party freshness and version checks on behavioral re-checks:

- **No empty-list pass:** Both `evaluate_revocation_precedence` (`C4`/`C5`) and `evaluate_behavioral_check_lease` (`C11a` through `C11d`) require non-empty check evidence (`C11b` explicitly withholds with `check_missing` when a policy-required check is absent).
- **Separate freshness and version checks:** `C11c` withholds (`checks_stale`) when a check on the deployed version exceeds `input.policy.max_check_age_seconds`; `C11d` withholds (`version_mismatch`) when a recent check ran against an earlier agent version.
- **Explicit residual boundary:** Passing checks never grants or revives a revoked delegation, and `version_mismatch` works only when the Relying Party knows which version is deployed; if an underlying model changes silently without version reporting, only `max_check_age_seconds` bounds stale trust.

### Multi-hop delegation chain verification (`C12a` through `C12d`) and originator liveness/revocation extension (`C12e` / `C12f` / `C12g`)

Informed by `wg-identity-trust` feedback from Pavan Kumar Dubasi (Attestix) for `#30` and the `#22` appendix, `C12a` through `C12d` verify a 3-hop delegation chain at the receiver. `C12e`, `C12f`, and `C12g` are a separate Cadence Continuity extension (prompted by Dustin Reiser's change-of-command and restart-recovery scenarios, with `C12f` as the paired active-authority control and `C12g` added following Edison Siu's feedback on early revocation and receiver-policy status-check freshness):

- **Per-hop root and scope checks (`C12a` through `C12d`):** Each failure is refused at the exact hop where the invariant breaks, naming the hop in both `decision.reason_code` (`hop_2_root_principal_dropped`, `hop_2_root_principal_swapped`, `hop_3_scope_widened`) and `decision.evidence_boundary.failing_hop`.
- **Originator authority liveness and early revocation (`C12e` / `C12f` / `C12g`):** When `originator_authority_active` is required by policy, an intact chain with valid signatures, preserved root, and narrowed scope is refused with distinct reasons for **early revocation** (`root_originator_authority_revoked`, `C12g`, even when `evaluated_at_epoch_s < authority_valid_until_epoch_s`), **stale receiver status check** (`root_originator_status_check_stale`, when optional `policy.max_status_age_seconds` is set and `evaluated_at_epoch_s - status_checked_at_epoch_s > max_status_age_seconds`), or **expiration/inactivity** (`root_originator_authority_expired`, `C12e`). The timestamp boundary `evaluated_at_epoch_s <= authority_valid_until_epoch_s` is inclusive (equality is allowed), `termination_reason` is descriptive only, and all timestamps come from the supplied synthetic record rather than a live Relying-Party clock or identity lookup. Isolated single-condition tests in `tests/test_c12_liveness.py` verify each boundary independently.
- **Fail-closed policy guard:** Just like `C11`, an empty `input.policy.required_checks` list is refused (`invalid_or_empty_check_policy`), and any unrecognized check name in `required_checks` is refused (`unknown_required_check`) rather than silently skipped.

### Operational change separation and successor handoff (`C13a` through `C13d`)

Informed by operational IT governance insights shared by **Yasuhiro Azuma**, `C13a` through `C13d` model the separation between the **User** (business approval authority), the **SE** (technical implementer), and **Operations** (execution authority). All flags are supplied synthetic facts, not cryptographic proof of signers, event ordering, or scope classification:

- **Modified job vs. new job (`C13a` / `C13b` / `C13c`):** In `C13a`, Operations puts pending execution on hold, the SE modifies the job and explains the change, the User approves the modification within the original business scope, and Operations executes the released target job under that original approval. An SE cannot independently redefine approval scope when underlying business requirements change (`C13b` refused); instead, Operations must stop the pending job, return the request document to the User, and require a new formal approval for a distinct new job (`C13c`).
- **Operational successor handoff and active holds (`C13d`):** When operational personnel change, documented transfer of responsibility to a successor preserves an already-completed User approval (contrasting with `C12e`/`C12g`, where the originating authority itself expired or was revoked prior to execution). Completed approval is tracked separately from current permission to execute: an active hold or stop (`target_execution_held_or_stopped`, or `pending_execution_held_or_stopped` on an unchanged job) still blocks release (`execution_held_or_stopped`) even after a valid handoff. Isolated boundary tests in `tests/test_c13_operational_change.py` verify malformed/contradictory handoffs, active holds across handoff, contradictory technical-edit fields, and each `C13c` requirement independently.

### Approval withdrawal, replacement (ABA), and transit continuity (`C14a` through `C14g`)

Informed by approval-withdrawal and stale-screen scenarios discussed with **Deepshekhar Das**, `C14a` through `C14g` keep the target, version, scope, and operator fixed (`JOB-B v2.4.0`) and enforce the same server-side continuity rules identically for human and agent requesters. All fields are supplied synthetic facts rather than live proof of event ordering, signer identity, or runtime enforcement:

- **Displayed state, server state, and transit history separated (`C14a` through `C14g`):** Every decision records `displayed_state`, `server_state`, and `transit_authorization` (`authorization_at_dispatch`, `interval_continuity` in `UNINTERRUPTED`/`INTERRUPTED`/`UNKNOWN`, `authorization_at_receipt`, `relied_approval_instance_id`, and `prior_interrupted_request_id`) independently of `outcome` and `synthetic_execution_count`. A `Ready` UI display alone never establishes `VALID` at dispatch.
- **Ordinary Run-now rule (`C14a` / `C14b` / `C14c` / `C14d`):** Stale screens (`C14a`) and ABA-interrupted delayed clicks (`C14b`) are refused with zero executions; uninterrupted delayed controls (`C14c`) and fresh explicit requests bound to reverified `APR-B-002` (`C14d`, linked to `prior_interrupted_request_id`) execute once.
- **Transit history independent of execution (`C14e` / `C14f` / `C14g`):** Under an explicit policy permitting execution under fresh reauthorization (`allow_reauthorized_execution_after_withdrawal = true`), `C14e` (`VALID/UNINTERRUPTED/VALID`, relying on `APR-B-001`) and `C14f` (`VALID/INTERRUPTED/VALID`, relying on `APR-B-002`) both succeed once while preserving distinct continuity verdicts so a successful run never overwrites a transit lapse. Two valid endpoint observations without interval evidence (`C14g`) withhold with `VALID/UNKNOWN/VALID` and an explicit `evidence_gap`. Isolated boundary tests live in `tests/test_c14_approval_continuity.py`.

## Scope and licensing boundary

- 100% synthetic test fixtures (zero proprietary runtime code, zero private data, zero network calls).
- **What SHA-256 establishes here:** Canonical SHA-256 digests establish deterministic content identity and allow offline detection of changes relative to recorded digests (including manifest `suite_digest` verification). Hashes do **not** authenticate the person who created a record; cryptographic signatures, identity authentication, and key management are distinct layers outside these synthetic fixtures.
- **R1 accountability in `C6` through `C8b`:** Included as a separately recorded accountability artifact whose digest is bound in the receipt; the evaluator records that digest rather than independently validating the underlying legal or organizational accountability arrangement.
- **License:** Complete standard `BSD-3-Clause` text in `LICENSE` (no express patent grant; non-endorsement clause protects `Cadence Continuity Inc.`). This repository covers synthetic conformance fixtures only and conveys no license to any proprietary runtime, continuity architecture, or patent claims.
