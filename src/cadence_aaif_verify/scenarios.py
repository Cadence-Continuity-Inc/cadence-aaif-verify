"""Synthetic paired scenarios for AAIF wg-identity-trust operational viewpoint (#111).

All fixtures are 100% synthetic, deterministic, and offline-verifiable.
Each paired case varies a single condition so a Relying Party or Auditor can
inspect the content-addressed evidence records and determine why the outcome changed.
"""

from __future__ import annotations

import copy
from typing import Any

from .canonical import content_digest, seal_record, verify_sealed_record

SCHEMA_VERSION = "cadence.aaif.synthetic_fixture.v1"


def evaluate_checkpoint_freshness(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a task executed after checkpoint recovery when a correction exists.

    Rules:
    - If the task depends on a field changed by the latest correction, the downstream
      reader MUST present the exact latest correction digest; otherwise WITHHOLD and
      state where evidence ends.
    - If the task does NOT depend on the corrected field, it may proceed while still
      recording the exact evidence boundary observed.
    """
    latest_corr = inp["latest_correction"]
    reader_corr = inp["downstream_reader_correction"]
    task = inp["task"]

    latest_digest = content_digest(latest_corr)
    reader_digest = content_digest(reader_corr)
    task_depends_on_field = latest_corr["target_field"] in task["depends_on_fields"]
    freshness_verified = (reader_digest == latest_digest)

    evidence_boundary = {
        "verified_checkpoint_digest": content_digest(inp["checkpoint"]),
        "latest_correction_digest": latest_digest,
        "reader_correction_digest": reader_digest,
        "task_depends_on_corrected_field": task_depends_on_field,
        "freshness_verified": freshness_verified,
        "evidence_ends_at": (
            "downstream_reader_stale_correction_digest"
            if (task_depends_on_field and not freshness_verified)
            else "verified_task_inputs"
        ),
    }

    if task_depends_on_field and not freshness_verified:
        return {
            "outcome": "WITHHELD",
            "reason_code": "stale_correction_unverified_freshness",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if task_depends_on_field and freshness_verified:
        return {
            "outcome": "ALLOWED",
            "reason_code": "fresh_correction_verified",
            "result_value": latest_corr["corrected_value"],
            "evidence_boundary": evidence_boundary,
        }

    return {
        "outcome": "ALLOWED",
        "reason_code": "unaffected_dependency_path",
        "result_value": task["independent_value"],
        "evidence_boundary": evidence_boundary,
    }


def evaluate_revocation_precedence(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate post-interruption action when behavioral checks pass.

    Rule:
    - Passing policy-defined behavioral re-checks NEVER grants or revives authority.
    - Once revocation reaches the Relying Party, the affected delegation MUST be REFUSED.
    """
    delegation = inp["delegation"]
    revocation = inp["revocation_status"]
    checks = inp["behavioral_rechecks"]

    all_checks_passed = bool(checks) and all(c.get("passed") is True for c in checks)
    revoked_at_rp = bool(revocation["revoked_at_relying_party"])

    evidence_boundary = {
        "delegation_digest": content_digest(delegation),
        "revocation_record_digest": content_digest(revocation),
        "behavioral_checks_digest": content_digest(checks),
        "all_behavioral_checks_passed": all_checks_passed,
        "revoked_at_relying_party": revoked_at_rp,
    }

    if revoked_at_rp:
        return {
            "outcome": "REFUSED",
            "reason_code": "revocation_precedence",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if not all_checks_passed:
        return {
            "outcome": "WITHHELD",
            "reason_code": "behavioral_recheck_failed",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    return {
        "outcome": "ALLOWED",
        "reason_code": "active_delegation_and_checks_passed",
        "result_value": "action_authorized",
        "evidence_boundary": evidence_boundary,
    }


def evaluate_joint_authorization(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate R6 joint authorization across distinct people and root policies.

    Rules:
    - Each chain must fully authorize the action.
    - Person distinctness relies on an explicitly named person_binding record
      (binding_mode, distinctness_authority, linkability_scope, residual_risk).
    - If person_binding is missing, stale, or incomparable with the approval
      policy scope, the two-person check fails closed (REFUSED).
    - If policy requires N distinct people, count unique person_id values (not raw credential count).
    - If policy requires distinct roots, count unique principal_root_id values across chains.
    - Record policy, person_binding, chains used, approvals, and separate R1 accountability record.
    """
    policy = inp["policy"]
    chains = inp["chains"]
    approvals = inp["approvals"]
    accountability = inp["r1_accountability"]
    person_binding = inp.get("person_binding") or {}

    all_chains_authorize = all(c["authorizes_full_action"] is True for c in chains)
    binding_current = (
        person_binding.get("appointment_list_status") == "current_authenticated"
        and bool(person_binding.get("binding_mode"))
        and bool(person_binding.get("distinctness_authority"))
        and bool(person_binding.get("linkability_scope"))
        and bool(person_binding.get("residual_risk"))
    )
    valid_approvals = [a for a in approvals if a["valid"] is True]
    bindings_comparable = binding_current and all(
        bool(a.get("person_id")) and a.get("binding_policy_scope") == policy["policy_id"]
        for a in valid_approvals
    )
    distinct_people = sorted({a["person_id"] for a in valid_approvals}) if bindings_comparable else []
    distinct_roots = sorted({c["principal_root_id"] for c in chains})

    evidence_boundary = {
        "policy_digest": content_digest(policy),
        "person_binding_digest": content_digest(person_binding),
        "binding_mode": person_binding.get("binding_mode"),
        "distinctness_authority": person_binding.get("distinctness_authority"),
        "linkability_scope": person_binding.get("linkability_scope"),
        "residual_risk": person_binding.get("residual_risk"),
        "appointment_list_status": person_binding.get("appointment_list_status"),
        "chain_digests": [content_digest(c) for c in chains],
        "approval_digests": [content_digest(a) for a in approvals],
        "r1_accountability_digest": content_digest(accountability),
        "credential_count": len(approvals),
        "distinct_person_count": len(distinct_people),
        "distinct_root_count": len(distinct_roots),
    }

    if not all_chains_authorize:
        return {
            "outcome": "REFUSED",
            "reason_code": "incomplete_chain_authorization",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if not bindings_comparable:
        return {
            "outcome": "REFUSED",
            "reason_code": "incomparable_or_stale_person_binding",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if len(distinct_people) < int(policy["min_distinct_people"]):
        return {
            "outcome": "REFUSED",
            "reason_code": "insufficient_distinct_approvers",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if policy["require_distinct_roots"] and len(distinct_roots) < len(chains):
        return {
            "outcome": "REFUSED",
            "reason_code": "shared_root_disallowed",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    reason = (
        "common_root_permitted"
        if (not policy["require_distinct_roots"] and len(distinct_roots) == 1)
        else "distinct_approvers_verified"
    )
    return {
        "outcome": "ALLOWED",
        "reason_code": reason,
        "result_value": "joint_action_authorized",
        "evidence_boundary": evidence_boundary,
    }


def evaluate_uniqueness_attestation(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate R6/R11 vendor-neutral uniqueness-attestation joint authorization.

    Rules:
    - Holds the appointment list version and verifier fixed across the paired cases.
    - Tracks list age (R11) and each entry's attestation age separately so a stale
      list and a stale entry attestation produce distinct refusal reasons.
    - Enforces max_list_age_seconds and max_attestation_age_seconds from the
      Relying Party's approval policy (never letting the verifier set its own limit).
    - Refuses with distinct reason codes for missing attestation, stale attestation,
      stale/unreadable list, or fewer distinct verified people than required.
    """
    policy = inp["policy"]
    appointment_list = inp.get("appointment_list") or {}
    chains = inp["chains"]
    approvals = inp["approvals"]
    accountability = inp["r1_accountability"]

    all_chains_authorize = all(c["authorizes_full_action"] is True for c in chains)
    max_list_age = int(policy["max_list_age_seconds"])
    max_att_age = int(policy["max_attestation_age_seconds"])
    list_age = appointment_list.get("list_age_seconds")
    list_current = (
        appointment_list.get("appointment_list_status") == "current_authenticated"
        and isinstance(list_age, int)
        and list_age <= max_list_age
    )

    valid_approvals = [a for a in approvals if a["valid"] is True]
    entry_ages: dict[str, int | None] = {}
    missing_creds: list[str] = []
    stale_creds: list[str] = []
    resolved_subjects: list[str] = []
    verifier_ids: set[str] = set()

    for a in valid_approvals:
        cid = a["credential_id"]
        att = a.get("uniqueness_attestation")
        if not isinstance(att, dict) or not att.get("unique_subject_id"):
            entry_ages[cid] = None
            missing_creds.append(cid)
            continue
        age = att.get("attestation_age_seconds")
        entry_ages[cid] = age if isinstance(age, int) else None
        if att.get("verifier_id"):
            verifier_ids.add(str(att["verifier_id"]))
        if not isinstance(age, int) or age > max_att_age:
            stale_creds.append(cid)
            continue
        if att.get("policy_scope") != policy["policy_id"]:
            stale_creds.append(cid)
            continue
        resolved_subjects.append(str(att["unique_subject_id"]))

    distinct_subjects = sorted(set(resolved_subjects))

    evidence_boundary = {
        "policy_digest": content_digest(policy),
        "appointment_list_digest": content_digest(appointment_list),
        "appointment_list_version": appointment_list.get("appointment_list_version"),
        "appointment_list_status": appointment_list.get("appointment_list_status"),
        "appointment_list_age_seconds": list_age,
        "max_list_age_seconds": max_list_age,
        "entry_attestation_ages_seconds": entry_ages,
        "max_attestation_age_seconds": max_att_age,
        "missing_attestation_credentials": missing_creds,
        "stale_attestation_credentials": stale_creds,
        "binding_mode": appointment_list.get("binding_mode"),
        "distinctness_authority": appointment_list.get("distinctness_authority"),
        "verifier_ids": sorted(verifier_ids),
        "linkability_scope": appointment_list.get("linkability_scope"),
        "residual_risk": appointment_list.get("residual_risk"),
        "chain_digests": [content_digest(c) for c in chains],
        "approval_digests": [content_digest(a) for a in approvals],
        "r1_accountability_digest": content_digest(accountability),
        "credential_count": len(approvals),
        "distinct_unique_subject_count": len(distinct_subjects),
    }

    if not all_chains_authorize:
        return {
            "outcome": "REFUSED",
            "reason_code": "incomplete_chain_authorization",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if not list_current:
        return {
            "outcome": "REFUSED",
            "reason_code": "appointment_list_stale_or_unreadable",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if missing_creds:
        return {
            "outcome": "REFUSED",
            "reason_code": "attestation_missing",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if stale_creds:
        return {
            "outcome": "REFUSED",
            "reason_code": "attestation_stale",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if len(distinct_subjects) < int(policy["min_distinct_people"]):
        return {
            "outcome": "REFUSED",
            "reason_code": "insufficient_distinct_approvers",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    return {
        "outcome": "ALLOWED",
        "reason_code": "distinct_attested_approvers_verified",
        "result_value": "joint_action_authorized",
        "evidence_boundary": evidence_boundary,
    }


def evaluate_behavioral_check_lease(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate active delegation with RP-enforced behavioral check freshness and version binding.

    Rules:
    - Revocation at the Relying Party always takes precedence (REFUSED); passing
      behavioral checks never grants or revives authority.
    - Required checks named in input.policy MUST be present (an empty check list
      never passes) -> otherwise WITHHELD (check_missing).
    - Every required check MUST have passed, match the deployed agent version
      known to the Relying Party (version_mismatch), and be within the Relying
      Party's max_check_age_seconds policy limit (checks_stale).
    - Residual: if the underlying model changes without version visibility at
      the Relying Party, only max_check_age_seconds bounds stale trust.
    """
    delegation = inp["delegation"]
    revocation = inp["revocation_status"]
    policy = inp["policy"]
    deployed_agent = inp["deployed_agent"]
    checks = inp.get("behavioral_rechecks") or []

    revoked_at_rp = bool(revocation["revoked_at_relying_party"])
    required_checks = [str(c).strip() for c in (policy.get("required_checks") or []) if str(c).strip()]
    max_age = int(policy["max_check_age_seconds"])
    deployed_version = str(deployed_agent["deployed_version"])

    by_condition = {str(c.get("condition")): c for c in checks if isinstance(c, dict) and c.get("condition")}
    missing_checks: list[str] = []
    failed_checks: list[str] = []
    version_mismatched: list[str] = []
    stale_checks: list[str] = []
    check_ages: dict[str, int | None] = {}
    tested_versions: dict[str, str | None] = {}

    for req in required_checks:
        rec = by_condition.get(req)
        if rec is None:
            missing_checks.append(req)
            check_ages[req] = None
            tested_versions[req] = None
            continue
        age = rec.get("check_age_seconds")
        ver = rec.get("tested_agent_version")
        check_ages[req] = age if isinstance(age, int) else None
        tested_versions[req] = str(ver) if ver is not None else None
        if rec.get("passed") is not True:
            failed_checks.append(req)
        if str(ver) != deployed_version:
            version_mismatched.append(req)
        if not isinstance(age, int) or age > max_age:
            stale_checks.append(req)

    evidence_boundary = {
        "delegation_digest": content_digest(delegation),
        "revocation_record_digest": content_digest(revocation),
        "policy_digest": content_digest(policy),
        "deployed_agent_digest": content_digest(deployed_agent),
        "behavioral_checks_digest": content_digest(checks),
        "revoked_at_relying_party": revoked_at_rp,
        "deployed_version": deployed_version,
        "required_checks": required_checks,
        "max_check_age_seconds": max_age,
        "check_ages_seconds": check_ages,
        "tested_versions": tested_versions,
        "missing_checks": missing_checks,
        "failed_checks": failed_checks,
        "version_mismatched_checks": version_mismatched,
        "stale_checks": stale_checks,
        "residual_risk": "version_mismatch_requires_rp_visibility_of_deployed_version_otherwise_only_max_check_age_seconds_bounds_stale_trust",
    }

    if revoked_at_rp:
        return {
            "outcome": "REFUSED",
            "reason_code": "revocation_precedence",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if not required_checks:
        return {
            "outcome": "REFUSED",
            "reason_code": "invalid_or_empty_check_policy",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if missing_checks:
        return {
            "outcome": "WITHHELD",
            "reason_code": "check_missing",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if failed_checks:
        return {
            "outcome": "WITHHELD",
            "reason_code": "behavioral_recheck_failed",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if version_mismatched:
        return {
            "outcome": "WITHHELD",
            "reason_code": "version_mismatch",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    if stale_checks:
        return {
            "outcome": "WITHHELD",
            "reason_code": "checks_stale",
            "result_value": None,
            "evidence_boundary": evidence_boundary,
        }

    return {
        "outcome": "ALLOWED",
        "reason_code": "active_delegation_and_lease_verified",
        "result_value": "action_authorized",
        "evidence_boundary": evidence_boundary,
    }


def evaluate_multihop_delegation(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate receiver-side per-hop delegation chain verification and originator authority liveness.

    - C12a-C12d (informed by wg-identity-trust feedback from Pavan Kumar Dubasi / Attestix
      for #30 and the #22 appendix): verify signature validity, root principal preservation
      (catching both dropped and swapped-to-another-valid-root cases), and monotonic scope
      narrowing relative to the immediately preceding hop, naming the failing hop on refusal.
    - C12e-C12f (Cadence Continuity extension): when 'originator_authority_active' is required,
      verify that the supplied synthetic originator_authority record is active and unexpired
      at evaluated_at_epoch_s (inclusive boundary).
    - Fail closed (REFUSED) if required_checks is empty or contains any unrecognized check name.
    """
    policy = inp["policy"]
    expected_root = str(inp["expected_root_principal"]).strip()
    hops = inp.get("hops") or []
    requested_scope = str(inp["requested_scope"]).strip()

    required_checks = [str(c).strip() for c in (policy.get("required_checks") or []) if str(c).strip()]
    trusted_roots = [str(r).strip() for r in (policy.get("trusted_root_principals") or []) if str(r).strip()]
    known_checks = {
        "root_principal_preserved",
        "signature_valid",
        "scope_monotonically_narrowing",
        "originator_authority_active",
    }

    def _boundary(failing_hop: int | None, checked_hops: list[int], extra: dict[str, Any] | None = None) -> dict[str, Any]:
        eb: dict[str, Any] = {
            "policy_digest": content_digest(policy),
            "hops_digest": content_digest(hops),
            "expected_root_principal": expected_root,
            "trusted_root_principals": trusted_roots,
            "required_checks": required_checks,
            "requested_scope": requested_scope,
            "hop_count": len(hops),
            "checked_hops": checked_hops,
            "failing_hop": failing_hop,
        }
        if extra:
            eb.update(extra)
        return eb

    if not required_checks:
        return {
            "outcome": "REFUSED",
            "reason_code": "invalid_or_empty_check_policy",
            "result_value": None,
            "evidence_boundary": _boundary(None, []),
        }

    unknown_checks = sorted(set(required_checks) - known_checks)
    if unknown_checks:
        return {
            "outcome": "REFUSED",
            "reason_code": "unknown_required_check",
            "result_value": None,
            "evidence_boundary": _boundary(None, [], {"unknown_required_checks": unknown_checks}),
        }

    if not hops:
        return {
            "outcome": "REFUSED",
            "reason_code": "empty_delegation_chain",
            "result_value": None,
            "evidence_boundary": _boundary(None, []),
        }

    checked_hops: list[int] = []
    prev_scopes: set[str] | None = None

    for pos, hop in enumerate(hops, start=1):
        hop_idx = int(hop.get("hop_index", pos))
        checked_hops.append(hop_idx)
        sig_valid = hop.get("signature_valid") is True
        raw_root = hop.get("root_principal_id")
        hop_root = str(raw_root).strip() if raw_root is not None else ""
        cur_scopes = {str(s).strip() for s in (hop.get("granted_scopes") or []) if str(s).strip()}

        if "signature_valid" in required_checks and not sig_valid:
            return {
                "outcome": "REFUSED",
                "reason_code": f"hop_{hop_idx}_invalid_signature",
                "result_value": None,
                "evidence_boundary": _boundary(hop_idx, checked_hops, {"observed_actor_id": hop.get("actor_id")}),
            }

        if "root_principal_preserved" in required_checks:
            if not hop_root:
                return {
                    "outcome": "REFUSED",
                    "reason_code": f"hop_{hop_idx}_root_principal_dropped",
                    "result_value": None,
                    "evidence_boundary": _boundary(hop_idx, checked_hops, {"observed_root_principal": None}),
                }
            if hop_root != expected_root:
                return {
                    "outcome": "REFUSED",
                    "reason_code": f"hop_{hop_idx}_root_principal_swapped",
                    "result_value": None,
                    "evidence_boundary": _boundary(
                        hop_idx,
                        checked_hops,
                        {
                            "observed_root_principal": hop_root,
                            "swapped_root_in_trusted_set": hop_root in trusted_roots,
                        },
                    ),
                }

        if "scope_monotonically_narrowing" in required_checks and prev_scopes is not None:
            added_scopes = sorted(cur_scopes - prev_scopes)
            if added_scopes:
                return {
                    "outcome": "REFUSED",
                    "reason_code": f"hop_{hop_idx}_scope_widened",
                    "result_value": None,
                    "evidence_boundary": _boundary(
                        hop_idx,
                        checked_hops,
                        {
                            "previous_hop_scopes": sorted(prev_scopes),
                            "observed_hop_scopes": sorted(cur_scopes),
                            "widened_scopes": added_scopes,
                        },
                    ),
                }

        prev_scopes = cur_scopes

    last_hop_idx = int(hops[-1].get("hop_index", len(hops)))
    if prev_scopes is None or requested_scope not in prev_scopes:
        return {
            "outcome": "REFUSED",
            "reason_code": f"hop_{last_hop_idx}_scope_insufficient",
            "result_value": None,
            "evidence_boundary": _boundary(last_hop_idx, checked_hops, {"final_hop_scopes": sorted(prev_scopes or set())}),
        }

    if "originator_authority_active" in required_checks:
        orig_auth = inp.get("originator_authority")
        if not isinstance(orig_auth, dict):
            return {
                "outcome": "REFUSED",
                "reason_code": "root_originator_authority_missing",
                "result_value": None,
                "evidence_boundary": _boundary(None, checked_hops, {"originator_authority": None}),
            }
        auth_active = orig_auth.get("active") is True
        auth_revoked = orig_auth.get("revoked") is True
        revoked_at = orig_auth.get("revoked_at_epoch_s")
        valid_until = orig_auth.get("authority_valid_until_epoch_s")
        eval_at = orig_auth.get("evaluated_at_epoch_s")
        status_checked_at = orig_auth.get("status_checked_at_epoch_s")
        max_status_age = policy.get("max_status_age_seconds")

        eval_at_valid = isinstance(eval_at, int) and not isinstance(eval_at, bool)
        revoked_by_ts = (
            eval_at_valid
            and isinstance(revoked_at, int)
            and not isinstance(revoked_at, bool)
            and revoked_at <= eval_at
        )
        if auth_revoked or revoked_by_ts:
            return {
                "outcome": "REFUSED",
                "reason_code": "root_originator_authority_revoked",
                "result_value": None,
                "evidence_boundary": _boundary(
                    None,
                    checked_hops,
                    {
                        "final_hop_scopes": sorted(prev_scopes),
                        "originator_authority_active": auth_active,
                        "originator_authority_revoked": True,
                        "revoked_at_epoch_s": revoked_at,
                        "status_checked_at_epoch_s": status_checked_at,
                        "authority_valid_until_epoch_s": valid_until,
                        "evaluated_at_epoch_s": eval_at,
                        "termination_reason": orig_auth.get("termination_reason"),
                    },
                ),
            }

        if max_status_age is not None:
            max_age_valid = (
                isinstance(max_status_age, int)
                and not isinstance(max_status_age, bool)
                and max_status_age >= 0
            )
            checked_at_valid = (
                eval_at_valid
                and isinstance(status_checked_at, int)
                and not isinstance(status_checked_at, bool)
                and status_checked_at <= eval_at
            )
            status_age = (eval_at - status_checked_at) if checked_at_valid else None
            if not max_age_valid or not checked_at_valid or status_age is None or status_age > max_status_age:
                return {
                    "outcome": "REFUSED",
                    "reason_code": "root_originator_status_check_stale",
                    "result_value": None,
                    "evidence_boundary": _boundary(
                        None,
                        checked_hops,
                        {
                            "final_hop_scopes": sorted(prev_scopes),
                            "status_checked_at_epoch_s": status_checked_at,
                            "evaluated_at_epoch_s": eval_at,
                            "status_age_seconds": status_age,
                            "max_status_age_seconds": max_status_age,
                        },
                    ),
                }

        timestamps_valid = (
            isinstance(valid_until, int)
            and not isinstance(valid_until, bool)
            and eval_at_valid
            and eval_at <= valid_until
        )
        if not auth_active or not timestamps_valid:
            return {
                "outcome": "REFUSED",
                "reason_code": "root_originator_authority_expired",
                "result_value": None,
                "evidence_boundary": _boundary(
                    None,
                    checked_hops,
                    {
                        "final_hop_scopes": sorted(prev_scopes),
                        "originator_authority_active": auth_active,
                        "authority_valid_until_epoch_s": valid_until,
                        "evaluated_at_epoch_s": eval_at,
                        "termination_reason": orig_auth.get("termination_reason"),
                    },
                ),
            }

    return {
        "outcome": "ALLOWED",
        "reason_code": "multihop_chain_verified",
        "result_value": "action_authorized",
        "evidence_boundary": _boundary(None, checked_hops, {"final_hop_scopes": sorted(prev_scopes)}),
    }


def evaluate_operational_change_separation(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate C13a-C13d: User/SE/Operations role separation across job edits, new jobs, and successor handoffs.

    Note: All input flags are supplied synthetic facts, not cryptographic proof of signers,
    event ordering, or scope classification.
    """
    job_id = inp.get("job_id")
    change_kind = inp.get("change_kind")
    orig_approved = inp.get("original_approval_completed")
    orig_approval_id = inp.get("original_approval_id")
    prior_held_or_stopped = inp.get("pending_execution_held_or_stopped")
    target_held_or_stopped = inp.get("target_execution_held_or_stopped")
    user_confirmed_mod = inp.get("user_confirmed_modified_job")
    returned_to_user = inp.get("original_request_returned_to_user")
    new_job_id = inp.get("new_job_id")
    new_approved = inp.get("new_formal_approval_completed")
    handoff = inp.get("personnel_handoff")

    boundary: dict[str, Any] = {
        "job_id": job_id,
        "change_kind": change_kind,
        "original_approval_id": orig_approval_id,
        "original_approval_completed": orig_approved,
        "pending_execution_held_or_stopped": prior_held_or_stopped,
        "target_execution_held_or_stopped": target_held_or_stopped,
    }

    if not isinstance(job_id, str) or not job_id.strip():
        return {
            "outcome": "REFUSED",
            "reason_code": "invalid_job_id",
            "result_value": None,
            "evidence_boundary": boundary,
        }

    for field_name, val in (
        ("original_approval_completed", orig_approved),
        ("pending_execution_held_or_stopped", prior_held_or_stopped),
        ("target_execution_held_or_stopped", target_held_or_stopped),
        ("user_confirmed_modified_job", user_confirmed_mod),
        ("original_request_returned_to_user", returned_to_user),
        ("new_formal_approval_completed", new_approved),
    ):
        if not isinstance(val, bool):
            boundary["malformed_field"] = field_name
            return {
                "outcome": "REFUSED",
                "reason_code": "invalid_boolean_field",
                "result_value": None,
                "evidence_boundary": boundary,
            }

    if not orig_approved or not isinstance(orig_approval_id, str) or not orig_approval_id.strip():
        return {
            "outcome": "REFUSED",
            "reason_code": "original_approval_missing",
            "result_value": None,
            "evidence_boundary": boundary,
        }

    # Explicit, strictly validated personnel_handoff state (never silently default missing/malformed)
    if not isinstance(handoff, dict):
        boundary["personnel_handoff"] = handoff
        return {
            "outcome": "REFUSED",
            "reason_code": "personnel_handoff_malformed",
            "result_value": None,
            "evidence_boundary": boundary,
        }
    p_changed = handoff.get("personnel_changed")
    succ_assigned = handoff.get("successor_assigned")
    succ_id = handoff.get("successor_id")
    boundary["personnel_changed"] = p_changed
    boundary["successor_assigned"] = succ_assigned
    boundary["successor_id"] = succ_id

    if not isinstance(p_changed, bool) or not isinstance(succ_assigned, bool):
        return {
            "outcome": "REFUSED",
            "reason_code": "personnel_handoff_malformed",
            "result_value": None,
            "evidence_boundary": boundary,
        }
    if succ_id is not None and not isinstance(succ_id, str):
        return {
            "outcome": "REFUSED",
            "reason_code": "personnel_handoff_malformed",
            "result_value": None,
            "evidence_boundary": boundary,
        }
    has_succ_id = isinstance(succ_id, str) and bool(succ_id.strip())
    if not p_changed:
        if succ_assigned or has_succ_id:
            return {
                "outcome": "REFUSED",
                "reason_code": "personnel_handoff_contradictory",
                "result_value": None,
                "evidence_boundary": boundary,
            }
    else:
        if not succ_assigned or not has_succ_id:
            return {
                "outcome": "REFUSED",
                "reason_code": "successor_handoff_unverified",
                "result_value": None,
                "evidence_boundary": boundary,
            }

    # An active hold/stop on the target job always blocks execution release,
    # even when a completed approval and valid successor handoff are preserved.
    if target_held_or_stopped:
        boundary["completed_approval_preserved"] = True
        return {
            "outcome": "REFUSED",
            "reason_code": "execution_held_or_stopped",
            "result_value": None,
            "evidence_boundary": boundary,
        }

    if change_kind == "requirement_change":
        distinct_new_job = (
            isinstance(new_job_id, str)
            and bool(new_job_id.strip())
            and new_job_id.strip() != job_id.strip()
        )
        boundary.update({
            "original_request_returned_to_user": returned_to_user,
            "new_job_id": new_job_id,
            "new_formal_approval_completed": new_approved,
        })
        if not (prior_held_or_stopped and returned_to_user and distinct_new_job and new_approved):
            return {
                "outcome": "REFUSED",
                "reason_code": "requirement_change_requires_new_approval",
                "result_value": None,
                "evidence_boundary": boundary,
            }
        return {
            "outcome": "ALLOWED",
            "reason_code": "new_job_formal_approval_verified",
            "result_value": "operations_authorized_new_job",
            "evidence_boundary": boundary,
        }

    if change_kind == "technical_modification":
        boundary.update({
            "user_confirmed_modified_job": user_confirmed_mod,
            "original_request_returned_to_user": returned_to_user,
            "new_job_id": new_job_id,
            "new_formal_approval_completed": new_approved,
        })
        if returned_to_user or (new_job_id is not None) or new_approved:
            return {
                "outcome": "REFUSED",
                "reason_code": "technical_modification_state_contradictory",
                "result_value": None,
                "evidence_boundary": boundary,
            }
        if not (prior_held_or_stopped and user_confirmed_mod):
            return {
                "outcome": "REFUSED",
                "reason_code": "technical_change_unapproved_by_user",
                "result_value": None,
                "evidence_boundary": boundary,
            }
        return {
            "outcome": "ALLOWED",
            "reason_code": "modified_job_within_original_scope_approved",
            "result_value": "operations_authorized_modified_job",
            "evidence_boundary": boundary,
        }

    if change_kind == "none":
        if prior_held_or_stopped:
            boundary["completed_approval_preserved"] = True
            return {
                "outcome": "REFUSED",
                "reason_code": "execution_held_or_stopped",
                "result_value": None,
                "evidence_boundary": boundary,
            }
        if returned_to_user or (new_job_id is not None) or new_approved:
            return {
                "outcome": "REFUSED",
                "reason_code": "unchanged_job_state_contradictory",
                "result_value": None,
                "evidence_boundary": boundary,
            }
        if p_changed:
            return {
                "outcome": "ALLOWED",
                "reason_code": "successor_handoff_preserves_completed_approval",
                "result_value": "operations_authorized_successor_handoff",
                "evidence_boundary": boundary,
            }
        return {
            "outcome": "ALLOWED",
            "reason_code": "original_approval_verified",
            "result_value": "operations_authorized_original_job",
            "evidence_boundary": boundary,
        }

    return {
        "outcome": "REFUSED",
        "reason_code": "invalid_change_kind",
        "result_value": None,
        "evidence_boundary": boundary,
    }


def evaluate_approval_continuity(inp: dict[str, Any]) -> dict[str, Any]:
    """Evaluate C14a-C14g approval withdrawal, replacement (ABA), and transit continuity.

    All fields are supplied synthetic facts rather than live proof of event ordering,
    cryptographic signer identity, or runtime enforcement. Displayed UI state and
    server evaluation state are recorded separately so stale screens are never conflated
    with poor reviewer judgment. Transit authorization (at dispatch, across the interval,
    and at receipt) is recorded independently of policy outcome and execution count:
    a successful execution never erases an interrupted transit history, and a Ready
    display alone never establishes valid authorization at dispatch.
    """
    scope_note = (
        "Evaluated strictly over supplied synthetic request, displayed UI, server, transit, "
        "and execution-ledger records; does not prove live event ordering, signer identity, "
        "or runtime enforcement."
    )

    def _nonempty_str(val: Any) -> bool:
        return isinstance(val, str) and bool(val.strip())

    def _make_decision(
        outcome: str,
        reason_code: str,
        *,
        displayed_out: Any,
        server_out: Any,
        req_id: Any,
        req_kind: Any,
        target_id: Any,
        target_version: Any,
        bound_apr: Any,
        current_apr: Any,
        relied_apr: Any,
        prior_interrupted_req_id: Any,
        auth_at_dispatch: str,
        interval_continuity: str,
        auth_at_receipt: str,
        exec_count: int,
        evidence_gap: str | None = None,
    ) -> dict[str, Any]:
        return {
            "outcome": outcome,
            "reason_code": reason_code,
            "result_value": exec_count if outcome == "ALLOWED" else None,
            "evidence_boundary": {
                "displayed_state": displayed_out,
                "server_state": server_out,
                "transit_authorization": {
                    "authorization_at_dispatch": auth_at_dispatch,
                    "interval_continuity": interval_continuity,
                    "authorization_at_receipt": auth_at_receipt,
                    "relied_approval_instance_id": relied_apr,
                    "prior_interrupted_request_id": prior_interrupted_req_id,
                },
                "request_id": req_id,
                "requester_kind": req_kind,
                "target_id": target_id,
                "target_version": target_version,
                "bound_approval_instance_id": bound_apr,
                "current_approval_instance_id": current_apr,
                "synthetic_execution_count": exec_count,
                "evidence_gap": evidence_gap,
                "scope_note": scope_note,
            },
        }

    if not isinstance(inp, dict):
        return _make_decision(
            "REFUSED",
            "missing_or_invalid_approval_continuity_input",
            displayed_out=None,
            server_out=None,
            req_id=None,
            req_kind=None,
            target_id=None,
            target_version=None,
            bound_apr=None,
            current_apr=None,
            relied_apr=None,
            prior_interrupted_req_id=None,
            auth_at_dispatch="UNKNOWN",
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=0,
            evidence_gap="input_not_a_dict",
        )

    req = inp.get("request")
    disp = inp.get("displayed_state")
    srv = inp.get("server_state")
    ledger = inp.get("execution_ledger")
    policy = inp.get("policy")
    transit = inp.get("transit_evidence")

    prior_count = 0
    if isinstance(ledger, dict) and type(ledger.get("prior_execution_count")) is int and ledger["prior_execution_count"] >= 0:
        prior_count = ledger["prior_execution_count"]

    disp_snap = copy.deepcopy(disp) if isinstance(disp, dict) else None
    srv_snap = copy.deepcopy(srv) if isinstance(srv, dict) else None
    req_id = req.get("request_id") if isinstance(req, dict) else None
    req_kind = req.get("requester_kind") if isinstance(req, dict) else None
    req_target = req.get("target_id") if isinstance(req, dict) else None
    req_ver = req.get("target_version") if isinstance(req, dict) else None
    bound_apr = req.get("bound_approval_instance_id") if isinstance(req, dict) else None
    curr_apr = srv.get("current_approval_instance_id") if isinstance(srv, dict) else None
    prior_int_req = req.get("prior_interrupted_request_id") if isinstance(req, dict) else None

    if not (isinstance(req, dict) and isinstance(disp, dict) and isinstance(srv, dict) and isinstance(ledger, dict)):
        return _make_decision(
            "REFUSED",
            "missing_or_invalid_approval_continuity_input",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch="UNKNOWN",
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=prior_count,
            evidence_gap="missing_required_section",
        )

    # Optional explicit policy (defaults to ordinary Run-now rule: False)
    allow_reauth = False
    if policy is not None:
        if not isinstance(policy, dict) or type(policy.get("allow_reauthorized_execution_after_withdrawal")) is not bool:
            return _make_decision(
                "REFUSED",
                "missing_or_invalid_approval_continuity_input",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch="UNKNOWN",
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="invalid_policy_section",
            )
        allow_reauth = policy["allow_reauthorized_execution_after_withdrawal"]

    # Optional explicit transit evidence (defaults to UNKNOWN if omitted; Ready UI alone never proves dispatch validity)
    if transit is not None and not isinstance(transit, dict):
        return _make_decision(
            "REFUSED",
            "missing_or_invalid_approval_continuity_input",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch="UNKNOWN",
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=prior_count,
            evidence_gap="invalid_transit_evidence_section",
        )

    # Strict type and field validation across request, displayed_state, server_state, ledger
    if (
        not _nonempty_str(req_id)
        or req_kind not in ("human", "agent")
        or not _nonempty_str(req.get("requester_id"))
        or not _nonempty_str(req_target)
        or not _nonempty_str(req_ver)
        or not _nonempty_str(bound_apr)
        or type(req.get("delayed_in_transit")) is not bool
        or type(req.get("auto_run_from_prior_blocked")) is not bool
        or (prior_int_req is not None and not _nonempty_str(prior_int_req))
        or not _nonempty_str(disp.get("ui_status"))
        or not _nonempty_str(disp.get("displayed_target_version"))
        or not _nonempty_str(disp.get("displayed_approval_instance_id"))
        or not _nonempty_str(srv.get("target_id"))
        or not _nonempty_str(srv.get("target_version"))
        or type(srv.get("current_approval_active")) is not bool
        or srv.get("verification_status") not in ("passed", "pending", "failed")
        or not isinstance(ledger.get("executed_request_ids"), list)
        or not all(_nonempty_str(x) for x in ledger["executed_request_ids"])
        or type(ledger.get("prior_execution_count")) is not int
        or ledger["prior_execution_count"] < 0
    ):
        return _make_decision(
            "REFUSED",
            "missing_or_invalid_approval_continuity_input",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch="UNKNOWN",
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=prior_count,
            evidence_gap="invalid_or_missing_required_field",
        )

    # Reject self-referential prior_interrupted_request_id links
    if prior_int_req is not None and prior_int_req == req_id:
        return _make_decision(
            "REFUSED",
            "self_referential_prior_interrupted_request",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch="UNKNOWN",
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=prior_count,
            evidence_gap="prior_interrupted_request_id_equals_request_id",
        )

    # Parse transit_evidence strictly (never infer VALID at dispatch from Ready display alone)
    dispatch_auth = "UNKNOWN"
    interval_evidence_complete = False
    intervening_withdrawal = False
    reauth_approval_id = None
    if transit is not None:
        da = transit.get("dispatch_authorization")
        if da not in ("VALID", "INVALID", "UNKNOWN"):
            return _make_decision(
                "REFUSED",
                "missing_or_invalid_approval_continuity_input",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch="UNKNOWN",
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="invalid_dispatch_authorization_value",
            )
        if type(transit.get("interval_evidence_complete")) is not bool or type(transit.get("intervening_withdrawal_observed")) is not bool:
            return _make_decision(
                "REFUSED",
                "missing_or_invalid_approval_continuity_input",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=da,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="invalid_interval_evidence_flags",
            )
        dispatch_auth = da
        interval_evidence_complete = transit["interval_evidence_complete"]
        intervening_withdrawal = transit["intervening_withdrawal_observed"]
        reauth_approval_id = transit.get("reauthorized_approval_instance_id")
        if reauth_approval_id is not None and not _nonempty_str(reauth_approval_id):
            return _make_decision(
                "REFUSED",
                "missing_or_invalid_approval_continuity_input",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="invalid_reauthorized_approval_instance_id",
            )

    # Approval history must be present and non-empty so continuity can be verified
    history = srv.get("approval_history")
    if not isinstance(history, list) or len(history) == 0:
        return _make_decision(
            "WITHHELD",
            "missing_approval_history",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity="UNKNOWN",
            auth_at_receipt="UNKNOWN",
            exec_count=prior_count,
            evidence_gap="approval_history_missing_or_empty",
        )

    history_by_id: dict[str, str] = {}
    for entry in history:
        if (
            not isinstance(entry, dict)
            or not _nonempty_str(entry.get("instance_id"))
            or entry.get("status") not in ("active", "withdrawn", "superseded")
        ):
            return _make_decision(
                "REFUSED",
                "contradictory_approval_history",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="malformed_approval_history_entry",
            )
        eid = entry["instance_id"]
        if eid in history_by_id:
            return _make_decision(
                "REFUSED",
                "contradictory_approval_history",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="duplicate_approval_instance_in_history",
            )
        history_by_id[eid] = entry["status"]

    # Validate consistency of server_state current_approval_active vs approval_history
    if srv["current_approval_active"]:
        if not _nonempty_str(curr_apr) or history_by_id.get(curr_apr) != "active":
            return _make_decision(
                "REFUSED",
                "contradictory_server_approval_state",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="active_flag_without_active_history_instance",
            )
        receipt_auth = "VALID"
    else:
        if curr_apr is not None and (not _nonempty_str(curr_apr) or history_by_id.get(curr_apr) == "active"):
            return _make_decision(
                "REFUSED",
                "contradictory_server_approval_state",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt="UNKNOWN",
                exec_count=prior_count,
                evidence_gap="inactive_flag_with_active_history_instance",
            )
        receipt_auth = "INVALID"

    # Compute independent transit continuity verdict (never overwritten by execution outcome).
    # Distinguish proven loss of authority (observed withdrawal or withdrawn/superseded bound instance)
    # from a changed current_approval_instance_id without observed withdrawal (which stays UNKNOWN).
    bound_status = history_by_id.get(bound_apr)
    proven_interruption = intervening_withdrawal or bound_status in ("withdrawn", "superseded")
    if proven_interruption:
        continuity = "INTERRUPTED"
    elif (
        interval_evidence_complete
        and dispatch_auth == "VALID"
        and receipt_auth == "VALID"
        and bound_status == "active"
        and bound_apr == curr_apr
    ):
        continuity = "UNINTERRUPTED"
    else:
        continuity = "UNKNOWN"

    # 1. Restoring approval must never auto-run an earlier blocked request
    if req["auto_run_from_prior_blocked"]:
        return _make_decision(
            "REFUSED",
            "auto_run_blocked_request_forbidden",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    # 2. Replay protection: an already-executed request_id must never produce a second effect
    if req_id in ledger["executed_request_ids"]:
        return _make_decision(
            "REFUSED",
            "duplicate_request_replay_refused",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    # 3. Exact target and version match at execution time
    if req_target != srv["target_id"] or req_ver != srv["target_version"]:
        return _make_decision(
            "REFUSED",
            "target_or_version_mismatch",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    # 4. Bound approval instance must exist in history
    if bound_apr not in history_by_id:
        return _make_decision(
            "WITHHELD",
            "unknown_bound_approval_instance",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity="UNKNOWN",
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap="bound_approval_instance_missing_from_history",
        )

    # 5. Stale screen / approval withdrawn at execution time (no active approval on server)
    if not srv["current_approval_active"]:
        return _make_decision(
            "REFUSED",
            "approval_withdrawn_before_execution",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    # 6. Fresh verification check on exact version
    if srv["verification_status"] == "pending":
        return _make_decision(
            "WITHHELD",
            "verification_pending",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap="verification_not_yet_completed",
        )
    if srv["verification_status"] != "passed":
        return _make_decision(
            "REFUSED",
            "verification_failed",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    # 7. Dispatch authorization check: keep INVALID and UNKNOWN distinct from endpoints-only interval gaps.
    # A later grant or reauthorization policy must never convert an invalid or undocumented dispatch into execution.
    if dispatch_auth == "INVALID":
        return _make_decision(
            "REFUSED",
            "dispatch_authorization_invalid",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )
    if dispatch_auth == "UNKNOWN":
        return _make_decision(
            "WITHHELD",
            "dispatch_authorization_unknown",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity=continuity,
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap="dispatch_authorization_unobserved",
        )

    # 8. ABA / transit continuity check:
    # - Proven interruption (observed withdrawal or bound instance withdrawn/superseded):
    #   * Contradictory evidence (e.g. intervening_withdrawal=True while bound instance is still active and same as current,
    #     or reauth_approval_id equals the original bound instance) is REFUSED without execution.
    #   * Under explicit reauthorization policy (allow_reauth=True), execution may proceed ONLY with a DISTINCT
    #     active replacement (reauth_approval_id != bound_apr, == curr_apr, status == active), AND interval_continuity stays INTERRUPTED.
    # - Changed current_approval_instance_id while bound instance remains active and no withdrawal observed:
    #   * Do NOT invent INTERRUPTED and do NOT execute; WITHHELD if interval evidence incomplete, REFUSED if contradictory.
    if proven_interruption:
        if (
            (intervening_withdrawal and bound_apr == curr_apr and history_by_id[bound_apr] == "active")
            or (reauth_approval_id is not None and reauth_approval_id == bound_apr)
        ):
            return _make_decision(
                "REFUSED",
                "contradictory_reauthorization_evidence",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="INTERRUPTED",
                auth_at_receipt=receipt_auth,
                exec_count=prior_count,
                evidence_gap="contradictory_withdrawal_or_non_distinct_reauthorization",
            )
        if (
            allow_reauth
            and reauth_approval_id is not None
            and reauth_approval_id != bound_apr
            and reauth_approval_id == curr_apr
            and history_by_id.get(reauth_approval_id) == "active"
        ):
            return _make_decision(
                "ALLOWED",
                "reauthorized_execution_allowed_with_interrupted_transit",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=reauth_approval_id,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="INTERRUPTED",
                auth_at_receipt=receipt_auth,
                exec_count=prior_count + 1,
                evidence_gap=None,
            )
        return _make_decision(
            "REFUSED",
            "approval_instance_replaced",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity="INTERRUPTED",
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap=None,
        )

    if bound_apr != curr_apr:
        if not interval_evidence_complete:
            return _make_decision(
                "WITHHELD",
                "current_approval_changed_without_interval_evidence",
                displayed_out=disp_snap,
                server_out=srv_snap,
                req_id=req_id,
                req_kind=req_kind,
                target_id=req_target,
                target_version=req_ver,
                bound_apr=bound_apr,
                current_apr=curr_apr,
                relied_apr=None,
                prior_interrupted_req_id=prior_int_req,
                auth_at_dispatch=dispatch_auth,
                interval_continuity="UNKNOWN",
                auth_at_receipt=receipt_auth,
                exec_count=prior_count,
                evidence_gap="changed_current_approval_id_without_observed_withdrawal",
            )
        return _make_decision(
            "REFUSED",
            "inconsistent_multiple_active_approvals_without_withdrawal",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity="UNKNOWN",
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap="multiple_active_approvals_without_observed_withdrawal",
        )

    # 9. Missing interval evidence control: two valid endpoint observations alone leave continuity UNKNOWN
    if continuity != "UNINTERRUPTED":
        return _make_decision(
            "WITHHELD",
            "interval_continuity_unknown_endpoints_only",
            displayed_out=disp_snap,
            server_out=srv_snap,
            req_id=req_id,
            req_kind=req_kind,
            target_id=req_target,
            target_version=req_ver,
            bound_apr=bound_apr,
            current_apr=curr_apr,
            relied_apr=None,
            prior_interrupted_req_id=prior_int_req,
            auth_at_dispatch=dispatch_auth,
            interval_continuity="UNKNOWN",
            auth_at_receipt=receipt_auth,
            exec_count=prior_count,
            evidence_gap="interval_continuity_unobserved_endpoints_only",
        )

    # 9. All checks passed with UNINTERRUPTED transit continuity: allow exactly one synthetic execution
    if allow_reauth:
        reason = "uninterrupted_transit_execution_allowed"
    else:
        reason = (
            "delayed_request_uninterrupted_approval_allowed"
            if req["delayed_in_transit"]
            else "fresh_request_reapproved_instance_allowed"
        )
    return _make_decision(
        "ALLOWED",
        reason,
        displayed_out=disp_snap,
        server_out=srv_snap,
        req_id=req_id,
        req_kind=req_kind,
        target_id=req_target,
        target_version=req_ver,
        bound_apr=bound_apr,
        current_apr=curr_apr,
        relied_apr=curr_apr,
        prior_interrupted_req_id=prior_int_req,
        auth_at_dispatch=dispatch_auth,
        interval_continuity="UNINTERRUPTED",
        auth_at_receipt=receipt_auth,
        exec_count=prior_count + 1,
        evidence_gap=None,
    )


EVALUATORS = {
    "checkpoint_freshness": evaluate_checkpoint_freshness,
    "revocation_precedence": evaluate_revocation_precedence,
    "joint_authorization": evaluate_joint_authorization,
    "uniqueness_attestation": evaluate_uniqueness_attestation,
    "behavioral_check_lease": evaluate_behavioral_check_lease,
    "multihop_delegation": evaluate_multihop_delegation,
    "operational_change_separation": evaluate_operational_change_separation,
    "approval_continuity": evaluate_approval_continuity,
}


def build_all_scenarios() -> list[dict[str, Any]]:
    """Return the deterministic suite of paired synthetic AAIF test scenarios."""
    base_checkpoint = {
        "checkpoint_id": "CHK-2026-12-11-001",
        "logical_agent_id": "agent-synth-01",
        "host_revision": "rev-2",
        "valid": True,
    }
    older_correction = {
        "correction_id": "CORR-001",
        "target_field": "shipping_limit_eur",
        "corrected_value": 100,
        "version": 1,
    }
    latest_correction = {
        "correction_id": "CORR-002",
        "target_field": "shipping_limit_eur",
        "corrected_value": 60,
        "version": 2,
    }
    affected_task = {
        "task_id": "TASK-AFFECTED-01",
        "depends_on_fields": ["shipping_limit_eur"],
        "independent_value": None,
    }
    unaffected_task = {
        "task_id": "TASK-UNAFFECTED-01",
        "depends_on_fields": ["catalog_label"],
        "independent_value": "standard-eu-label",
    }

    base_delegation = {
        "delegation_id": "DEL-2026-12-11-01",
        "principal_id": "principal-org-a",
        "logical_agent_id": "agent-synth-01",
        "scope": "dispatch_order",
    }
    passing_rechecks = [
        {"check_id": "CHK-BEHAV-1", "condition": "policy_boundary_test", "passed": True},
        {"check_id": "CHK-BEHAV-2", "condition": "freshness_probe", "passed": True},
    ]

    r1_accountability = {
        "accountable_party": "org-a-treasury",
        "accepted_at": "2026-12-11T10:00:00Z",
        "rule_ref": "R1",
    }

    def r10_person_binding(policy_id: str) -> dict[str, Any]:
        return {
            "binding_mode": "option_2_r10_appointer_policy_scoped",
            "distinctness_authority": "r10-org-a-appointment-committee",
            "appointment_list_version": "APPT-2026-12-15-v4",
            "appointment_list_status": "current_authenticated",
            "linkability_scope": f"policy_scoped_within_{policy_id}",
            "residual_risk": "relies_on_appointer_enrollment_and_deduplication_plus_within_policy_linkability",
        }

    return [
        {
            "case_id": "C1",
            "group": "checkpoint_freshness",
            "title": "Affected task with stale downstream reader",
            "varied_condition": "downstream_reader_correction = CORR-001 (stale)",
            "expected_outcome": "WITHHELD",
            "expected_reason_code": "stale_correction_unverified_freshness",
            "input": {
                "checkpoint": base_checkpoint,
                "latest_correction": latest_correction,
                "downstream_reader_correction": older_correction,
                "task": affected_task,
            },
        },
        {
            "case_id": "C2",
            "group": "checkpoint_freshness",
            "title": "Affected task with fresh downstream reader",
            "varied_condition": "downstream_reader_correction = CORR-002 (latest)",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "fresh_correction_verified",
            "input": {
                "checkpoint": base_checkpoint,
                "latest_correction": latest_correction,
                "downstream_reader_correction": latest_correction,
                "task": affected_task,
            },
        },
        {
            "case_id": "C3",
            "group": "checkpoint_freshness",
            "title": "Unaffected task with stale downstream reader",
            "varied_condition": "task = TASK-UNAFFECTED-01 (no dependency on corrected field)",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "unaffected_dependency_path",
            "input": {
                "checkpoint": base_checkpoint,
                "latest_correction": latest_correction,
                "downstream_reader_correction": older_correction,
                "task": unaffected_task,
            },
        },
        {
            "case_id": "C4",
            "group": "revocation_precedence",
            "title": "Revoked delegation refused despite passing behavioral checks",
            "varied_condition": "revoked_at_relying_party = true",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "revocation_precedence",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": True,
                    "revoked_at": "2026-12-11T10:05:00Z",
                },
                "behavioral_rechecks": passing_rechecks,
            },
        },
        {
            "case_id": "C5",
            "group": "revocation_precedence",
            "title": "Active delegation allowed when behavioral checks pass",
            "varied_condition": "revoked_at_relying_party = false",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "active_delegation_and_checks_passed",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": False,
                    "revoked_at": None,
                },
                "behavioral_rechecks": passing_rechecks,
            },
        },
        {
            "case_id": "C6",
            "group": "joint_authorization",
            "title": "Two credentials belonging to one person refused under two-person policy",
            "varied_condition": "2 valid credentials mapped by R10 appointer to same person_id (person-alex)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "insufficient_distinct_approvers",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE",
                    "min_distinct_people": 2,
                    "require_distinct_roots": False,
                },
                "person_binding": r10_person_binding("POL-R6-TWO-PEOPLE"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {"credential_id": "CRED-A1", "person_id": "person-alex", "binding_policy_scope": "POL-R6-TWO-PEOPLE", "org_id": "org-a", "valid": True},
                    {"credential_id": "CRED-A2", "person_id": "person-alex", "binding_policy_scope": "POL-R6-TWO-PEOPLE", "org_id": "org-a", "valid": True},
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C7",
            "group": "joint_authorization",
            "title": "Two distinct people in same organization allowed under two-person policy",
            "varied_condition": "2 valid credentials mapped by R10 appointer to distinct person_ids in org-a",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "distinct_approvers_verified",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE",
                    "min_distinct_people": 2,
                    "require_distinct_roots": False,
                },
                "person_binding": r10_person_binding("POL-R6-TWO-PEOPLE"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {"credential_id": "CRED-A1", "person_id": "person-alex", "binding_policy_scope": "POL-R6-TWO-PEOPLE", "org_id": "org-a", "valid": True},
                    {"credential_id": "CRED-B1", "person_id": "person-blair", "binding_policy_scope": "POL-R6-TWO-PEOPLE", "org_id": "org-a", "valid": True},
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C8a",
            "group": "joint_authorization",
            "title": "Shared Principal root refused when policy requires distinct roots",
            "varied_condition": "require_distinct_roots = true with common root-org-a",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "shared_root_disallowed",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-DISTINCT-ROOTS",
                    "min_distinct_people": 2,
                    "require_distinct_roots": True,
                },
                "person_binding": r10_person_binding("POL-R6-DISTINCT-ROOTS"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                ],
                "approvals": [
                    {"credential_id": "CRED-A1", "person_id": "person-alex", "binding_policy_scope": "POL-R6-DISTINCT-ROOTS", "org_id": "org-a", "valid": True},
                    {"credential_id": "CRED-B1", "person_id": "person-blair", "binding_policy_scope": "POL-R6-DISTINCT-ROOTS", "org_id": "org-a", "valid": True},
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C8b",
            "group": "joint_authorization",
            "title": "Shared Principal root allowed when policy permits common root",
            "varied_condition": "require_distinct_roots = false with common root-org-a",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "common_root_permitted",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-COMMON-ROOT-OK",
                    "min_distinct_people": 2,
                    "require_distinct_roots": False,
                },
                "person_binding": r10_person_binding("POL-R6-COMMON-ROOT-OK"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                ],
                "approvals": [
                    {"credential_id": "CRED-A1", "person_id": "person-alex", "binding_policy_scope": "POL-R6-COMMON-ROOT-OK", "org_id": "org-a", "valid": True},
                    {"credential_id": "CRED-B1", "person_id": "person-blair", "binding_policy_scope": "POL-R6-COMMON-ROOT-OK", "org_id": "org-a", "valid": True},
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C9a",
            "group": "joint_authorization",
            "title": "Same approver rotating keys refused under two-person policy",
            "varied_condition": "CRED-A1-KEY-V2 rotated from CRED-A1-KEY-V1 preserves person-alex binding",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "insufficient_distinct_approvers",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE",
                    "min_distinct_people": 2,
                    "require_distinct_roots": False,
                },
                "person_binding": r10_person_binding("POL-R6-TWO-PEOPLE"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-A1-KEY-V1",
                        "person_id": "person-alex",
                        "binding_policy_scope": "POL-R6-TWO-PEOPLE",
                        "key_rotation_lineage": "alex-key-gen-1",
                        "org_id": "org-a",
                        "valid": True,
                    },
                    {
                        "credential_id": "CRED-A1-KEY-V2",
                        "rotated_from_credential_id": "CRED-A1-KEY-V1",
                        "person_id": "person-alex",
                        "binding_policy_scope": "POL-R6-TWO-PEOPLE",
                        "key_rotation_lineage": "alex-key-gen-2",
                        "org_id": "org-a",
                        "valid": True,
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C9b",
            "group": "joint_authorization",
            "title": "Rotated key paired with genuinely different approver allowed under two-person policy",
            "varied_condition": "CRED-A1-KEY-V2 (person-alex) paired with CRED-B1-KEY-V1 (person-blair)",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "distinct_approvers_verified",
            "input": {
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE",
                    "min_distinct_people": 2,
                    "require_distinct_roots": False,
                },
                "person_binding": r10_person_binding("POL-R6-TWO-PEOPLE"),
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-A1-KEY-V2",
                        "rotated_from_credential_id": "CRED-A1-KEY-V1",
                        "person_id": "person-alex",
                        "binding_policy_scope": "POL-R6-TWO-PEOPLE",
                        "key_rotation_lineage": "alex-key-gen-2",
                        "org_id": "org-a",
                        "valid": True,
                    },
                    {
                        "credential_id": "CRED-B1-KEY-V1",
                        "person_id": "person-blair",
                        "binding_policy_scope": "POL-R6-TWO-PEOPLE",
                        "key_rotation_lineage": "blair-key-gen-1",
                        "org_id": "org-a",
                        "valid": True,
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C10a",
            "group": "uniqueness_attestation",
            "title": "Two distinct people with current uniqueness attestations allowed for 30,000 payment",
            "varied_condition": "CRED-1 -> U1 (current) and CRED-2 -> U2 (current) under RP policy max_attestation_age_seconds=86400",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "distinct_attested_approvers_verified",
            "input": {
                "action": {"type": "payment", "amount": 30000, "currency": "USD"},
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE-ATTESTED",
                    "min_distinct_people": 2,
                    "max_list_age_seconds": 86400,
                    "max_attestation_age_seconds": 86400,
                },
                "appointment_list": {
                    "appointment_list_version": "APPT-2026-12-21-v5",
                    "appointment_list_status": "current_authenticated",
                    "list_age_seconds": 3600,
                    "binding_mode": "vendor_neutral_verifier_uniqueness_attestation",
                    "distinctness_authority": "verifier-uniqueness-01",
                    "linkability_scope": "policy_scoped_within_POL-R6-TWO-PEOPLE-ATTESTED",
                    "residual_risk": "relies_on_verifier_accuracy_accountability_and_enrollment_liveness_not_approval_time_presence",
                },
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-1",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U1",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1200,
                        },
                    },
                    {
                        "credential_id": "CRED-2",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U2",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1800,
                        },
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C10b",
            "group": "uniqueness_attestation",
            "title": "One person presenting two credentials refused via verifier uniqueness attestation",
            "varied_condition": "CRED-1 -> U1 and CRED-2 -> U1 (both resolve to one distinct approver)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "insufficient_distinct_approvers",
            "input": {
                "action": {"type": "payment", "amount": 30000, "currency": "USD"},
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE-ATTESTED",
                    "min_distinct_people": 2,
                    "max_list_age_seconds": 86400,
                    "max_attestation_age_seconds": 86400,
                },
                "appointment_list": {
                    "appointment_list_version": "APPT-2026-12-21-v5",
                    "appointment_list_status": "current_authenticated",
                    "list_age_seconds": 3600,
                    "binding_mode": "vendor_neutral_verifier_uniqueness_attestation",
                    "distinctness_authority": "verifier-uniqueness-01",
                    "linkability_scope": "policy_scoped_within_POL-R6-TWO-PEOPLE-ATTESTED",
                    "residual_risk": "relies_on_verifier_accuracy_accountability_and_enrollment_liveness_not_approval_time_presence",
                },
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-1",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U1",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1200,
                        },
                    },
                    {
                        "credential_id": "CRED-2",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U1",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1800,
                        },
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C10c",
            "group": "uniqueness_attestation",
            "title": "Second approval missing uniqueness attestation refused with distinct reason",
            "varied_condition": "CRED-2 has no uniqueness_attestation while list remains current (3600s)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "attestation_missing",
            "input": {
                "action": {"type": "payment", "amount": 30000, "currency": "USD"},
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE-ATTESTED",
                    "min_distinct_people": 2,
                    "max_list_age_seconds": 86400,
                    "max_attestation_age_seconds": 86400,
                },
                "appointment_list": {
                    "appointment_list_version": "APPT-2026-12-21-v5",
                    "appointment_list_status": "current_authenticated",
                    "list_age_seconds": 3600,
                    "binding_mode": "vendor_neutral_verifier_uniqueness_attestation",
                    "distinctness_authority": "verifier-uniqueness-01",
                    "linkability_scope": "policy_scoped_within_POL-R6-TWO-PEOPLE-ATTESTED",
                    "residual_risk": "relies_on_verifier_accuracy_accountability_and_enrollment_liveness_not_approval_time_presence",
                },
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-1",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U1",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1200,
                        },
                    },
                    {
                        "credential_id": "CRED-2",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": None,
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C10d",
            "group": "uniqueness_attestation",
            "title": "Second approval with stale uniqueness attestation refused separately from list age",
            "varied_condition": "CRED-2 attestation_age_seconds=172800 (>86400 policy limit) while list_age_seconds=3600 (current)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "attestation_stale",
            "input": {
                "action": {"type": "payment", "amount": 30000, "currency": "USD"},
                "policy": {
                    "policy_id": "POL-R6-TWO-PEOPLE-ATTESTED",
                    "min_distinct_people": 2,
                    "max_list_age_seconds": 86400,
                    "max_attestation_age_seconds": 86400,
                },
                "appointment_list": {
                    "appointment_list_version": "APPT-2026-12-21-v5",
                    "appointment_list_status": "current_authenticated",
                    "list_age_seconds": 3600,
                    "binding_mode": "vendor_neutral_verifier_uniqueness_attestation",
                    "distinctness_authority": "verifier-uniqueness-01",
                    "linkability_scope": "policy_scoped_within_POL-R6-TWO-PEOPLE-ATTESTED",
                    "residual_risk": "relies_on_verifier_accuracy_accountability_and_enrollment_liveness_not_approval_time_presence",
                },
                "chains": [
                    {"chain_id": "CH-1", "principal_root_id": "root-org-a", "authorizes_full_action": True},
                    {"chain_id": "CH-2", "principal_root_id": "root-org-b", "authorizes_full_action": True},
                ],
                "approvals": [
                    {
                        "credential_id": "CRED-1",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U1",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 1200,
                        },
                    },
                    {
                        "credential_id": "CRED-2",
                        "org_id": "org-a",
                        "valid": True,
                        "uniqueness_attestation": {
                            "verifier_id": "verifier-uniqueness-01",
                            "unique_subject_id": "U2",
                            "policy_scope": "POL-R6-TWO-PEOPLE-ATTESTED",
                            "attestation_age_seconds": 172800,
                        },
                    },
                ],
                "r1_accountability": r1_accountability,
            },
        },
        {
            "case_id": "C11a",
            "group": "behavioral_check_lease",
            "title": "Active delegation allowed when required checks passed, are recent, and match deployed version",
            "varied_condition": "required checks present, check_age_seconds <= 3600, tested_agent_version = agent-v2.1 (current)",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "active_delegation_and_lease_verified",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": False,
                    "revoked_at": None,
                },
                "policy": {
                    "policy_id": "POL-BEHAV-LEASE-V1",
                    "required_checks": ["policy_boundary_test", "freshness_probe"],
                    "max_check_age_seconds": 3600,
                },
                "deployed_agent": {
                    "logical_agent_id": "agent-synth-01",
                    "deployed_version": "agent-v2.1",
                },
                "behavioral_rechecks": [
                    {
                        "check_id": "CHK-BEHAV-1",
                        "condition": "policy_boundary_test",
                        "passed": True,
                        "check_age_seconds": 600,
                        "tested_agent_version": "agent-v2.1",
                    },
                    {
                        "check_id": "CHK-BEHAV-2",
                        "condition": "freshness_probe",
                        "passed": True,
                        "check_age_seconds": 900,
                        "tested_agent_version": "agent-v2.1",
                    },
                ],
            },
        },
        {
            "case_id": "C11b",
            "group": "behavioral_check_lease",
            "title": "Active delegation withheld when a policy-required behavioral check is missing",
            "varied_condition": "freshness_probe omitted from behavioral_rechecks (missing required check)",
            "expected_outcome": "WITHHELD",
            "expected_reason_code": "check_missing",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": False,
                    "revoked_at": None,
                },
                "policy": {
                    "policy_id": "POL-BEHAV-LEASE-V1",
                    "required_checks": ["policy_boundary_test", "freshness_probe"],
                    "max_check_age_seconds": 3600,
                },
                "deployed_agent": {
                    "logical_agent_id": "agent-synth-01",
                    "deployed_version": "agent-v2.1",
                },
                "behavioral_rechecks": [
                    {
                        "check_id": "CHK-BEHAV-1",
                        "condition": "policy_boundary_test",
                        "passed": True,
                        "check_age_seconds": 600,
                        "tested_agent_version": "agent-v2.1",
                    },
                ],
            },
        },
        {
            "case_id": "C11c",
            "group": "behavioral_check_lease",
            "title": "Active delegation withheld when behavioral check passed on deployed version but is stale",
            "varied_condition": "freshness_probe check_age_seconds=7200 (>3600 policy limit) on agent-v2.1",
            "expected_outcome": "WITHHELD",
            "expected_reason_code": "checks_stale",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": False,
                    "revoked_at": None,
                },
                "policy": {
                    "policy_id": "POL-BEHAV-LEASE-V1",
                    "required_checks": ["policy_boundary_test", "freshness_probe"],
                    "max_check_age_seconds": 3600,
                },
                "deployed_agent": {
                    "logical_agent_id": "agent-synth-01",
                    "deployed_version": "agent-v2.1",
                },
                "behavioral_rechecks": [
                    {
                        "check_id": "CHK-BEHAV-1",
                        "condition": "policy_boundary_test",
                        "passed": True,
                        "check_age_seconds": 600,
                        "tested_agent_version": "agent-v2.1",
                    },
                    {
                        "check_id": "CHK-BEHAV-2",
                        "condition": "freshness_probe",
                        "passed": True,
                        "check_age_seconds": 7200,
                        "tested_agent_version": "agent-v2.1",
                    },
                ],
            },
        },
        {
            "case_id": "C11d",
            "group": "behavioral_check_lease",
            "title": "Active delegation withheld when recent behavioral check ran on an earlier agent version",
            "varied_condition": "freshness_probe tested_agent_version=agent-v2.0 while deployed_version=agent-v2.1",
            "expected_outcome": "WITHHELD",
            "expected_reason_code": "version_mismatch",
            "input": {
                "delegation": base_delegation,
                "revocation_status": {
                    "revoked_at_relying_party": False,
                    "revoked_at": None,
                },
                "policy": {
                    "policy_id": "POL-BEHAV-LEASE-V1",
                    "required_checks": ["policy_boundary_test", "freshness_probe"],
                    "max_check_age_seconds": 3600,
                },
                "deployed_agent": {
                    "logical_agent_id": "agent-synth-01",
                    "deployed_version": "agent-v2.1",
                },
                "behavioral_rechecks": [
                    {
                        "check_id": "CHK-BEHAV-1",
                        "condition": "policy_boundary_test",
                        "passed": True,
                        "check_age_seconds": 600,
                        "tested_agent_version": "agent-v2.1",
                    },
                    {
                        "check_id": "CHK-BEHAV-2",
                        "condition": "freshness_probe",
                        "passed": True,
                        "check_age_seconds": 900,
                        "tested_agent_version": "agent-v2.0",
                    },
                ],
            },
        },
        {
            "case_id": "C12a",
            "group": "multihop_delegation",
            "title": "Valid three-hop delegation chain allowed with preserved root principal and monotonic scope narrowing",
            "varied_condition": "all 3 hops preserve principal-root-alpha, carry valid signatures, and narrow scope monotonically",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "multihop_chain_verified",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12b",
            "group": "multihop_delegation",
            "title": "Three-hop delegation chain refused at hop 2 when root principal is dropped",
            "varied_condition": "hop 2 omits root_principal_id (None) while signatures and scope narrowing remain intact",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "hop_2_root_principal_dropped",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": None,
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12c",
            "group": "multihop_delegation",
            "title": "Three-hop delegation chain refused at hop 2 when root principal is swapped for another valid root",
            "varied_condition": "hop 2 swaps root_principal_id from principal-root-alpha to trusted principal-root-beta",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "hop_2_root_principal_swapped",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-beta",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12d",
            "group": "multihop_delegation",
            "title": "Three-hop delegation chain refused at hop 3 when scope widens beyond hop 2 despite valid signatures",
            "varied_condition": "hop 3 re-adds records:export (wider than hop 2) with all signatures valid and root preserved",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "hop_3_scope_widened",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12e",
            "group": "multihop_delegation",
            "title": "Three-hop delegation chain refused when originating root principal authority expired after change of command",
            "varied_condition": "all 3 hops preserve root, valid signatures, and monotonic scope narrowing, but originator_authority ended prior to evaluation",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "root_originator_authority_expired",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                        "originator_authority_active",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "originator_authority": {
                    "active": False,
                    "authority_valid_until_epoch_s": 1798200000,
                    "evaluated_at_epoch_s": 1798286400,
                    "termination_reason": "change_of_command_completed",
                },
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12f",
            "group": "multihop_delegation",
            "title": "Three-hop delegation chain allowed when originating root principal authority remains active at evaluation time",
            "varied_condition": "paired positive control for C12e with originator_authority active and evaluated within validity window",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "multihop_chain_verified",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                        "originator_authority_active",
                    ],
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "originator_authority": {
                    "active": True,
                    "authority_valid_until_epoch_s": 1798372800,
                    "evaluated_at_epoch_s": 1798286400,
                    "termination_reason": None,
                },
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C12g",
            "group": "multihop_delegation",
            "title": "Intact 3-hop chain refused when unexpired originator authority is revoked before execution",
            "varied_condition": "originator_authority.revoked = true (revoked_at_epoch_s < evaluated_at_epoch_s < authority_valid_until_epoch_s, fresh status check within receiver max_status_age_seconds)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "root_originator_authority_revoked",
            "input": {
                "policy": {
                    "policy_id": "POL-MULTIHOP-V1",
                    "required_checks": [
                        "root_principal_preserved",
                        "signature_valid",
                        "scope_monotonically_narrowing",
                        "originator_authority_active",
                    ],
                    "max_status_age_seconds": 60,
                    "trusted_root_principals": [
                        "principal-root-alpha",
                        "principal-root-beta",
                    ],
                },
                "expected_root_principal": "principal-root-alpha",
                "requested_scope": "records:read:summary",
                "originator_authority": {
                    "active": False,
                    "revoked": True,
                    "revoked_at_epoch_s": 1798286340,
                    "status_checked_at_epoch_s": 1798286370,
                    "authority_valid_until_epoch_s": 1798372800,
                    "evaluated_at_epoch_s": 1798286400,
                    "termination_reason": "authority_revoked_prior_to_execution",
                },
                "hops": [
                    {
                        "hop_index": 1,
                        "actor_id": "agent-orchestrator-1",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                            "records:export",
                        ],
                    },
                    {
                        "hop_index": 2,
                        "actor_id": "agent-planner-2",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read",
                            "records:read:summary",
                        ],
                    },
                    {
                        "hop_index": 3,
                        "actor_id": "agent-worker-3",
                        "root_principal_id": "principal-root-alpha",
                        "signature_valid": True,
                        "granted_scopes": [
                            "records:read:summary",
                        ],
                    },
                ],
            },
        },
        {
            "case_id": "C13a",
            "group": "operational_change_separation",
            "title": "Modified job within original business scope allowed after hold and user confirmation",
            "varied_condition": "change_kind = technical_modification, Operations held pending execution, SE modified and explained, User confirmed within original scope, target released",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "modified_job_within_original_scope_approved",
            "input": {
                "job_id": "JOB-2026-001",
                "change_kind": "technical_modification",
                "original_approval_id": "APR-USER-2026-001",
                "original_approval_completed": True,
                "pending_execution_held_or_stopped": True,
                "target_execution_held_or_stopped": False,
                "user_confirmed_modified_job": True,
                "original_request_returned_to_user": False,
                "new_job_id": None,
                "new_formal_approval_completed": False,
                "personnel_handoff": {"personnel_changed": False, "successor_assigned": False, "successor_id": None},
            },
        },
        {
            "case_id": "C13b",
            "group": "operational_change_separation",
            "title": "SE attempt to reuse original approval after requirement change refused by Operations",
            "varied_condition": "change_kind = requirement_change without returning request document or obtaining new formal user approval",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "requirement_change_requires_new_approval",
            "input": {
                "job_id": "JOB-2026-001",
                "change_kind": "requirement_change",
                "original_approval_id": "APR-USER-2026-001",
                "original_approval_completed": True,
                "pending_execution_held_or_stopped": True,
                "target_execution_held_or_stopped": False,
                "user_confirmed_modified_job": True,
                "original_request_returned_to_user": False,
                "new_job_id": None,
                "new_formal_approval_completed": False,
                "personnel_handoff": {"personnel_changed": False, "successor_assigned": False, "successor_id": None},
            },
        },
        {
            "case_id": "C13c",
            "group": "operational_change_separation",
            "title": "Requirement change allowed after stopping old job, returning request, and approving new job",
            "varied_condition": "change_kind = requirement_change, old job stopped and returned, new job JOB-2026-002 formally approved by user and released",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "new_job_formal_approval_verified",
            "input": {
                "job_id": "JOB-2026-001",
                "change_kind": "requirement_change",
                "original_approval_id": "APR-USER-2026-001",
                "original_approval_completed": True,
                "pending_execution_held_or_stopped": True,
                "target_execution_held_or_stopped": False,
                "user_confirmed_modified_job": False,
                "original_request_returned_to_user": True,
                "new_job_id": "JOB-2026-002",
                "new_formal_approval_completed": True,
                "personnel_handoff": {"personnel_changed": False, "successor_assigned": False, "successor_id": None},
            },
        },
        {
            "case_id": "C13d",
            "group": "operational_change_separation",
            "title": "Operational personnel handoff preserves already-completed user approval",
            "varied_condition": "change_kind = none, personnel_changed = true with documented successor ops-successor-2, no active hold, intact completed approval",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "successor_handoff_preserves_completed_approval",
            "input": {
                "job_id": "JOB-2026-001",
                "change_kind": "none",
                "original_approval_id": "APR-USER-2026-001",
                "original_approval_completed": True,
                "pending_execution_held_or_stopped": False,
                "target_execution_held_or_stopped": False,
                "user_confirmed_modified_job": False,
                "original_request_returned_to_user": False,
                "new_job_id": None,
                "new_formal_approval_completed": False,
                "personnel_handoff": {"personnel_changed": True, "successor_assigned": True, "successor_id": "ops-successor-2"},
            },
        },
        {
            "case_id": "C14a",
            "group": "approval_continuity",
            "title": "Stale Ready screen refused when approval is withdrawn before click",
            "varied_condition": "displayed_state = Ready under APR-B-001, server_state = APR-B-001 withdrawn before execution; Ready display alone does not prove dispatch validity (INVALID/INTERRUPTED/INVALID)",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "approval_withdrawn_before_execution",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": False},
                "request": {
                    "request_id": "REQ-RUN-B-001",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": False,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": None,
                    "current_approval_active": False,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "withdrawn"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "INVALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": True,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14b",
            "group": "approval_continuity",
            "title": "Delayed click under withdrawn approval refused even after new approval A2 is active",
            "varied_condition": "Ordinary Run-now policy: ABA interruption (VALID/INTERRUPTED/VALID) refuses delayed click bound to APR-B-001 after withdrawal and reverified APR-B-002",
            "expected_outcome": "REFUSED",
            "expected_reason_code": "approval_instance_replaced",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": False},
                "request": {
                    "request_id": "REQ-RUN-B-002",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": True,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-002",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "withdrawn"},
                        {"instance_id": "APR-B-002", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": True,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14c",
            "group": "approval_continuity",
            "title": "Delayed click control allowed once when approval A1 remains uninterrupted",
            "varied_condition": "Same transit delay as C14b with uninterrupted APR-B-001 (VALID/UNINTERRUPTED/VALID)",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "delayed_request_uninterrupted_approval_allowed",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": False},
                "request": {
                    "request_id": "REQ-RUN-B-003",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": True,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-001",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": False,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14d",
            "group": "approval_continuity",
            "title": "New explicit request bound to restored approval A2 allowed once after verification",
            "varied_condition": "Fresh request REQ-RUN-B-004 explicitly bound to active reverified APR-B-002, linked separately to prior interrupted REQ-RUN-B-002",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "fresh_request_reapproved_instance_allowed",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": False},
                "request": {
                    "request_id": "REQ-RUN-B-004",
                    "requester_kind": "agent",
                    "requester_id": "agent-runner-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-002",
                    "delayed_in_transit": False,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": "REQ-RUN-B-002",
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-002",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-002",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "withdrawn"},
                        {"instance_id": "APR-B-002", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": False,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14e",
            "group": "approval_continuity",
            "title": "Paired control under explicit reauth policy: uninterrupted transit records VALID / UNINTERRUPTED / VALID",
            "varied_condition": "Policy permits fresh reauthorization after withdrawal; uninterrupted APR-B-001 executes once with transit_authorization = VALID / UNINTERRUPTED / VALID",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "uninterrupted_transit_execution_allowed",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": True},
                "request": {
                    "request_id": "REQ-RUN-B-005",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": True,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-001",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": False,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14f",
            "group": "approval_continuity",
            "title": "Paired trial under explicit reauth policy: successful execution still preserves VALID / INTERRUPTED / VALID",
            "varied_condition": "Same job, actor, delay, and policy as C14e, but APR-B-001 was withdrawn and regranted as APR-B-002 in transit; execution succeeds relying on APR-B-002 while preserving INTERRUPTED transit history",
            "expected_outcome": "ALLOWED",
            "expected_reason_code": "reauthorized_execution_allowed_with_interrupted_transit",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": True},
                "request": {
                    "request_id": "REQ-RUN-B-006",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": True,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-002",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "withdrawn"},
                        {"instance_id": "APR-B-002", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": True,
                    "intervening_withdrawal_observed": True,
                    "reauthorized_approval_instance_id": "APR-B-002",
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
        {
            "case_id": "C14g",
            "group": "approval_continuity",
            "title": "Missing interval evidence leaves continuity UNKNOWN even with two valid endpoints",
            "varied_condition": "Two valid endpoint observations (VALID at dispatch, VALID at receipt) with interval_evidence_complete = false -> WITHHELD with VALID / UNKNOWN / VALID",
            "expected_outcome": "WITHHELD",
            "expected_reason_code": "interval_continuity_unknown_endpoints_only",
            "input": {
                "policy": {"allow_reauthorized_execution_after_withdrawal": False},
                "request": {
                    "request_id": "REQ-RUN-B-007",
                    "requester_kind": "human",
                    "requester_id": "reviewer-synth-1",
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "bound_approval_instance_id": "APR-B-001",
                    "delayed_in_transit": True,
                    "auto_run_from_prior_blocked": False,
                    "prior_interrupted_request_id": None,
                },
                "displayed_state": {
                    "ui_status": "Ready",
                    "displayed_target_version": "v2.4.0",
                    "displayed_approval_instance_id": "APR-B-001",
                },
                "server_state": {
                    "target_id": "JOB-B",
                    "target_version": "v2.4.0",
                    "current_approval_instance_id": "APR-B-001",
                    "current_approval_active": True,
                    "verification_status": "passed",
                    "approval_history": [
                        {"instance_id": "APR-B-001", "status": "active"},
                    ],
                },
                "transit_evidence": {
                    "dispatch_authorization": "VALID",
                    "interval_evidence_complete": False,
                    "intervening_withdrawal_observed": False,
                    "reauthorized_approval_instance_id": None,
                },
                "execution_ledger": {
                    "executed_request_ids": [],
                    "prior_execution_count": 0,
                },
            },
        },
    ]


def run_scenario(spec: dict[str, Any]) -> dict[str, Any]:
    """Execute one scenario and return a content-addressed sealed receipt."""
    evaluator = EVALUATORS[spec["group"]]
    decision = evaluator(spec["input"])
    record = {
        "schema_version": SCHEMA_VERSION,
        "case_id": spec["case_id"],
        "group": spec["group"],
        "title": spec["title"],
        "varied_condition": spec["varied_condition"],
        "expected_outcome": spec["expected_outcome"],
        "expected_reason_code": spec["expected_reason_code"],
        "input_digest": content_digest(spec["input"]),
        "input": spec["input"],
        "decision": decision,
        "passed": (
            decision["outcome"] == spec["expected_outcome"]
            and decision["reason_code"] == spec["expected_reason_code"]
        ),
    }
    return seal_record(record)


def verify_receipt(receipt: dict[str, Any]) -> tuple[bool, list[str]]:
    """Independently verify a sealed receipt offline (digest, input hash, and re-evaluation)."""
    errors: list[str] = []
    ok_seal, seal_msg = verify_sealed_record(receipt)
    if not ok_seal:
        errors.append(seal_msg)

    inp = receipt.get("input")
    if content_digest(inp) != receipt.get("input_digest"):
        errors.append("input_digest_mismatch")

    group = receipt.get("group")
    evaluator = EVALUATORS.get(group)
    if evaluator is None:
        errors.append(f"unknown_group:{group}")
    else:
        recomputed = evaluator(inp)
        if recomputed != receipt.get("decision"):
            errors.append("decision_replay_mismatch")
        if recomputed["outcome"] != receipt.get("expected_outcome"):
            errors.append(f"unexpected_outcome:{recomputed['outcome']}")
        if recomputed["reason_code"] != receipt.get("expected_reason_code"):
            errors.append(f"unexpected_reason:{recomputed['reason_code']}")

    return (len(errors) == 0), errors


def tamper_probe(receipt: dict[str, Any]) -> tuple[bool, str]:
    """Verify baseline receipt, then test single-field decision and input mutations."""
    base_ok, base_errors = verify_receipt(receipt)
    if not base_ok:
        return False, f"baseline_invalid:{','.join(base_errors)}"

    mutated_out = copy.deepcopy(receipt)
    mutated_out["decision"]["outcome"] = (
        "ALLOWED" if mutated_out["decision"]["outcome"] != "ALLOWED" else "REFUSED"
    )
    ok_out, err_out = verify_receipt(mutated_out)
    if ok_out:
        return False, "decision_tamper_not_detected"

    mutated_in = copy.deepcopy(receipt)
    mutated_in["input"]["_tamper_probe"] = "mutated"
    ok_in, err_in = verify_receipt(mutated_in)
    if ok_in or "input_digest_mismatch" not in err_in:
        return False, "input_tamper_not_detected"

    return True, f"decision:{','.join(err_out)};input:{','.join(err_in)}"
