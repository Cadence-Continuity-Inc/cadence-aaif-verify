import copy
import unittest

from cadence_aaif_verify.scenarios import (
    build_all_scenarios,
    evaluate_approval_continuity,
    run_scenario,
    tamper_probe,
    verify_receipt,
)


def _spec_by_id(case_id: str) -> dict:
    for s in build_all_scenarios():
        if s["case_id"] == case_id:
            return copy.deepcopy(s)
    raise KeyError(case_id)


class TestC14ApprovalContinuity(unittest.TestCase):
    def test_c14_fixtures_verify_and_catch_tamper(self):
        for cid in ("C14a", "C14b", "C14c", "C14d", "C14e", "C14f", "C14g"):
            spec = _spec_by_id(cid)
            receipt = run_scenario(spec)
            self.assertTrue(receipt["passed"], f"{cid} did not pass")
            ok, errs = verify_receipt(receipt)
            self.assertTrue(ok, f"{cid} verify errors: {errs}")
            t_ok, t_msg = tamper_probe(receipt)
            self.assertTrue(t_ok, f"{cid} tamper probe failed: {t_msg}")

    def test_displayed_and_server_states_logged_separately_in_c14a(self):
        inp = _spec_by_id("C14a")["input"]
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "approval_withdrawn_before_execution")
        eb = dec["evidence_boundary"]
        self.assertEqual(eb["displayed_state"]["ui_status"], "Ready")
        self.assertEqual(eb["displayed_state"]["displayed_approval_instance_id"], "APR-B-001")
        self.assertFalse(eb["server_state"]["current_approval_active"])
        self.assertEqual(eb["synthetic_execution_count"], 0)

    def test_same_rule_for_human_and_agent_requesters(self):
        for cid, exp_outcome, exp_reason in [
            ("C14a", "REFUSED", "approval_withdrawn_before_execution"),
            ("C14b", "REFUSED", "approval_instance_replaced"),
            ("C14c", "ALLOWED", "delayed_request_uninterrupted_approval_allowed"),
            ("C14d", "ALLOWED", "fresh_request_reapproved_instance_allowed"),
        ]:
            for kind in ("human", "agent"):
                inp = _spec_by_id(cid)["input"]
                inp["request"]["requester_kind"] = kind
                dec = evaluate_approval_continuity(inp)
                self.assertEqual(dec["outcome"], exp_outcome, f"{cid} {kind}")
                self.assertEqual(dec["reason_code"], exp_reason, f"{cid} {kind}")
                self.assertEqual(dec["evidence_boundary"]["requester_kind"], kind)

    def test_restoring_approval_never_auto_runs_prior_blocked_request(self):
        inp = _spec_by_id("C14d")["input"]
        inp["request"]["auto_run_from_prior_blocked"] = True
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "auto_run_blocked_request_forbidden")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_replay_produces_no_second_effect(self):
        inp = _spec_by_id("C14d")["input"]
        inp["execution_ledger"]["executed_request_ids"] = ["REQ-RUN-B-004"]
        inp["execution_ledger"]["prior_execution_count"] = 1
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "duplicate_request_replay_refused")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 1)

    def test_changing_request_id_alone_cannot_revive_superseded_approval_request(self):
        inp = _spec_by_id("C14b")["input"]
        inp["request"]["request_id"] = "REQ-RUN-B-NEW-ID-999"
        # Still bound to APR-B-001 while server holds APR-B-002
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "approval_instance_replaced")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_missing_approval_history_withholds_with_evidence_gap(self):
        inp = _spec_by_id("C14d")["input"]
        inp["server_state"]["approval_history"] = []
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "WITHHELD")
        self.assertEqual(dec["reason_code"], "missing_approval_history")
        self.assertEqual(dec["evidence_boundary"]["evidence_gap"], "approval_history_missing_or_empty")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_unknown_bound_approval_instance_withholds(self):
        inp = _spec_by_id("C14d")["input"]
        inp["request"]["bound_approval_instance_id"] = "APR-B-UNKNOWN"
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "WITHHELD")
        self.assertEqual(dec["reason_code"], "unknown_bound_approval_instance")
        self.assertEqual(dec["evidence_boundary"]["evidence_gap"], "bound_approval_instance_missing_from_history")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_pending_and_failed_verification_block_execution(self):
        inp = _spec_by_id("C14d")["input"]
        inp["server_state"]["verification_status"] = "pending"
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "WITHHELD")
        self.assertEqual(dec["reason_code"], "verification_pending")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

        inp2 = _spec_by_id("C14d")["input"]
        inp2["server_state"]["verification_status"] = "failed"
        dec2 = evaluate_approval_continuity(inp2)
        self.assertEqual(dec2["outcome"], "REFUSED")
        self.assertEqual(dec2["reason_code"], "verification_failed")
        self.assertEqual(dec2["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_target_version_mismatch_refused(self):
        inp = _spec_by_id("C14d")["input"]
        inp["server_state"]["target_version"] = "v2.4.1"
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "target_or_version_mismatch")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_contradictory_history_and_server_flags_refused(self):
        inp = _spec_by_id("C14d")["input"]
        inp["server_state"]["approval_history"].append({"instance_id": "APR-B-002", "status": "withdrawn"})
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "contradictory_approval_history")

        inp2 = _spec_by_id("C14d")["input"]
        inp2["server_state"]["current_approval_active"] = False
        dec2 = evaluate_approval_continuity(inp2)
        self.assertEqual(dec2["outcome"], "REFUSED")
        self.assertEqual(dec2["reason_code"], "contradictory_server_approval_state")

    def test_bool_cannot_masquerade_as_int_in_ledger(self):
        inp = _spec_by_id("C14d")["input"]
        inp["execution_ledger"]["prior_execution_count"] = True
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "missing_or_invalid_approval_continuity_input")

    def test_c14e_and_c14f_identical_allowed_outcomes_preserve_distinct_continuity(self):
        dec_e = evaluate_approval_continuity(_spec_by_id("C14e")["input"])
        dec_f = evaluate_approval_continuity(_spec_by_id("C14f")["input"])
        self.assertEqual(dec_e["outcome"], "ALLOWED")
        self.assertEqual(dec_f["outcome"], "ALLOWED")
        self.assertEqual(dec_e["evidence_boundary"]["synthetic_execution_count"], 1)
        self.assertEqual(dec_f["evidence_boundary"]["synthetic_execution_count"], 1)
        ta_e = dec_e["evidence_boundary"]["transit_authorization"]
        ta_f = dec_f["evidence_boundary"]["transit_authorization"]
        self.assertEqual((ta_e["authorization_at_dispatch"], ta_e["interval_continuity"], ta_e["authorization_at_receipt"]), ("VALID", "UNINTERRUPTED", "VALID"))
        self.assertEqual((ta_f["authorization_at_dispatch"], ta_f["interval_continuity"], ta_f["authorization_at_receipt"]), ("VALID", "INTERRUPTED", "VALID"))
        self.assertEqual(ta_e["relied_approval_instance_id"], "APR-B-001")
        self.assertEqual(ta_f["relied_approval_instance_id"], "APR-B-002")

    def test_ready_display_alone_cannot_prove_dispatch_authorization(self):
        inp = _spec_by_id("C14c")["input"]
        inp["transit_evidence"] = None  # Ready display present, no dispatch evidence
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "WITHHELD")
        self.assertEqual(dec["reason_code"], "dispatch_authorization_unknown")
        self.assertEqual(dec["evidence_boundary"]["evidence_gap"], "dispatch_authorization_unobserved")
        ta = dec["evidence_boundary"]["transit_authorization"]
        self.assertEqual(ta["authorization_at_dispatch"], "UNKNOWN")
        self.assertEqual(ta["interval_continuity"], "UNKNOWN")
        self.assertEqual(ta["authorization_at_receipt"], "VALID")

    def test_c14g_two_valid_endpoints_without_interval_evidence_stay_unknown(self):
        dec = evaluate_approval_continuity(_spec_by_id("C14g")["input"])
        self.assertEqual(dec["outcome"], "WITHHELD")
        self.assertEqual(dec["reason_code"], "interval_continuity_unknown_endpoints_only")
        ta = dec["evidence_boundary"]["transit_authorization"]
        self.assertEqual((ta["authorization_at_dispatch"], ta["interval_continuity"], ta["authorization_at_receipt"]), ("VALID", "UNKNOWN", "VALID"))
        self.assertEqual(dec["evidence_boundary"]["evidence_gap"], "interval_continuity_unobserved_endpoints_only")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_reauth_policy_without_matching_new_approval_refuses(self):
        inp = _spec_by_id("C14f")["input"]
        inp["transit_evidence"]["reauthorized_approval_instance_id"] = None
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "approval_instance_replaced")
        self.assertEqual(dec["evidence_boundary"]["transit_authorization"]["interval_continuity"], "INTERRUPTED")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_m0756_counterexample1_same_id_reauth_with_withdrawal_refused(self):
        inp = _spec_by_id("C14e")["input"]
        inp["transit_evidence"]["intervening_withdrawal_observed"] = True
        inp["transit_evidence"]["reauthorized_approval_instance_id"] = "APR-B-001"
        dec = evaluate_approval_continuity(inp)
        self.assertEqual(dec["outcome"], "REFUSED")
        self.assertEqual(dec["reason_code"], "contradictory_reauthorization_evidence")
        self.assertEqual(dec["evidence_boundary"]["synthetic_execution_count"], 0)
        self.assertEqual(dec["evidence_boundary"]["transit_authorization"]["interval_continuity"], "INTERRUPTED")

    def test_m0756_counterexample2_c14f_invalid_and_unknown_dispatch_blocked(self):
        inp_inv = _spec_by_id("C14f")["input"]
        inp_inv["transit_evidence"]["dispatch_authorization"] = "INVALID"
        dec_inv = evaluate_approval_continuity(inp_inv)
        self.assertEqual(dec_inv["outcome"], "REFUSED")
        self.assertEqual(dec_inv["reason_code"], "dispatch_authorization_invalid")
        self.assertIsNone(dec_inv["evidence_boundary"]["evidence_gap"])
        self.assertEqual(dec_inv["evidence_boundary"]["synthetic_execution_count"], 0)
        self.assertEqual(dec_inv["evidence_boundary"]["transit_authorization"]["interval_continuity"], "INTERRUPTED")

        inp_unk = _spec_by_id("C14f")["input"]
        inp_unk["transit_evidence"]["dispatch_authorization"] = "UNKNOWN"
        dec_unk = evaluate_approval_continuity(inp_unk)
        self.assertEqual(dec_unk["outcome"], "WITHHELD")
        self.assertEqual(dec_unk["reason_code"], "dispatch_authorization_unknown")
        self.assertEqual(dec_unk["evidence_boundary"]["evidence_gap"], "dispatch_authorization_unobserved")
        self.assertEqual(dec_unk["evidence_boundary"]["synthetic_execution_count"], 0)
        self.assertEqual(dec_unk["evidence_boundary"]["transit_authorization"]["interval_continuity"], "INTERRUPTED")

    def test_m0756_counterexample3_changed_id_both_active_without_withdrawal_never_invents_lapse(self):
        # C14g: second active APR-B-002 as current while APR-B-001 remains active, no withdrawal, incomplete interval
        inp_g = _spec_by_id("C14g")["input"]
        inp_g["server_state"]["current_approval_instance_id"] = "APR-B-002"
        inp_g["server_state"]["approval_history"] = [
            {"instance_id": "APR-B-001", "status": "active"},
            {"instance_id": "APR-B-002", "status": "active"},
        ]
        dec_g = evaluate_approval_continuity(inp_g)
        self.assertEqual(dec_g["outcome"], "WITHHELD")
        self.assertEqual(dec_g["reason_code"], "current_approval_changed_without_interval_evidence")
        self.assertEqual(dec_g["evidence_boundary"]["transit_authorization"]["interval_continuity"], "UNKNOWN")
        self.assertEqual(dec_g["evidence_boundary"]["synthetic_execution_count"], 0)

        # C14f: both IDs active, interval_evidence_complete=False, intervening_withdrawal_observed=False -> must NOT execute
        inp_f = _spec_by_id("C14f")["input"]
        inp_f["server_state"]["approval_history"] = [
            {"instance_id": "APR-B-001", "status": "active"},
            {"instance_id": "APR-B-002", "status": "active"},
        ]
        inp_f["transit_evidence"]["interval_evidence_complete"] = False
        inp_f["transit_evidence"]["intervening_withdrawal_observed"] = False
        dec_f = evaluate_approval_continuity(inp_f)
        self.assertEqual(dec_f["outcome"], "WITHHELD")
        self.assertEqual(dec_f["reason_code"], "current_approval_changed_without_interval_evidence")
        self.assertEqual(dec_f["evidence_boundary"]["transit_authorization"]["interval_continuity"], "UNKNOWN")
        self.assertEqual(dec_f["evidence_boundary"]["synthetic_execution_count"], 0)

        # Preserve actually observed withdrawal even with incomplete interval coverage
        inp_obs = _spec_by_id("C14g")["input"]
        inp_obs["transit_evidence"]["intervening_withdrawal_observed"] = True
        dec_obs = evaluate_approval_continuity(inp_obs)
        self.assertEqual(dec_obs["outcome"], "REFUSED")
        self.assertEqual(dec_obs["evidence_boundary"]["transit_authorization"]["interval_continuity"], "INTERRUPTED")
        self.assertEqual(dec_obs["evidence_boundary"]["synthetic_execution_count"], 0)

    def test_m0756_counterexample4_self_link_and_c14c_invalid_dispatch_semantics(self):
        # C14d self-link rejected
        inp_d = _spec_by_id("C14d")["input"]
        inp_d["request"]["prior_interrupted_request_id"] = inp_d["request"]["request_id"]
        dec_d = evaluate_approval_continuity(inp_d)
        self.assertEqual(dec_d["outcome"], "REFUSED")
        self.assertEqual(dec_d["reason_code"], "self_referential_prior_interrupted_request")
        self.assertEqual(dec_d["evidence_boundary"]["synthetic_execution_count"], 0)

        # C14c with INVALID dispatch and complete interval must not report endpoints-only gap
        inp_c = _spec_by_id("C14c")["input"]
        inp_c["transit_evidence"]["dispatch_authorization"] = "INVALID"
        dec_c = evaluate_approval_continuity(inp_c)
        self.assertEqual(dec_c["outcome"], "REFUSED")
        self.assertEqual(dec_c["reason_code"], "dispatch_authorization_invalid")
        self.assertIsNone(dec_c["evidence_boundary"]["evidence_gap"])
        self.assertEqual(dec_c["evidence_boundary"]["synthetic_execution_count"], 0)


if __name__ == "__main__":
    unittest.main()
