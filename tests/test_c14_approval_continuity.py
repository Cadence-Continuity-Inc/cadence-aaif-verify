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
        for cid in ("C14a", "C14b", "C14c", "C14d"):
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


if __name__ == "__main__":
    unittest.main()
