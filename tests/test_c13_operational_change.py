"""Isolated boundary tests for C13a-C13d operational change separation and successor handoff."""
from __future__ import annotations

import copy
import unittest

from cadence_aaif_verify.scenarios import (
    build_all_scenarios,
    evaluate_operational_change_separation,
)


class TestC13OperationalChangeSeparation(unittest.TestCase):
    def setUp(self) -> None:
        by_id = {s["case_id"]: s for s in build_all_scenarios()}
        self.c13a = by_id["C13a"]["input"]
        self.c13b = by_id["C13b"]["input"]
        self.c13c = by_id["C13c"]["input"]
        self.c13d = by_id["C13d"]["input"]

    def test_c13a_modified_job_within_original_scope_allowed(self) -> None:
        out = evaluate_operational_change_separation(copy.deepcopy(self.c13a))
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "modified_job_within_original_scope_approved")

    def test_technical_modification_without_user_confirmation_refused(self) -> None:
        inp = copy.deepcopy(self.c13a)
        inp["user_confirmed_modified_job"] = False
        out = evaluate_operational_change_separation(inp)
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "technical_change_unapproved_by_user")

    def test_technical_modification_without_prior_hold_refused(self) -> None:
        inp = copy.deepcopy(self.c13a)
        inp["pending_execution_held_or_stopped"] = False
        out = evaluate_operational_change_separation(inp)
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "technical_change_unapproved_by_user")

    def test_technical_modification_contradictory_new_job_or_returned_request_refused(self) -> None:
        inp_new = copy.deepcopy(self.c13a)
        inp_new["new_job_id"] = "JOB-2026-999"
        out_new = evaluate_operational_change_separation(inp_new)
        self.assertEqual(out_new["outcome"], "REFUSED")
        self.assertEqual(out_new["reason_code"], "technical_modification_state_contradictory")

        inp_ret = copy.deepcopy(self.c13a)
        inp_ret["original_request_returned_to_user"] = True
        out_ret = evaluate_operational_change_separation(inp_ret)
        self.assertEqual(out_ret["outcome"], "REFUSED")
        self.assertEqual(out_ret["reason_code"], "technical_modification_state_contradictory")

    def test_c13b_requirement_change_reusing_old_approval_refused(self) -> None:
        out = evaluate_operational_change_separation(copy.deepcopy(self.c13b))
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "requirement_change_requires_new_approval")

    def test_c13c_new_job_with_formal_approval_allowed(self) -> None:
        out = evaluate_operational_change_separation(copy.deepcopy(self.c13c))
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "new_job_formal_approval_verified")

    def test_c13c_isolated_single_condition_failures_refused(self) -> None:
        for field in (
            "new_formal_approval_completed",
            "original_request_returned_to_user",
            "pending_execution_held_or_stopped",
        ):
            inp = copy.deepcopy(self.c13c)
            inp[field] = False
            out = evaluate_operational_change_separation(inp)
            self.assertEqual(out["outcome"], "REFUSED", f"expected REFUSED when {field}=False")
            self.assertEqual(out["reason_code"], "requirement_change_requires_new_approval")

        inp_same = copy.deepcopy(self.c13c)
        inp_same["new_job_id"] = inp_same["job_id"]
        out_same = evaluate_operational_change_separation(inp_same)
        self.assertEqual(out_same["outcome"], "REFUSED")
        self.assertEqual(out_same["reason_code"], "requirement_change_requires_new_approval")

    def test_c13d_documented_successor_handoff_preserves_completed_approval(self) -> None:
        out = evaluate_operational_change_separation(copy.deepcopy(self.c13d))
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "successor_handoff_preserves_completed_approval")

    def test_positive_unchanged_control_allowed(self) -> None:
        inp = copy.deepcopy(self.c13d)
        inp["personnel_handoff"] = {
            "personnel_changed": False,
            "successor_assigned": False,
            "successor_id": None,
        }
        out = evaluate_operational_change_separation(inp)
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "original_approval_verified")

    def test_missing_malformed_or_contradictory_handoff_refused(self) -> None:
        inp_missing = copy.deepcopy(self.c13d)
        del inp_missing["personnel_handoff"]
        out_missing = evaluate_operational_change_separation(inp_missing)
        self.assertEqual(out_missing["outcome"], "REFUSED")
        self.assertEqual(out_missing["reason_code"], "personnel_handoff_malformed")

        inp_empty = copy.deepcopy(self.c13d)
        inp_empty["personnel_handoff"] = {}
        out_empty = evaluate_operational_change_separation(inp_empty)
        self.assertEqual(out_empty["outcome"], "REFUSED")
        self.assertEqual(out_empty["reason_code"], "personnel_handoff_malformed")

        inp_str = copy.deepcopy(self.c13d)
        inp_str["personnel_handoff"] = {
            "personnel_changed": "true",
            "successor_assigned": False,
            "successor_id": None,
        }
        out_str = evaluate_operational_change_separation(inp_str)
        self.assertEqual(out_str["outcome"], "REFUSED")
        self.assertEqual(out_str["reason_code"], "personnel_handoff_malformed")

        inp_contra = copy.deepcopy(self.c13d)
        inp_contra["personnel_handoff"] = {
            "personnel_changed": False,
            "successor_assigned": False,
            "successor_id": "ops-successor-2",
        }
        out_contra = evaluate_operational_change_separation(inp_contra)
        self.assertEqual(out_contra["outcome"], "REFUSED")
        self.assertEqual(out_contra["reason_code"], "personnel_handoff_contradictory")

        inp_undoc = copy.deepcopy(self.c13d)
        inp_undoc["personnel_handoff"]["successor_id"] = ""
        out_undoc = evaluate_operational_change_separation(inp_undoc)
        self.assertEqual(out_undoc["outcome"], "REFUSED")
        self.assertEqual(out_undoc["reason_code"], "successor_handoff_unverified")

    def test_active_hold_or_stop_blocks_release_even_after_valid_handoff(self) -> None:
        # Prior/outstanding hold on unchanged job blocks execution while preserving completed approval
        inp_held = copy.deepcopy(self.c13d)
        inp_held["pending_execution_held_or_stopped"] = True
        out_held = evaluate_operational_change_separation(inp_held)
        self.assertEqual(out_held["outcome"], "REFUSED")
        self.assertEqual(out_held["reason_code"], "execution_held_or_stopped")
        self.assertTrue(out_held["evidence_boundary"]["completed_approval_preserved"])

        # Explicit active hold on target job blocks release across all change kinds
        inp_target = copy.deepcopy(self.c13a)
        inp_target["target_execution_held_or_stopped"] = True
        out_target = evaluate_operational_change_separation(inp_target)
        self.assertEqual(out_target["outcome"], "REFUSED")
        self.assertEqual(out_target["reason_code"], "execution_held_or_stopped")
        self.assertTrue(out_target["evidence_boundary"]["completed_approval_preserved"])

    def test_missing_or_nonbool_target_hold_refused_across_all_c13_cases(self) -> None:
        for name, base in (
            ("C13a", self.c13a),
            ("C13b", self.c13b),
            ("C13c", self.c13c),
            ("C13d", self.c13d),
        ):
            inp_missing = copy.deepcopy(base)
            del inp_missing["target_execution_held_or_stopped"]
            out_missing = evaluate_operational_change_separation(inp_missing)
            self.assertEqual(out_missing["outcome"], "REFUSED", f"{name} omitted target hold")
            self.assertEqual(out_missing["reason_code"], "invalid_boolean_field", f"{name} omitted target hold")
            self.assertEqual(out_missing["evidence_boundary"]["malformed_field"], "target_execution_held_or_stopped")

            for bad_val in (None, 0, 1, "false"):
                inp_bad = copy.deepcopy(base)
                inp_bad["target_execution_held_or_stopped"] = bad_val
                out_bad = evaluate_operational_change_separation(inp_bad)
                self.assertEqual(out_bad["outcome"], "REFUSED", f"{name} bad_val={bad_val!r}")
                self.assertEqual(out_bad["reason_code"], "invalid_boolean_field", f"{name} bad_val={bad_val!r}")
                self.assertEqual(out_bad["evidence_boundary"]["malformed_field"], "target_execution_held_or_stopped")


if __name__ == "__main__":
    unittest.main()
