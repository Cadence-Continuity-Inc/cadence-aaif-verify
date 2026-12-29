"""Isolated single-condition boundary tests for C12e/C12f originator authority liveness."""
from __future__ import annotations

import copy
import unittest

from cadence_aaif_verify.scenarios import build_all_scenarios, evaluate_multihop_delegation


class TestC12OriginatorAuthorityLiveness(unittest.TestCase):
    def setUp(self) -> None:
        by_id = {s["case_id"]: s for s in build_all_scenarios()}
        self.c12f_input = by_id["C12f"]["input"]

    def test_c12f_control_allowed(self) -> None:
        out = evaluate_multihop_delegation(copy.deepcopy(self.c12f_input))
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "multihop_chain_verified")

    def test_inactive_flag_alone_refused(self) -> None:
        inp = copy.deepcopy(self.c12f_input)
        inp["originator_authority"]["active"] = False
        out = evaluate_multihop_delegation(inp)
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "root_originator_authority_expired")

    def test_expiry_one_second_before_evaluation_alone_refused(self) -> None:
        inp = copy.deepcopy(self.c12f_input)
        eval_at = inp["originator_authority"]["evaluated_at_epoch_s"]
        inp["originator_authority"]["authority_valid_until_epoch_s"] = eval_at - 1
        out = evaluate_multihop_delegation(inp)
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "root_originator_authority_expired")

    def test_expiry_equal_to_evaluation_is_inclusive_allowed(self) -> None:
        inp = copy.deepcopy(self.c12f_input)
        eval_at = inp["originator_authority"]["evaluated_at_epoch_s"]
        inp["originator_authority"]["authority_valid_until_epoch_s"] = eval_at
        out = evaluate_multihop_delegation(inp)
        self.assertEqual(out["outcome"], "ALLOWED")
        self.assertEqual(out["reason_code"], "multihop_chain_verified")

    def test_missing_or_malformed_originator_authority_refused(self) -> None:
        inp_missing = copy.deepcopy(self.c12f_input)
        del inp_missing["originator_authority"]
        out_missing = evaluate_multihop_delegation(inp_missing)
        self.assertEqual(out_missing["outcome"], "REFUSED")
        self.assertEqual(out_missing["reason_code"], "root_originator_authority_missing")

        inp_bad_ts = copy.deepcopy(self.c12f_input)
        inp_bad_ts["originator_authority"]["authority_valid_until_epoch_s"] = True
        out_bad_ts = evaluate_multihop_delegation(inp_bad_ts)
        self.assertEqual(out_bad_ts["outcome"], "REFUSED")
        self.assertEqual(out_bad_ts["reason_code"], "root_originator_authority_expired")

    def test_unknown_required_check_name_refused_fail_closed(self) -> None:
        inp = copy.deepcopy(self.c12f_input)
        inp["policy"]["required_checks"] = ["signature-valid"]
        out = evaluate_multihop_delegation(inp)
        self.assertEqual(out["outcome"], "REFUSED")
        self.assertEqual(out["reason_code"], "unknown_required_check")
        self.assertEqual(out["evidence_boundary"]["unknown_required_checks"], ["signature-valid"])


if __name__ == "__main__":
    unittest.main()
