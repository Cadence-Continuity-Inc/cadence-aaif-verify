"""Command-line interface for cadence-aaif-verify."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .canonical import content_digest, seal_record, verify_sealed_record
from .scenarios import build_all_scenarios, run_scenario, tamper_probe, verify_receipt


def cmd_list(_args: argparse.Namespace) -> int:
    for s in build_all_scenarios():
        print(f"{s['case_id']:4s} | {s['group']:22s} | {s['expected_outcome']:8s} | {s['title']}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    receipts = []
    manifest_entries = []
    all_passed = True

    for spec in build_all_scenarios():
        rec = run_scenario(spec)
        receipts.append(rec)
        if not rec["passed"]:
            all_passed = False
        fname = f"{rec['case_id']}.json"
        (out_dir / fname).write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest_entries.append({
            "case_id": rec["case_id"],
            "file": fname,
            "outcome": rec["decision"]["outcome"],
            "reason_code": rec["decision"]["reason_code"],
            "record_digest": rec["record_digest"],
        })
        print(
            f"[{'PASS' if rec['passed'] else 'FAIL'}] {rec['case_id']:4s} -> "
            f"{rec['decision']['outcome']:8s} ({rec['decision']['reason_code']}) "
            f"{rec['record_digest'][:23]}..."
        )

    manifest = seal_record({
        "suite": "cadence-aaif-verify",
        "version": "0.1.0",
        "case_count": len(manifest_entries),
        "cases": manifest_entries,
        "suite_digest": content_digest(manifest_entries),
    })
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {len(receipts)} sealed receipts + manifest.json to {out_dir}")
    print(f"Manifest digest: {manifest['record_digest']}")
    return 0 if all_passed else 1


def cmd_verify(args: argparse.Namespace) -> int:
    in_dir = Path(args.in_dir)
    manifest_path = in_dir / "manifest.json"
    if not manifest_path.is_file():
        print(f"ERROR: manifest.json not found in {in_dir}", file=sys.stderr)
        return 2

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ok_m, msg_m = verify_sealed_record(manifest)
    if not ok_m:
        print(f"[FAIL] manifest.json: {msg_m}", file=sys.stderr)
        return 1

    cases_list = manifest.get("cases", [])
    expected_suite_digest = content_digest(cases_list)
    if manifest.get("suite_digest") != expected_suite_digest:
        print(
            f"[FAIL] manifest.json: suite_digest_mismatch:expected={manifest.get('suite_digest')}:computed={expected_suite_digest}",
            file=sys.stderr,
        )
        return 1

    if manifest.get("case_count") != len(cases_list):
        print(
            f"[FAIL] manifest.json: case_count_mismatch:declared={manifest.get('case_count')}:actual={len(cases_list)}",
            file=sys.stderr,
        )
        return 1

    failures = 0
    for entry in cases_list:
        p = in_dir / entry["file"]
        rec = json.loads(p.read_text(encoding="utf-8"))
        ok, errs = verify_receipt(rec)
        if rec.get("record_digest") != entry.get("record_digest"):
            ok = False
            errs.append("manifest_digest_mismatch")
        status = "OK" if ok else "FAIL"
        print(f"[{status:4s}] {entry['case_id']:4s} {rec['decision']['outcome']:8s} ({rec['decision']['reason_code']})")
        if not ok:
            print(f"       errors: {', '.join(errs)}", file=sys.stderr)
            failures += 1

    print(f"Verified {len(manifest.get('cases', []))} cases: {failures} failures")
    return 0 if failures == 0 else 1


def cmd_tamper_check(args: argparse.Namespace) -> int:
    in_dir = Path(args.in_dir)
    manifest = json.loads((in_dir / "manifest.json").read_text(encoding="utf-8"))
    failures = 0
    for entry in manifest.get("cases", []):
        rec = json.loads((in_dir / entry["file"]).read_text(encoding="utf-8"))
        caught, detail = tamper_probe(rec)
        status = "CAUGHT" if caught else "MISSED"
        print(f"[{status:6s}] {entry['case_id']:4s} single-field tamper -> {detail}")
        if not caught:
            failures += 1
    print(f"Tamper controls checked: {len(manifest.get('cases', []))} cases, {failures} missed")
    return 0 if failures == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cadence-aaif-verify",
        description="Offline synthetic verification fixtures for AAIF wg-identity-trust (#111).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all synthetic paired scenarios.")

    p_run = sub.add_parser("run", help="Run all scenarios and emit sealed SHA-256 fixtures.")
    p_run.add_argument("--out", default="./fixtures_out", help="Output directory for sealed JSON receipts.")

    p_ver = sub.add_parser("verify", help="Verify sealed receipts and replay decisions offline.")
    p_ver.add_argument("--in", dest="in_dir", default="./fixtures_out", help="Directory containing manifest.json.")

    p_tmp = sub.add_parser("tamper-check", help="Confirm single-field mutations fail verification.")
    p_tmp.add_argument("--in", dest="in_dir", default="./fixtures_out", help="Directory containing manifest.json.")

    args = parser.parse_args(argv)
    if args.command == "list":
        return cmd_list(args)
    if args.command == "run":
        return cmd_run(args)
    if args.command == "verify":
        return cmd_verify(args)
    if args.command == "tamper-check":
        return cmd_tamper_check(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
