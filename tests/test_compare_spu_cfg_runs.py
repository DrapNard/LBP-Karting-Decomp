from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import compare_spu_cfg_runs as API


def report(reachable: int, out_of_scope: int = 0) -> dict:
    row = {
        "fingerprint": "A" * 16,
        "kind": "elf",
        "source_sha256": "b" * 64,
        "reachable_instruction_count": reachable // 4,
        "reachable_instruction_bytes": reachable,
        "reachable_bytes_outside_saved_function_bodies": 0,
        "unresolved_or_indirect_flow_count": 1,
        "missing_instruction_count": 0,
        "out_of_scope_target_count": out_of_scope,
        "reachable_unowned_instruction_count": 0,
    }
    keys = tuple(k for k in row if k not in {"fingerprint", "kind", "source_sha256"})
    summary = {k: row[k] for k in keys if k != "unresolved_or_indirect_flow_count"}
    summary["indirect_or_unresolved_flows"] = row["unresolved_or_indirect_flow_count"]
    return {
        "schema": "lbpk.spu-entry-cfg-coverage.v1",
        "inputs": {"registry_sha256": "c" * 64, "range_manifest_sha256": "d" * 64},
        "settings": {"all_function_roots": True},
        "images": [row],
        "summary": {"by_kind": {"elf": {**summary, "images": 1}}},
    }


class SpuCfgRunComparisonTests(unittest.TestCase):
    def test_hash_matched_runs_report_deltas_without_boundary_promotion(self):
        result = API.compare(report(100, 5), report(180), {
            "totals": {"elf": {
                "ghidra_function_body_union_bytes": 200,
                "decoded_bytes": 400,
            }}
        })
        self.assertEqual(result["delta_candidate_minus_baseline"]["reachable_instruction_bytes"], 80)
        self.assertEqual(result["delta_candidate_minus_baseline"]["out_of_scope_target_count"], -5)
        self.assertEqual(result["candidate_reachable_percent_of_saved_ghidra_function_body_union"], 90.0)
        self.assertTrue(any("does not promote" in x for x in result["interpretation_limits"]))

    def test_rejects_different_source_identity(self):
        baseline, candidate = report(100), report(120)
        candidate["images"][0]["source_sha256"] = "e" * 64
        with self.assertRaisesRegex(API.ComparisonError, "identity changed"):
            API.compare(baseline, candidate, {"totals": {"elf": {
                "ghidra_function_body_union_bytes": 200, "decoded_bytes": 400
            }}})

    def test_rejects_tampered_aggregate(self):
        candidate = report(120)
        candidate["summary"]["by_kind"]["elf"]["reachable_instruction_bytes"] = 999
        with self.assertRaisesRegex(API.ComparisonError, "aggregate does not match"):
            API.kind_metrics(candidate, "elf")


if __name__ == "__main__":
    unittest.main()
