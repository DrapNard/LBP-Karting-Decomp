from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import summarize_structural_coverage as API  # noqa: E402


def sample():
    inputs = {
        "spu_all_roots_cfg": "a" * 64,
        "spu_registry": "b" * 64,
        "spu_candidate_cfg_closure": "d" * 64,
        "spu_direct_flow_target_bytes": "e" * 64,
        "spu_all_roots_unowned_validator": "c" * 64,
    }
    images = [{
        "fingerprint": "0123456789ABCDEF",
        "kind": "elf",
        "image_id": 9,
        "observed_artifact": {"sha256": "d" * 64},
    }]
    row = {
        "fingerprint": "0123456789ABCDEF",
        "image_id": 9,
        "source_sha256": "d" * 64,
        "reachable_unowned_instruction_count": 3,
        "reachable_unowned_instruction_bytes": 12,
        "direct_flow_target_count_in_unowned": 1,
        "unowned_instruction_words_byte_verified": 3,
        "unowned_instructions_overlapping_candidate_cfg_count": 1,
        "new_unowned_instructions_beyond_candidate_cfg_count": 2,
        "new_unowned_instruction_bytes_beyond_candidate_cfg": 8,
    }
    totals = {
        "elf_images": 1,
        "reachable_unowned_instruction_count": 3,
        "reachable_unowned_instruction_bytes": 12,
        "direct_flow_target_count_in_unowned": 1,
        "unowned_instruction_words_byte_verified": 3,
        "unowned_instructions_overlapping_candidate_cfg_count": 1,
        "new_unowned_instructions_beyond_candidate_cfg_count": 2,
        "new_unowned_instruction_bytes_beyond_candidate_cfg": 8,
        "function_boundaries_promoted": 0,
        "candidate_cfg_instruction_union_bytes": 40,
        "candidate_cfg_plus_all_roots_new_instruction_bytes": 48,
    }
    report = {
        "schema": "lbpk.spu-all-roots-unowned-instruction-audit.v1",
        "inputs": {
            "all_roots_cfg_sha256": inputs["spu_all_roots_cfg"],
            "registry_sha256": inputs["spu_registry"],
            "candidate_cfg_closure_sha256": inputs["spu_candidate_cfg_closure"],
            "direct_flow_target_bytes_sha256": inputs["spu_direct_flow_target_bytes"],
            "validator_sha256": inputs["spu_all_roots_unowned_validator"],
        },
        "summary": totals,
        "images": [row],
    }
    byte_coverage = {"elf": {"scanned_bytes": 100}}
    return report, inputs, images, byte_coverage


class SpuAllRootsUnownedSummaryTests(unittest.TestCase):
    def test_summarizes_reached_words_as_separate_nonboundary_evidence(self):
        report, inputs, images, coverage = sample()
        summary = API.summarize_spu_all_roots_unowned(report, inputs, images, coverage)
        self.assertEqual(summary["reachable_unowned_instruction_bytes"], 12)
        self.assertEqual(summary["percent_of_spu_elf_executable_bytes"], 12.0)
        self.assertEqual(summary["direct_flow_target_count_in_unowned"], 1)
        self.assertEqual(summary["new_unowned_instruction_bytes_beyond_candidate_cfg"], 8)
        self.assertEqual(summary["candidate_cfg_plus_all_roots_new_instruction_bytes"], 48)
        self.assertEqual(summary["function_boundaries_promoted"], 0)
        self.assertFalse(summary["semantic_code_data_classification"])

    def test_rejects_stale_cfg_or_tool(self):
        report, inputs, images, coverage = sample()
        inputs["spu_all_roots_cfg"] = "e" * 64
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize_spu_all_roots_unowned(report, inputs, images, coverage)

    def test_rejects_aggregate_or_identity_mismatch(self):
        report, inputs, images, coverage = sample()
        report["images"][0]["reachable_unowned_instruction_bytes"] = 8
        with self.assertRaisesRegex(API.CoverageError, "counts do not reconcile"):
            API.summarize_spu_all_roots_unowned(report, inputs, images, coverage)
        report, inputs, images, coverage = sample()
        images[0]["observed_artifact"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(API.CoverageError, "identity is stale"):
            API.summarize_spu_all_roots_unowned(report, inputs, images, coverage)


if __name__ == "__main__":
    unittest.main()
