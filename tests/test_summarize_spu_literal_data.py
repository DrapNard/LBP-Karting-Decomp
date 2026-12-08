from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import summarize_structural_coverage as API  # noqa: E402


def sample_report():
    inputs = {
        "spu_registry": "a" * 64,
        "spu_raw_unknown_audit": "b" * 64,
        "spu_literal_data_decoder": "c" * 64,
        "spu_literal_data_validator": "d" * 64,
    }
    window = {
        "address": "0x0020",
        "end_exclusive": "0x0030",
        "width_bytes": 16,
        "read_instruction_count": 1,
        "saved_body_overlap_bytes": 0,
        "saved_ghidra_instruction_overlap_bytes": 0,
        "direct_branch_target_overlap_bytes": 0,
        "direct_branch_target_overlap_addresses": [],
        "counted_as_literal_read_bytes_outside_saved_code_evidence": True,
        "rejection_reasons": [],
    }
    image = {
        "fingerprint": "0123456789ABCDEF",
        "image_id": 7,
        "size_bytes": 64,
        "source_sha256": "e" * 64,
        "lqr_instruction_references": 1,
        "unique_literal_quadwords": 1,
        "literal_read_window_bytes": 16,
        "accepted_literal_windows": 1,
        "saved_body_overlap_bytes": 0,
        "saved_ghidra_instruction_overlap_bytes": 0,
        "direct_branch_target_overlap_bytes": 0,
        "unresolved_indirect_branch_sites_in_saved_bodies": 1,
        "literal_data_read_bytes_outside_saved_code_evidence": 16,
        "literal_windows": [window],
    }
    totals = {
        "raw_job_images": 1,
        "raw_jobs_with_lqr_references": 1,
        "lqr_instruction_references": 1,
        "unique_literal_quadwords_per_image": 1,
        "literal_read_window_bytes_per_image": 16,
        "saved_body_overlap_bytes": 0,
        "saved_ghidra_instruction_overlap_bytes": 0,
        "direct_branch_target_overlap_bytes": 0,
        "unresolved_indirect_branch_sites_in_saved_bodies": 1,
        "literal_data_read_bytes_outside_saved_code_evidence": 16,
    }
    report = {
        "schema": "lbpk.spu-literal-data-audit.v1",
        "inputs": {
            "registry_sha256": inputs["spu_registry"],
            "raw_unknown_word_audit_sha256": inputs["spu_raw_unknown_audit"],
            "spu_disassembler_sha256": inputs["spu_literal_data_decoder"],
            "audit_script_sha256": inputs["spu_literal_data_validator"],
            "ghidra_export_directory": "build/private/ghidra_spu_raw",
            "saved_ranges_directory": "build/private/spu_ranges",
        },
        "summary": totals,
        "images": [image],
    }
    inventory = [{
        "fingerprint": image["fingerprint"],
        "kind": "raw_job",
        "image_id": image["image_id"],
        "observed_artifact": {
            "size_bytes": image["size_bytes"],
            "sha256": image["source_sha256"],
        },
    }]
    return report, inputs, inventory


class SpuLiteralDataSummaryTests(unittest.TestCase):
    def test_summarizes_literal_reads_separately_from_instruction_coverage(self):
        report, inputs, images = sample_report()
        summary = API.summarize_spu_literal_data(report, inputs, images)
        self.assertEqual(summary["literal_data_read_bytes_outside_saved_code_evidence"], 16)
        self.assertEqual(summary["literal_data_read_percent_of_raw_job_bytes"], 25.0)
        self.assertEqual(summary["function_boundaries_promoted"], 0)
        self.assertFalse(summary["exclusive_data_or_code_free_classification"])

    def test_rejects_stale_input_hashes(self):
        report, inputs, images = sample_report()
        inputs["spu_literal_data_decoder"] = "f" * 64
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize_spu_literal_data(report, inputs, images)

    def test_rejects_inconsistent_literal_window_union(self):
        report, inputs, images = sample_report()
        report["images"][0]["literal_data_read_bytes_outside_saved_code_evidence"] = 8
        with self.assertRaisesRegex(API.CoverageError, "image aggregates"):
            API.summarize_spu_literal_data(report, inputs, images)

    def test_rejects_identity_mismatch(self):
        report, inputs, images = sample_report()
        images[0]["observed_artifact"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(API.CoverageError, "identity"):
            API.summarize_spu_literal_data(report, inputs, images)


if __name__ == "__main__":
    unittest.main()
