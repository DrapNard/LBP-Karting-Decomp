import unittest

from tools.classify_ppu_generated_candidates import build_report


class CandidateTriageTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {"ppu_functions": [
            {"address": "0x1000", "generated_definition": True},
            {"address": "0x1004", "generated_definition": True},
            {"address": "0x1010", "generated_definition": True},
            {"address": "0x1020", "generated_definition": False},
        ]}
        self.functions = {"functions": [{"addr": "0x1010"}]}
        self.listing = {
            "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": "abc",
            "ranges": {
                "instructions": [{"start": "0x1000", "end": "0x1007"}],
                "function_bodies": [{"start": "0x1000", "end": "0x100f"}],
            },
            "direct_targets": {"calls": [], "branches": ["0x1004"]},
        }

    def test_partitions_generated_only_candidates_without_promoting(self):
        report = build_report(self.inventory, self.functions, self.listing)
        self.assertEqual(report["counts"]["generated_only_unconfirmed_candidates"], 2)
        self.assertEqual(report["counts"]["candidate_partition_sum"], 2)
        self.assertTrue(any("instruction:inside_body:no_direct_call_target:branch_target" == row["evidence"]
                            for row in report["candidate_evidence_buckets"]))
        self.assertIn("remain unconfirmed", report["limitations"][0])

    def test_rejects_non_read_only_listing(self):
        self.listing["mode"] = "analysis_enabled"
        with self.assertRaises(ValueError):
            build_report(self.inventory, self.functions, self.listing)

    def test_rejects_overlapping_ranges(self):
        self.listing["ranges"]["instructions"].append({"start": "0x1004", "end": "0x100b"})
        with self.assertRaises(ValueError):
            build_report(self.inventory, self.functions, self.listing)


if __name__ == "__main__":
    unittest.main()
