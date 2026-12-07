import unittest

from tools.audit_ppu_unowned_instruction_flows import summarize


class UnownedInstructionFlowTests(unittest.TestCase):
    def setUp(self):
        self.doc = {
            "schema": 1,
            "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": "a" * 64,
            "ranges": {
                "instructions": [
                    {"start": "0x100", "end": "0x10f"},
                    {"start": "0x200", "end": "0x20f"},
                ],
                "function_bodies": [
                    {"start": "0x100", "end": "0x105"},
                    {"start": "0x208", "end": "0x20b"},
                ],
            },
            "direct_targets": {
                "calls": ["0x102", "0x20d"],
                "branches": ["0x106", "0x108", "0x200", "0x207", "0x208"],
            },
        }

    def test_exact_unowned_instruction_and_destination_counts(self):
        report = summarize(self.doc, "a" * 64)
        self.assertEqual(report["instruction_bytes_outside_function_body_union"], 22)
        self.assertEqual(report["disjoint_unowned_instruction_interval_count"], 3)
        flow = report["direct_flow_destination_intersections"]
        self.assertEqual(flow["call_destination_count_in_unowned_instructions"], 1)
        self.assertEqual(flow["branch_destination_count_in_unowned_instructions"], 4)
        self.assertEqual(flow["branch_destinations_at_interval_start"], 2)
        self.assertEqual(flow["branch_destinations_inside_interval"], 2)
        self.assertIn("source addresses are absent", report["interpretation"][0])

    def test_rejects_stale_elf(self):
        with self.assertRaises(ValueError):
            summarize(self.doc, "b" * 64)

    def test_rejects_unsorted_or_duplicate_targets(self):
        self.doc["direct_targets"]["branches"] = ["0x108", "0x106"]
        with self.assertRaises(ValueError):
            summarize(self.doc)

    def test_rejects_overlapping_ranges(self):
        self.doc["ranges"]["instructions"].append({"start": "0x10f", "end": "0x120"})
        with self.assertRaises(ValueError):
            summarize(self.doc)


if __name__ == "__main__":
    unittest.main()
