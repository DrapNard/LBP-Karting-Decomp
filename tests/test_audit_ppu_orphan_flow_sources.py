import unittest

from tools.audit_ppu_orphan_flow_sources import summarize
from tools.ghidra_coverage_ranges import validate_ranges


class OrphanFlowSourceTests(unittest.TestCase):
    def setUp(self):
        self.doc = {
            "schema": 1,
            "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": "a" * 64,
            "ranges": {
                "memory_executable": [
                    {"start": "0x100", "end": "0x10f"},
                    {"start": "0x200", "end": "0x20f"},
                ],
                "instructions": [
                    {"start": "0x100", "end": "0x10f"},
                    {"start": "0x200", "end": "0x20f"},
                ],
                "defined_data": [],
                "unclassified": [],
                "function_bodies": [
                    {"start": "0x100", "end": "0x105"},
                    {"start": "0x208", "end": "0x20b"},
                ],
            },
            "totals": {
                "executable_bytes": 32,
                "instruction_bytes": 32,
                "defined_data_bytes": 0,
                "unclassified_bytes": 0,
                "function_range_union_bytes": 10,
                "orphan_flow_edge_count": 3,
            },
            "direct_targets": {"calls": [], "branches": ["0x106", "0x200", "0x20f"]},
            "orphan_flow_edges": [
                {"source": "0x100", "source_ownership": "function_entry",
                 "source_function": "0x100", "target": "0x106", "kind": "branch"},
                {"source": "0x102", "source_ownership": "function_body",
                 "source_function": "0x100", "target": "0x200", "kind": "branch"},
                {"source": "0x20d", "source_ownership": "unknown",
                 "source_function": None, "target": "0x20f", "kind": "branch"},
            ],
        }

    def test_validates_edge_ownership_and_summarizes_source_categories(self):
        validate_ranges(self.doc, "a" * 64)
        report = summarize(self.doc)
        self.assertEqual(report["direct_flow_edges_into_unowned_instructions"], 3)
        self.assertEqual(report["unique_source_instruction_count"], 3)
        counts = {(row["flow_kind"], row["source_ownership"]): row["edge_count"]
                  for row in report["source_ownership_groups"]}
        self.assertEqual(counts["branch", "function_entry"], 1)
        self.assertEqual(counts["branch", "function_body"], 1)
        self.assertEqual(counts["branch", "unknown"], 1)

    def test_rejects_source_claimed_as_function_when_outside_body(self):
        self.doc["orphan_flow_edges"][0]["source_function"] = "0x20d"
        with self.assertRaises(ValueError):
            validate_ranges(self.doc, "a" * 64)

    def test_rejects_target_inside_function_body(self):
        self.doc["orphan_flow_edges"][0]["target"] = "0x102"
        with self.assertRaises(ValueError):
            validate_ranges(self.doc, "a" * 64)


if __name__ == "__main__":
    unittest.main()
