from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_spu_entry_cfg as API


class SpuEntryCfgTests(unittest.TestCase):
    def test_reachable_instructions_outside_body_are_counted_not_promoted(self):
        instructions = [
            {"address": 0, "length": 4, "flow_kind": "flow"},
            {"address": 4, "length": 4, "flow_kind": "branch"},
            {"address": 12, "length": 4, "flow_kind": "flow"},
        ]
        edges = [{"source": 4, "target": 12, "kind": "branch"}]
        report = API.summarize_reachability(instructions, edges, [(0, 8)], {0}, 0, "elf",
                                            {"visited": 3, "edges": 1})
        self.assertEqual(report["reachable_instruction_count"], 3)
        self.assertEqual(report["reachable_instruction_bytes"], 12)
        self.assertEqual(report["reachable_bytes_inside_saved_function_bodies"], 8)
        self.assertEqual(report["reachable_bytes_outside_saved_function_bodies"], 4)
        self.assertEqual(report["direct_branch_target_classes"]["outside_body"], 1)
        self.assertEqual(report["direct_call_target_classes"]["outside_body"], 0)
        self.assertEqual(report["direct_flow_targets"]["branch"]["outside_body"], [12])
        self.assertEqual(report["direct_flow_targets"]["call"]["outside_body"], [])
        self.assertIn("raw_scope_warning", report)

    def test_direct_call_target_classes_keep_entries_separate_from_body_interiors(self):
        edges = [
            {"source": 4, "target": 16, "kind": "call"},
            {"source": 8, "target": 12, "kind": "call"},
            {"source": 8, "target": 32, "kind": "call"},
        ]
        result = API.summarize_reachability(
            [{"address": 0, "length": 4, "flow_kind": "flow"}], edges,
            [(0, 8), (12, 20)], {0, 16}, 0, "elf",
            {"visited": 1, "edges": 3, "indirect": 2},
        )
        self.assertEqual(result["direct_call_target_classes"], {
            "exact_entry": 1, "inside_body_nonentry": 1, "outside_body": 1,
        })
        self.assertEqual(result["unresolved_or_indirect_flow_count"], 2)

    def test_conflicting_or_inconsistent_cfg_export_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "conflicting instruction"):
            API.summarize_reachability(
                [{"address": 0, "length": 4, "flow_kind": "flow"},
                 {"address": 0, "length": 4, "flow_kind": "branch"}], [], [], set(), 0, "elf")
        with self.assertRaisesRegex(ValueError, "visited instruction count"):
            API.summarize_reachability(
                [{"address": 0, "length": 4, "flow_kind": "flow"}], [], [], set(), 0, "elf",
                {"visited": 2, "edges": 0})

    def test_spu_instruction_size_and_alignment_are_enforced(self):
        for row in ({"address": 1, "length": 4, "flow_kind": "flow"},
                    {"address": 0, "length": 8, "flow_kind": "flow"}):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "invalid reachable instruction"):
                API.summarize_reachability([row], [], [], set(), 0, "elf")

    def test_parses_instruction_and_edge_records(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "cfg.tsv"
            path.write_text("I\t00000000\t4\tcall\nE\t00000000\t00000010\tcall\nO\t00000010\timage_bounds\nU\t00000004\tbranch\tbi lr\n", encoding="utf-8")
            instructions, edges = API.parse_cfg_tsv(path)
            failures = API.parse_scope_failures(path)
            unresolved = API.parse_unresolved_flow_sites(path)
        self.assertEqual(instructions[0]["address"], 0)
        self.assertEqual(edges[0]["target"], 16)
        self.assertEqual(failures, [{"address": 16, "reason": "image_bounds"}])
        self.assertEqual(unresolved, [{"address": 4, "flow_kind": "branch", "instruction": "bi lr"}])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.tsv"
            path.write_text("garbage\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "malformed"):
                API.parse_cfg_tsv(path)


if __name__ == "__main__":
    unittest.main()
