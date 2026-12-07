from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_ppu_section_coverage as API


class PpuSectionCoverageTests(unittest.TestCase):
    def test_merge_and_intersection_are_union_based(self):
        left = [(0x1000, 0x1010), (0x1008, 0x1020), (0x2000, 0x2004)]
        right = [(0x100C, 0x1014), (0x2002, 0x2006)]
        self.assertEqual(API.merge(left), [(0x1000, 0x1020), (0x2000, 0x2004)])
        self.assertEqual(API.intersect(left, right), [(0x100C, 0x1014), (0x2002, 0x2004)])

    def test_pf_x_holes_are_split_by_exec_sections_and_ghidra_ranges(self):
        report = API.summarize_intervals(
            pf_x=[(0x1000, 0x1100)],
            exec_sections=[(0x1020, 0x1080)],
            allocated_nonexec_sections=[(0x1080, 0x10A0)],
            ghidra_ranges={
                "memory_executable": [(0x1000, 0x1040)],
                "instructions": [(0x1000, 0x1030)],
                "unclassified": [(0x1030, 0x1040)],
                "function_bodies": [(0x1000, 0x1020)],
            },
        )["bytes"]
        self.assertEqual(report["pt_load_pf_x_file_backed_union"], 0x100)
        self.assertEqual(report["shf_execinstr_file_backed_union"], 0x60)
        self.assertEqual(report["pt_load_pf_x_outside_ghidra_executable_memory"], 0xC0)
        self.assertEqual(report["pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr"], 0x40)
        self.assertEqual(report["pt_load_pf_x_outside_ghidra_memory_outside_shf_execinstr"], 0x80)
        self.assertEqual(report["pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections"], 0x20)
        self.assertEqual(report["pt_load_pf_x_outside_ghidra_outside_allocated_sections"], 0x60)
        self.assertEqual(report["shf_execinstr_covered_by_ghidra_instructions"], 0x10)
        self.assertEqual(report["shf_execinstr_covered_by_ghidra_function_bodies"], 0)

    def test_subtract_handles_multiple_cut_intervals(self):
        self.assertEqual(
            API.subtract([(0, 20)], [(2, 5), (8, 12), (15, 19)]),
            [(0, 2), (5, 8), (12, 15), (19, 20)],
        )

    def test_unsorted_or_overlapping_report_ranges_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "ordered and nonoverlapping"):
            API.as_half_open([{"start": "0x20", "end": "0x30"},
                              {"start": "0x2F", "end": "0x40"}], "fixture")


if __name__ == "__main__":
    unittest.main()
