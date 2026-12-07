#!/usr/bin/env python3
"""Synthetic validation for private Ghidra instruction/data interval exports."""
import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / "tools/ghidra_coverage_ranges.py"
SPEC = importlib.util.spec_from_file_location("ghidra_coverage_ranges", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class GhidraCoverageRangeTests(unittest.TestCase):
    def setUp(self):
        self.report = {
            "schema": 1,
            "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": "a" * 64,
            "totals": {
                "executable_bytes": 16,
                "instruction_bytes": 4,
                "defined_data_bytes": 4,
                "unclassified_bytes": 8,
                "function_range_union_bytes": 4,
            },
            "ranges": {
                "memory_executable": [{"start": "0x1000", "end": "0x100f"}],
                "instructions": [{"start": "0x1000", "end": "0x1003"}],
                "defined_data": [{"start": "0x1004", "end": "0x1007"}],
                "unclassified": [{"start": "0x1008", "end": "0x100f"}],
                "function_bodies": [{"start": "0x1000", "end": "0x1003"}],
            },
            "direct_targets": {"calls": ["0x1010"], "branches": ["0x1008"]},
        }

    def test_accepts_valid_partition_and_target_arrays(self):
        API.validate_ranges(self.report, "a" * 64)

    def test_rejects_hash_mismatch(self):
        with self.assertRaisesRegex(ValueError, "ELF hash mismatch"):
            API.validate_ranges(self.report, "b" * 64)

    def test_rejects_overlapping_ranges(self):
        self.report["ranges"]["unclassified"] = [
            {"start": "0x1007", "end": "0x100f"},
        ]
        with self.assertRaisesRegex(ValueError, "disagree with the aggregate"):
            API.validate_ranges(self.report, "a" * 64)

    def test_rejects_unsorted_or_duplicate_flow_targets(self):
        self.report["direct_targets"]["branches"] = ["0x1010", "0x1008"]
        with self.assertRaisesRegex(ValueError, "not sorted and unique"):
            API.validate_ranges(self.report, "a" * 64)


if __name__ == "__main__":
    unittest.main()
