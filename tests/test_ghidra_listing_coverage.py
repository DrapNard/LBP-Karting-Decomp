from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "ghidra_listing_coverage", ROOT / "tools/ghidra_listing_coverage.py"
)
API = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = API
SPEC.loader.exec_module(API)


def report():
    return {
        "schema": 1,
        "mode": "existing_project_read_only_no_analysis",
        "elf_sha256": "a" * 64,
        "language": "PowerPC:BE:64",
        "totals": {
            "executable_block_count": 2,
            "executable_bytes": 100,
            "instruction_count": 12,
            "instruction_bytes": 60,
            "defined_data_unit_count": 3,
            "defined_data_bytes": 20,
            "unclassified_bytes": 20,
            "function_count": 4,
            "functions_with_executable_bytes": 3,
            "function_range_union_bytes": 72,
            "instruction_bytes_inside_functions": 56,
            "instruction_bytes_outside_functions": 4,
            "function_bytes_without_instruction": 16,
        },
        "limitations": ["aggregate only"],
    }


class GhidraListingCoverageTests(unittest.TestCase):
    def test_accepts_complete_aggregate_partition(self):
        API.validate_aggregate(report(), "a" * 64)

    def test_rejects_mismatched_source_hash(self):
        with self.assertRaisesRegex(ValueError, "ELF hash mismatch"):
            API.validate_aggregate(report(), "b" * 64)

    def test_rejects_inconsistent_memory_partition(self):
        doc = report()
        doc["totals"]["unclassified_bytes"] = 19
        with self.assertRaisesRegex(ValueError, "do not partition"):
            API.validate_aggregate(doc, "a" * 64)

    def test_rejects_instruction_function_overlap_mismatch(self):
        doc = report()
        doc["totals"]["instruction_bytes_outside_functions"] = 3
        with self.assertRaisesRegex(ValueError, "overlap totals are inconsistent"):
            API.validate_aggregate(doc, "a" * 64)

    def test_rejects_instruction_listing_in_private_summary(self):
        doc = report()
        doc["instructions"] = [{"address": "0x1000", "bytes": "deadbeef"}]
        with self.assertRaisesRegex(ValueError, "must not contain addresses"):
            API.validate_aggregate(doc, "a" * 64)

    def test_rejects_write_mode_without_read_only_provenance(self):
        doc = report()
        doc["mode"] = "analysis_enabled"
        with self.assertRaisesRegex(ValueError, "read-only/no-analysis"):
            API.validate_aggregate(doc, "a" * 64)


if __name__ == "__main__":
    unittest.main()
