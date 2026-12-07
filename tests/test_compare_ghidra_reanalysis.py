from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import compare_ghidra_reanalysis as API


class GhidraReanalysisComparisonTests(unittest.TestCase):
    def test_profile_requires_consistent_byte_partition(self):
        ranges = {"totals": {
            "executable_bytes": 100,
            "instruction_bytes": 80,
            "defined_data_bytes": 10,
            "unclassified_bytes": 10,
            "function_range_union_bytes": 76,
            "function_count": 1,
        }}
        result = API.profile(ranges, {0x1000}, 200)
        self.assertEqual(result["function_body_percent_of_ghidra_executable_bytes"], 76.0)
        self.assertEqual(result["function_body_percent_of_elf_pf_x_file_backed_bytes"], 38.0)
        ranges["totals"]["unclassified_bytes"] = 9
        with self.assertRaisesRegex(API.ComparisonError, "do not partition"):
            API.profile(ranges, {0x1000}, 200)

    def test_function_inventory_duplicate_starts_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "functions.json"
            path.write_text(json.dumps({"functions": [{"addr": "0x10"}, {"addr": "0x10"}]}))
            with self.assertRaisesRegex(API.ComparisonError, "duplicate"):
                API.function_starts(path)

    def test_comparison_rejects_stale_elf_ranges_before_binary_parse(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            base = td / "base.json"
            new = td / "new.json"
            base.write_text(json.dumps({"elf_sha256": "a" * 64, "totals": {}}))
            new.write_text(json.dumps({"elf_sha256": "b" * 64, "totals": {}}))
            functions = td / "functions.json"
            functions.write_text(json.dumps({"functions": []}))
            with self.assertRaisesRegex(API.ComparisonError, "different ELF hashes"):
                API.compare(td / "does-not-exist.elf", base, functions, new, functions)

    def test_comparison_checks_reports_against_supplied_elf(self):
        elf = ROOT / "game/USRDIR/EBOOT.elf"
        if not elf.is_file():
            self.skipTest("LBPK ELF is unavailable")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ranges = td / "ranges.json"
            ranges.write_text(json.dumps({
                "elf_sha256": "0" * 64,
                "totals": {},
            }))
            functions = td / "functions.json"
            functions.write_text(json.dumps({"functions": []}))
            with self.assertRaisesRegex(API.ComparisonError, "supplied ELF hash"):
                API.compare(elf, ranges, functions, ranges, functions)


if __name__ == "__main__":
    unittest.main()
