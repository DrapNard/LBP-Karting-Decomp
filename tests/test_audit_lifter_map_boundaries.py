import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / "tools/audit_lifter_map_boundaries.py"
SPEC = importlib.util.spec_from_file_location("audit_lifter_map_boundaries", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class LifterMapBoundaryTests(unittest.TestCase):
    def test_distinguishes_lift_segments_from_function_ranges(self):
        lifter = [
            {"start": "0x1000", "end": "0x1100"},
            {"start": "0x1100", "end": "0x1200"},
            {"start": "0x1200", "end": "0x1300"},
        ]
        opd = [dict(row) for row in lifter]
        ghidra = [
            {"start": "0x1000", "end": "0x1100"},
            {"start": "0x1100", "end": "0x1110"},
            {"start": "0x1200", "end": "0x1210"},
        ]
        report = API.analyze(lifter, opd, ghidra, "a" * 64, {})
        self.assertEqual(report["counts"]["starts_common_to_lifter_map_and_opd"], 3)
        self.assertEqual(report["counts"]["lifter_end_equals_next_start_pairs"], 2)
        self.assertEqual(report["counts"]["lifter_ranges_with_exact_ghidra_end"], 1)
        self.assertEqual(report["counts"]["lifter_ranges_without_exact_ghidra_end"], 2)
        self.assertIs(report["conclusion"]["use_lifter_map_end_as_function_size_without_crosscheck"], False)

    def test_rejects_lifter_map_that_does_not_match_opd_starts(self):
        lifter = [{"start": "0x1000", "end": "0x1100"}]
        opd = [{"start": "0x2000", "end": "0x2100"}]
        ghidra = [{"start": "0x1000", "end": "0x1010"}]
        with self.assertRaisesRegex(ValueError, "starts disagree"):
            API.analyze(lifter, opd, ghidra, "a" * 64, {})

    def test_rejects_unsorted_or_duplicate_ranges(self):
        with self.assertRaisesRegex(ValueError, "sorted"):
            API.address_map([{"start": "0x2000", "end": "0x2100"},
                             {"start": "0x1000", "end": "0x1100"}], "lifter-map")
