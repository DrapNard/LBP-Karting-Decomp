from __future__ import annotations

import importlib.util
import hashlib
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools/audit_ppu_detector_candidates.py"
SPEC = importlib.util.spec_from_file_location("audit_ppu_detector_candidates", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class DetectorCandidateAuditTests(unittest.TestCase):
    def fixtures(self):
        elf = b"synthetic ppu elf"
        digest = hashlib.sha256(elf).hexdigest()
        ranges = {
            "schema": 1,
            "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": digest,
            "ranges": {
                "function_bodies": [{"start": "0x1000", "end": "0x1007"}],
                "instructions": [{"start": "0x1000", "end": "0x1017"}],
            },
            "direct_targets": {"calls": [], "branches": []},
        }
        detector = {"functions": [
            {"start": "0x1000", "end": "0x1008", "has_prologue": True,
             "has_epilogue": True, "num_callers": 1},
            {"start": "0x1008", "end": "0x1018", "has_prologue": True,
             "has_epilogue": True, "num_callers": 0},
            {"start": "0x101C", "end": "0x1020", "has_prologue": True,
             "has_epilogue": True, "num_callers": 0},
        ]}
        functions = {"functions": [{"addr": "0x1000"}]}
        opd = [{"start": "0x1000"}]
        inventory = {"ppu_functions": [
            {"address": "0x1000", "generated_definition": True},
        ]}
        return elf, detector, ranges, functions, opd, inventory

    def test_strict_candidates_are_reported_but_never_confirmed_automatically(self):
        report = API.build_report(*self.fixtures())
        self.assertEqual(report["detector_function_count"], 3)
        self.assertEqual(report["detector_starts_matching_ghidra"], 1)
        self.assertEqual(report["detector_starts_not_in_ghidra"], 2)
        self.assertEqual(report["strict_shape_candidates"], 1)
        self.assertEqual(report["strict_shape_candidate_evidence"]["detector_incoming_callers"], 0)
        self.assertEqual(report["confirmed_new_function_count"], 0)

    def test_accepts_native_function_array_from_find_functions_json(self):
        elf, detector, ranges, functions, opd, inventory = self.fixtures()
        report = API.build_report(elf, detector["functions"], ranges, functions, opd, inventory)
        self.assertEqual(report["detector_function_count"], 3)
        self.assertEqual(report["confirmed_new_function_count"], 0)

    def test_rejects_stale_ghidra_range_export(self):
        elf, detector, ranges, functions, opd, inventory = self.fixtures()
        ranges["elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "stale or unsupported"):
            API.build_report(elf, detector, ranges, functions, opd, inventory)

    def test_rejects_overlapping_or_unaligned_detector_ranges(self):
        elf, detector, ranges, functions, opd, inventory = self.fixtures()
        detector["functions"].append({"start": "0x1018", "end": "0x1022"})
        with self.assertRaisesRegex(ValueError, "unaligned"):
            API.build_report(elf, detector, ranges, functions, opd, inventory)
        detector["functions"][-1] = {"start": "0x1018", "end": "0x1024"}
        with self.assertRaisesRegex(ValueError, "overlap"):
            API.build_report(elf, detector, ranges, functions, opd, inventory)


if __name__ == "__main__":
    unittest.main()
