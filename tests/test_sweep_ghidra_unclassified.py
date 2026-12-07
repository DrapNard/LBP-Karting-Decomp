#!/usr/bin/env python3
"""Synthetic tests for candidate-only sweeps of Ghidra-unclassified bytes."""
import importlib.util
import hashlib
import struct
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

MODULE = Path(__file__).resolve().parents[1] / "tools/sweep_ghidra_unclassified.py"
SPEC = importlib.util.spec_from_file_location("sweep_ghidra_unclassified", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def tiny_elf() -> bytes:
    code = bytes.fromhex("48000005 60000000 60000000 00000000")
    ident = b"\x7fELF" + bytes([2, 2, 1]) + bytes(9)
    header = struct.pack(
        ">16sHHIQQQIHHHHHH", ident, 2, 21, 1, 0x1000, 64, 0, 0,
        64, 56, 1, 0, 0, 0,
    )
    ph = struct.pack(">IIQQQQQQ", 1, 5, 120, 0x1000, 0x1000,
                     len(code), len(code), 4)
    return header + ph + bytes(120 - len(header) - len(ph)) + code


def tiny_elf_with_exec_section() -> bytes:
    raw = bytearray(tiny_elf())
    section_offset = len(raw)
    struct.pack_into(">Q", raw, 40, section_offset)
    struct.pack_into(">HHH", raw, 58, 64, 2, 0)
    section0 = bytes(64)
    section1 = struct.pack(">IIQQQQIIQQ", 0, 1, 0x4, 0x1000, 120, 16, 0, 0, 4, 0)
    return bytes(raw) + section0 + section1


def tiny_ghidra_ranges(elf_sha256: str) -> dict:
    return {
        "schema": 1,
        "mode": "existing_project_read_only_no_analysis",
        "elf_sha256": elf_sha256,
        "totals": {
            "executable_bytes": 8,
            "instruction_bytes": 4,
            "defined_data_bytes": 0,
            "unclassified_bytes": 4,
            "function_range_union_bytes": 4,
        },
        "ranges": {
            "memory_executable": [{"start": "0x1000", "end": "0x1007"}],
            "instructions": [{"start": "0x1000", "end": "0x1003"}],
            "defined_data": [],
            "unclassified": [{"start": "0x1004", "end": "0x1007"}],
            "function_bodies": [{"start": "0x1000", "end": "0x1003"}],
        },
        "direct_targets": {"calls": ["0x1008"], "branches": ["0x1004"]},
    }


class SweepUnclassifiedTests(unittest.TestCase):
    def test_section_header_absence_is_explicit(self):
        self.assertEqual(API.parse_exec_sections(tiny_elf())["status"],
                         "section_header_table_unavailable")

    def test_shf_execinstr_is_reported_as_linker_metadata(self):
        report = API.parse_exec_sections(tiny_elf_with_exec_section())
        self.assertEqual(report["status"], "present")
        self.assertEqual(report["ranges"], [(0x1000, 0x1010)])
        self.assertEqual(report["sections"][0]["size"], 16)

    def test_sweeps_only_requested_gap_and_keeps_decodes_as_candidates(self):
        elf = tiny_elf()
        segments = API.parse_load_segments(elf)
        digest = hashlib.sha256(elf).hexdigest()
        ranges = tiny_ghidra_ranges(digest)
        report, candidates = API.sweep(elf, segments, ranges, digest)
        self.assertEqual(report["regions"]["ghidra_unclassified"]["bytes"], 4)
        self.assertEqual(report["regions"]["outside_ghidra_memory"]["bytes"], 8)
        self.assertEqual(report["regions"]["ghidra_unclassified"]["capstone_candidate_decodes"], 1)
        self.assertEqual(report["regions"]["ghidra_unclassified"]["flow_targets_with_capstone_candidate_decode"], 1)
        self.assertEqual(report["regions"]["outside_ghidra_memory"]["flow_targets_with_capstone_candidate_decode"], 1)
        self.assertEqual(candidates["instruction_status"],
                         "capstone_candidate_only; requires independent Ghidra copy validation")
        self.assertEqual({row["address"] for row in candidates["targets"]}, {"0x00001004", "0x00001008"})
        self.assertTrue(all(row["capstone_candidate_decode"] for row in candidates["targets"]))

    def test_rejects_stale_ghidra_export(self):
        elf = tiny_elf()
        digest = hashlib.sha256(elf).hexdigest()
        with self.assertRaisesRegex(ValueError, "ELF hash mismatch"):
            API.sweep(elf, API.parse_load_segments(elf), tiny_ghidra_ranges("a" * 64), digest)

    def test_rizin_target_parser_separates_decoded_and_invalid(self):
        candidate_doc = {"targets": [
            {"address": "0x1004", "sources": ["branches"]},
            {"address": "0x1008", "sources": ["calls"]},
        ]}
        completed = SimpleNamespace(
            returncode=0,
            stdout="0x00001004      ori r0, r0, 0\n0x00001008      invalid\n",
            stderr="",
        )
        with mock.patch.object(API.shutil, "which", return_value="/bin/rizin"), \
             mock.patch.object(API.subprocess, "run", return_value=completed):
            report = API.rizin_decode_targets(Path("synthetic.elf"), candidate_doc)
        self.assertEqual(report["decoded"], 1)
        self.assertEqual(report["invalid"], 1)
        self.assertEqual(report["unknown"], 0)


if __name__ == "__main__":
    unittest.main()
