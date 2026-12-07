#!/usr/bin/env python3
"""Synthetic checks for PPU Ghidra/generated-definition reconciliation."""
import importlib.util
import hashlib
import tempfile
from pathlib import Path
import unittest

MODULE = Path(__file__).resolve().parents[1] / "tools/audit_ppu_structural_gaps.py"
SPEC = importlib.util.spec_from_file_location("audit_ppu_structural_gaps", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class PpuStructuralGapTests(unittest.TestCase):
    def test_separates_ghidra_ranges_generated_definitions_and_entry_decode(self):
        inventory = {"ppu_functions": [
            {"address": "0x1000", "generated_definition": True},
            {"address": "0x1004", "generated_definition": True},
            {"address": "0x1008", "generated_definition": False},
        ]}
        ghidra = {"functions": [{"addr": "0x1000", "size_bytes": 4}]}
        # Executable PT_LOAD: ori r0,r0,0 then a zero word then one more word.
        elf = bytearray(128)
        elf[120:132] = bytes.fromhex("60000000 00000000 60000000")
        segments = [{"flags": 1, "vaddr": 0x1000, "offset": 120, "filesz": 12}]
        with tempfile.TemporaryDirectory() as temp:
            source_dir = Path(temp)
            (source_dir / "ppu_recomp_000.cpp").write_text(
                "void func_00001004(ppu_context* ctx) { return; }\n"
                "g_trampoline_fn = (void(*)(void*))func_00001004;\n"
                "loc_00001008:\n",
                encoding="utf-8",
            )
            report = API.summarize(inventory, ghidra, bytes(elf), segments, source_dir)
        coverage = report["coverage"]
        words = report["missing_start_entry_word_checks"]
        self.assertEqual(coverage["inventory_function_starts"], 3)
        self.assertEqual(coverage["ghidra_function_ranges"], 1)
        self.assertEqual(coverage["inventory_starts_without_ghidra_range"], 2)
        self.assertEqual(coverage["missing_starts_with_generated_cpp_definition"], 1)
        self.assertEqual(coverage["missing_starts_with_generated_cpp_symbol_references"], 1)
        self.assertEqual(coverage["inventory_starts_represented_only_by_cpp_label"], 1)
        self.assertEqual(coverage["inventory_starts_without_cpp_definition_or_label"], 1)
        self.assertEqual(words["executable_file_backed_mapped"], 2)
        self.assertEqual(words["capstone_decodable_nonzero_words"], 1)
        self.assertEqual(words["all_zero_words"], 1)

    def test_crosses_entry_word_decode_with_hash_matched_ghidra_listing(self):
        inventory = {"ppu_functions": [
            {"address": "0x1000", "generated_definition": True},
            {"address": "0x1004", "generated_definition": True},
            {"address": "0x1008", "generated_definition": True},
        ]}
        ghidra = {"functions": [{"addr": "0x1000", "size_bytes": 4}]}
        elf = bytearray(128)
        elf[120:132] = bytes.fromhex("60000000 60000000 00000000")
        elf_hash = hashlib.sha256(elf).hexdigest()
        listing = {"mode": "existing_project_read_only_no_analysis", "elf_sha256": elf_hash,
                   "ranges": {"instructions": [{"start": "0x1000", "end": "0x1000"}],
                              "function_bodies": [{"start": "0x1000", "end": "0x1000"}],
                              "unclassified": [{"start": "0x1004", "end": "0x1008"}]},
                   "direct_targets": {"calls": [], "branches": ["0x1004"]}}
        with tempfile.TemporaryDirectory() as temp:
            generated_dir = Path(temp)
            (generated_dir / "ppu_recomp_test.cpp").write_text(
                "void func_00001004(ppu_context* ctx) { }\n", encoding="utf-8")
            report = API.summarize(inventory, ghidra, bytes(elf),
                                   [{"flags": 1, "vaddr": 0x1000, "offset": 120, "filesz": 12}],
                                   generated_dir, listing)
        buckets = report["ghidra_listing_crosscheck"]["evidence_buckets"]
        self.assertEqual(report["ghidra_listing_crosscheck"]["candidate_count"], 2)
        self.assertIn({"instruction_membership": "not_instruction", "function_body_membership": "outside_body",
                       "direct_call_target": False, "direct_branch_target": True,
                       "entry_word_class": "capstone_decodable", "count": 1}, buckets)
        code = report["generated_start_unclassified_decode_crosscheck"]
        self.assertEqual(code["generated_definition_starts_in_ghidra_unclassified_bytes"], 1)
        self.assertEqual(code["starts_recognized_by_both_decoders"], 1)
        self.assertEqual(code["candidate_instruction_bytes"], 4)
        self.assertIn({"instruction_membership": "not_instruction", "function_body_membership": "outside_body",
                       "direct_call_target": False, "direct_branch_target": False,
                       "entry_word_class": "zero", "count": 1}, buckets)

    def test_rejects_stale_ghidra_listing(self):
        listing = {"mode": "existing_project_read_only_no_analysis", "elf_sha256": "stale",
                   "ranges": {"instructions": [], "function_bodies": []},
                   "direct_targets": {"calls": [], "branches": []}}
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "does not match"):
                API.summarize({"ppu_functions": []}, {"functions": []}, bytes(64), [], Path(temp), listing)

    def test_unmapped_start_is_not_claimed_as_executable(self):
        inventory = {"ppu_functions": [{"address": "0x2000", "generated_definition": True}]}
        ghidra = {"functions": []}
        with tempfile.TemporaryDirectory() as temp:
            report = API.summarize(inventory, ghidra, bytes(16), [], Path(temp))
        words = report["missing_start_entry_word_checks"]
        self.assertEqual(words["no_file_backed_executable_bytes"], 1)
        self.assertEqual(words["executable_file_backed_mapped"], 0)

    def test_duplicate_inventory_starts_fail_closed(self):
        inventory = {"ppu_functions": [
            {"address": "0x1000"}, {"address": "0x1000"},
        ]}
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "duplicate PPU inventory start"):
                API.summarize(inventory, {"functions": []}, bytes(16), [], Path(temp))


if __name__ == "__main__":
    unittest.main()
