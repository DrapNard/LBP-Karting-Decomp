from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from validate_ppu_capsule_decoders import (  # noqa: E402
    build_machine_ledger,
    validate_decoders,
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CapsuleDecoderValidationTests(unittest.TestCase):
    def setUp(self):
        # addi r3,r3,2 ; blr -- bytes stand for a synthetic, non-proprietary ELF function.
        self.address = "0x00010000"
        self.code = bytes.fromhex("38630002 4e800020")
        self.elf_hash = "a" * 64
        self.ledger = build_machine_ledger(self.address, self.code, self.elf_hash)
        self.ghidra_row = {"addr": self.address, "requested_address": self.address, "status": "completed",
                           "size_bytes": 8, "instruction_count": 2, "references": []}
        self.decomp = {"schema": 1,
                       "provenance": {"mode": "existing_project_read_only_no_analysis",
                                      "source_sha256": self.elf_hash,
                                      "project_identity_sha256": "b" * 64,
                                      "ghidra_version": "test"},
                       "functions": [self.ghidra_row]}

    def test_synthetic_decoders_agree_only_on_machine_facts(self):
        report = validate_decoders(self.address, self.code, self.ghidra_row,
                                   self.decomp, self.elf_hash)
        self.assertEqual(report["status"], "equivalent_at_available_decode_scope")
        self.assertEqual(report["comparisons"]["instruction_count"],
                         {"capstone": 2, "ghidra_inventory": 2,
                          "ghidra_selected_export": 2})
        self.assertEqual([row["mnemonic"] for row in report["instruction_facts"]],
                         ["addi", "blr"])
        self.assertEqual(report["semantic_interpretation"],
                         {"type": None, "role": None, "status": "unknown",
                          "reason": "Decoder agreement establishes byte/extent facts only."})
        self.assertEqual(self.ledger["claims"][0]["verdict"], "unresolved")

    def test_instruction_count_disagreement_is_not_reported_as_equivalent(self):
        self.ghidra_row["instruction_count"] = 1
        report = validate_decoders(self.address, self.code, self.ghidra_row,
                                   self.decomp, self.elf_hash)
        self.assertEqual(report["status"], "decoder_mismatch")

    def test_direct_call_target_is_checked_against_both_ghidra_views(self):
        code = bytes.fromhex("48000011 4e800020")  # bl 0x10010 ; blr
        self.ghidra_row["size_bytes"] = 8
        self.ghidra_row["instruction_count"] = 2
        self.ghidra_row["callees"] = ["0x00010010"]
        self.ghidra_row["references"] = [{"to": "0x00010010", "type": "UNCONDITIONAL_CALL"}]
        report = validate_decoders(self.address, code, self.ghidra_row,
                                   self.decomp, self.elf_hash)
        self.assertEqual(report["status"], "equivalent_at_available_decode_scope")
        self.assertEqual(report["comparisons"]["direct_call_targets"], {
            "capstone": ["0x00010010"], "ghidra_inventory": ["0x00010010"],
            "ghidra_selected_export": ["0x00010010"]})

    def test_decomp_from_other_elf_is_rejected(self):
        self.decomp["provenance"]["source_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source hash"):
            validate_decoders(self.address, self.code, self.ghidra_row,
                               self.decomp, self.elf_hash)

    def test_decomp_without_read_only_mode_is_rejected(self):
        self.decomp["provenance"]["mode"] = "analysis_enabled"
        with self.assertRaisesRegex(ValueError, "read-only/no-analysis"):
            validate_decoders(self.address, self.code, self.ghidra_row,
                               self.decomp, self.elf_hash)


if __name__ == "__main__":
    unittest.main()
