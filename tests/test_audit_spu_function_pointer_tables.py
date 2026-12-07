from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import audit_spu_function_pointer_tables as API
import audit_spu_function_pointer_bodies as BodyAPI
from inventory_spu import fnv1a64


def tiny_spu_elf() -> bytes:
    names = b"\0.text\0.ctors\0.shstrtab\0"
    text_name, ctors_name, names_name = 1, 7, 14
    code = bytes.fromhex("40800083")  # Known-valid SPU `il $r3, 1` instruction.
    table = (0x1000).to_bytes(4, "big")
    text_offset = 52
    ctors_offset = text_offset + len(code)
    names_offset = ctors_offset + len(table)
    shoff = names_offset + len(names)
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (text_name, 1, 0x6, 0x1000, text_offset, len(code), 0, 0, 4, 0),
        (ctors_name, 1, 0x3, 0x2000, ctors_offset, len(table), 0, 0, 4, 4),
        (names_name, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0),
    ]
    header = bytearray(52)
    header[:7] = b"\x7fELF\x01\x02\x01"
    struct.pack_into(">HHIIIIIHHHHHH", header, 16, 2, 23, 1, 0x1000, 0, shoff, 0,
                     52, 32, 0, 40, len(sections), 3)
    section_headers = b"".join(struct.pack(">IIIIIIIIII", *section) for section in sections)
    return bytes(header) + code + table + names + section_headers


class SpuFunctionPointerTableTests(unittest.TestCase):
    def test_extracts_only_validated_table_roots_without_claiming_body(self):
        data = tiny_spu_elf()
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "tiny.elf"
            ranges = Path(temp) / "ranges.tsv"
            image.write_bytes(data)
            ranges.write_text("entry\tentry_exec\trange_min\trange_max\n1000\t1\t1000\t1003\n",
                              encoding="utf-8")
            record = {"fingerprint": fnv1a64(data), "size": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()}
            result = API.analyze_image(record, image, ranges)
        self.assertEqual(result["function_pointer_table_entries"], 1)
        self.assertEqual(result["valid_function_start_candidate_count"], 1)
        candidate = result["candidates"][0]
        self.assertEqual(candidate["target_address"], 0x1000)
        self.assertTrue(candidate["target_instruction_decoded"])
        self.assertTrue(candidate["target_inside_existing_ghidra_function_body"])
        self.assertFalse(candidate["body_boundary_confirmed"])

    def test_rejects_non_spu_and_truncated_elf(self):
        for data in (b"\x7fELF\x01\x02", tiny_spu_elf()[:60]):
            with self.subTest(length=len(data)), self.assertRaises(API.AuditError):
                API.parse_sections(data)

    def test_candidate_body_requires_start_alignment_decode_and_terminal_branch(self):
        sections = [{"address": 0x1000, "size": 4, "data": bytes.fromhex("35000000")}]
        function = {"entry": 0x1000, "ranges": [[0x1000, 0x1004]],
                    "body_address_count": 4, "body_starts_at_entry": True,
                    "entry_in_body": True, "saved_body_overlap_bytes": 0}
        result = BodyAPI.validate_candidate_body(function, sections)
        self.assertTrue(result["candidate_body_boundary_checks_pass"])
        self.assertEqual(result["candidate_body_last_mnemonic"], "bi")
        self.assertTrue(result["candidate_body_strict_thunk_checks_pass"])
        self.assertEqual(result["candidate_body_strict_thunk_validated_bytes"], 4)
        sections[0]["data"] = bytes.fromhex("40800083")  # Non-terminating `il`.
        result = BodyAPI.validate_candidate_body(function, sections)
        self.assertTrue(result["candidate_body_locally_decoded"])
        self.assertFalse(result["candidate_body_boundary_checks_pass"])
        self.assertFalse(result["candidate_body_strict_thunk_checks_pass"])

    def test_strict_thunk_requires_one_contiguous_block(self):
        sections = [{"address": 0x1000, "size": 8,
                     "data": bytes.fromhex("40800083 35000000")}]
        function = {"entry": 0x1000, "ranges": [[0x1000, 0x1004], [0x1004, 0x1008]],
                    "body_address_count": 8, "body_starts_at_entry": True,
                    "entry_in_body": True, "saved_body_overlap_bytes": 0}
        result = BodyAPI.validate_candidate_body(function, sections)
        self.assertTrue(result["candidate_body_boundary_checks_pass"])
        self.assertFalse(result["candidate_body_strict_thunk_checks_pass"])

if __name__ == "__main__":
    unittest.main()
