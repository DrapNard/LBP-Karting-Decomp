from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools/audit_spu_pointer_thunks.py"
SPEC = importlib.util.spec_from_file_location("audit_spu_pointer_thunks", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)
import sys
sys.path.insert(0, str(ROOT / "tools"))
from inventory_spu import fnv1a64


def tiny_spu_elf(code: bytes) -> bytes:
    names = b"\0.text\0.ctors\0.shstrtab\0"
    text_name, ctors_name, names_name = 1, 7, 14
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
    struct.pack_into(">HHIIIIIHHHHHH", header, 16, 2, 23, 1, 0x1000, 0, shoff,
                     0, 52, 0, 0, 40, len(sections), 3)
    return bytes(header) + code + table + names + b"".join(struct.pack(">IIIIIIIIII", *row) for row in sections)


class SpuPointerThunkTests(unittest.TestCase):
    def test_hash_pinned_table_root_single_block_return_is_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "images").mkdir()
            data = tiny_spu_elf(bytes.fromhex("35000000"))  # bi $r0
            image = root / "images/job.elf"
            image.write_bytes(data)
            fingerprint = str(fnv1a64(data)).upper()
            image_sha = hashlib.sha256(data).hexdigest()
            registry_path = root / "registry.json"
            registry_path.write_text(json.dumps({"programs": [{"kind": "elf", "fingerprint": fingerprint,
                "source": "images/job.elf", "size": len(data), "sha256": image_sha}]}))
            registry_sha = hashlib.sha256(registry_path.read_bytes()).hexdigest()
            tables_path = root / "tables.json"
            tables_path.write_text(json.dumps({"schema": "lbpk.spu-function-pointer-tables.v1",
                "inputs": {"registry_sha256": registry_sha}, "images": [{"fingerprint": fingerprint,
                "image_sha256": image_sha, "candidates": [{"target_address": 0x1000,
                    "table_section": ".ctors", "target_in_executable_section": True,
                    "target_instruction_decoded": True}]}]}))
            tables_sha = hashlib.sha256(tables_path.read_bytes()).hexdigest()
            bodies_path = root / "bodies.json"
            bodies_path.write_text(json.dumps({"schema": "lbpk.spu-function-pointer-bodies.v1",
                "inputs": {"registry_sha256": registry_sha, "pointer_tables_sha256": tables_sha},
                "images": [{"fingerprint": fingerprint, "image_sha256": image_sha,
                    "functions": [{"entry": 0x1000, "ranges": [[0x1000, 0x1004]],
                        "candidate_body_boundary_checks_pass": True,
                        "body_starts_at_entry": True, "entry_in_body": True,
                        "saved_body_overlap_bytes": 0}]}]}))
            report = API.build_report(registry_path, tables_path, bodies_path, root)
        self.assertEqual(report["summary"]["verified_thunk_function_bodies"], 1)
        self.assertEqual(report["summary"]["verified_thunk_body_bytes"], 4)
        self.assertEqual(report["images"][0]["bodies"][0]["terminal_form"], "return_bi_r0")

    def test_rejects_stale_pointer_table_join(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            registry = root / "registry.json"
            tables = root / "tables.json"
            bodies = root / "bodies.json"
            registry.write_text(json.dumps({"programs": []}))
            tables.write_text(json.dumps({"schema": "lbpk.spu-function-pointer-tables.v1",
                                          "inputs": {"registry_sha256": "wrong"}, "images": []}))
            bodies.write_text(json.dumps({"schema": "lbpk.spu-function-pointer-bodies.v1", "inputs": {}, "images": []}))
            with self.assertRaisesRegex(ValueError, "does not match the registry"):
                API.build_report(registry, tables, bodies, root)


if __name__ == "__main__":
    unittest.main()
