import hashlib
import importlib.util
import json
import struct
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "verify_spu_decode.py"
SPEC = importlib.util.spec_from_file_location("verify_spu_decode", SCRIPT)
verify_spu_decode = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(verify_spu_decode)


def minimal_spu_elf(code: bytes) -> bytes:
    """Build a minimal sectioned ELF32-BE EM_SPU fixture."""
    names = b"\0.text\0.shstrtab\0"
    shoff = 52
    shentsize = 40
    text_offset = shoff + shentsize * 3
    names_offset = text_offset + len(code)
    ident = b"\x7fELF\x01\x02\x01" + b"\0" * 9
    header = struct.pack(
        ">16sHHIIIIIHHHHHH", ident, 2, 23, 1, 0x1000, 0, shoff,
        0, 52, 0, 0, shentsize, 3, 2,
    )
    null = b"\0" * shentsize
    text = struct.pack(
        ">IIIIIIIIII", 1, 1, 0x6, 0x1000, text_offset, len(code), 0, 0, 4, 0,
    )
    strtab = struct.pack(
        ">IIIIIIIIII", 7, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0,
    )
    return header + null + text + strtab + code + names


class VerifySpuDecodeTests(unittest.TestCase):
    def test_scans_only_executable_bytes_and_reports_undecoded_ranges(self):
        # lnop, one decoder-unknown word, then two trailing non-instruction bytes.
        code = bytes.fromhex("00200000 01000000 aabb")
        blob = minimal_spu_elf(code)
        report = verify_spu_decode.analyze(blob, "fixture.elf", hashlib.sha256(blob).hexdigest())
        self.assertEqual(report["image"]["hash_verified"], True)
        self.assertEqual(report["coverage_basis"], "file_backed_executable_sections")
        self.assertEqual(report["summary"]["decoded_instruction_count"], 1)
        self.assertEqual(report["summary"]["undecoded_word_count"], 1)
        ranges = report["sections"][0]["undecoded_ranges"]
        self.assertEqual(ranges, [
            {"address": 0x1004, "size_bytes": 4},
            {"address": 0x1008, "size_bytes": 2,
             "reason": "trailing_bytes_not_full_instruction"},
        ])
        self.assertIn("does not establish reachability", report["interpretation_limit"])

    def test_hash_mismatch_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            verify_spu_decode.analyze(b"blob", "blob.bin", "0" * 64, scan_raw_blob=True)

    def test_raw_blob_requires_explicit_boundary_acknowledgement(self):
        with self.assertRaisesRegex(ValueError, "requires --scan-raw-blob"):
            verify_spu_decode.analyze(b"\0\x20\0\0", "blob.bin")
        report = verify_spu_decode.analyze(
            bytes.fromhex("00200000"), "blob.bin", scan_raw_blob=True
        )
        self.assertEqual(report["coverage_basis"], "whole_raw_blob_code_data_boundary_unknown")

    def test_registry_selection_does_not_require_positional_image(self):
        blob = minimal_spu_elf(bytes.fromhex("00200000"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image = root / "image.elf"
            image.write_bytes(blob)
            (root / "registry").mkdir()
            registry = root / "registry" / "spu.json"
            registry.write_text(json.dumps({"programs": [{
                "fingerprint": "0123456789ABCDEF", "source": "image.elf",
                "sha256": hashlib.sha256(blob).hexdigest(),
            }]}), encoding="utf-8")
            process = subprocess.run(
                [sys.executable, str(SCRIPT), "--registry", str(registry),
                 "--fingerprint", "0123456789ABCDEF"],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(process.returncode, 0, process.stderr)
        report = json.loads(process.stdout)
        self.assertTrue(report["image"]["hash_verified"])
        self.assertEqual(report["summary"]["decoded_instruction_count"], 1)


if __name__ == "__main__":
    unittest.main()
