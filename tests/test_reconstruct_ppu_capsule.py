from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import reconstruct_ppu_capsule as capsule  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_synthetic_elf(path: Path) -> bytes:
    # mflr r0; blr, stored in a single ELF64 big-endian PPC PT_LOAD segment.
    code = bytes.fromhex("7c0802a6 4e800020")
    phoff, fileoff, va = 64, 0x100, 0x10000
    ident = b"\x7fELF" + bytes([2, 2, 1, 0]) + bytes(8)
    header = ident + struct.pack(
        ">HHIQQQIHHHHHH", 2, 21, 1, va, phoff, 0, 0, 64, 56, 1, 0, 0, 0
    )
    program_header = struct.pack(">IIQQQQQQ", 1, 5, fileoff, va, va, len(code), len(code), 4)
    image = bytearray(fileoff + len(code))
    image[: len(header)] = header
    image[phoff : phoff + len(program_header)] = program_header
    image[fileoff : fileoff + len(code)] = code
    path.write_bytes(image)
    return bytes(image)


def fixture_docs(elf: bytes) -> tuple[dict, dict, dict, dict, dict]:
    entry = "0x00010000"
    inventory = {"language": "PowerPC:BE:64:64-32addr", "fingerprint_algorithm": "test",
                 "functions": [{"addr": entry, "name": "FUN_00010000", "size_bytes": 8,
                                "instruction_count": 2, "calling_convention": "unknown",
                                "structural_fingerprint": "a" * 64, "source": "DEFAULT",
                                "callers": [], "callees": [], "direct_call_count": 0}]}
    signatures = {"function_signatures": [{"addr": entry, "abi_verified": False,
                                           "return": {"type": "undefined"}, "parameters": []}]}
    names = {entry: {"label": "sample::entry", "src": "registry"}}
    registry = {"symbols": [{"address": entry, "name": "sample::entry", "category": "test",
                              "confidence": "inferred", "abi_verified": False}]}
    code_inventory = {"ppu_functions": []}
    return inventory, signatures, names, registry, code_inventory


def fixture_ledger(elf: bytes) -> dict:
    code = bytes.fromhex("7c0802a6 4e800020")
    return {"schema": "lbpk.claim-evidence.v1", "ledger_id": "synthetic",
            "source": {"elf_sha256": sha(elf)},
            "target": {"address": "0x10000", "size_bytes": len(code),
                       "bytes_sha256": sha(code)},
            "claims": [{"id": "complete-decode", "statement": "Two PPC instructions decode.",
                        "verdict": "unresolved", "unresolved_reason": "Synthetic test claim.",
                        "evidence": [{"kind": "complete_function_decode", "relation": "context_only",
                                      "address": "0x10000", "size_bytes": len(code),
                                      "function_sha256": sha(code), "instruction_count": 2}]}]}


class ReconstructCapsuleTests(unittest.TestCase):
    def test_synthetic_capsule_is_repeatable_and_keeps_unverified_claims_labeled(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.elf"
            elf = write_synthetic_elf(path)
            docs = fixture_docs(elf)
            ledger = fixture_ledger(elf)
            hashes = {"byte_ledger": sha(json.dumps(ledger, sort_keys=True).encode())}
            arguments = dict(elf_path=path, manifest={"elf_sha256": sha(elf), "ghidra_version": "test"},
                             inventory=docs[0], signatures_doc=docs[1],
                             names_doc=docs[2], registry_doc=docs[3], code_inventory=docs[4],
                             ledger=ledger, input_hashes=hashes)
            first = capsule.capsule_for("0x10000", **arguments)
            second = capsule.capsule_for("0x00010000", **arguments)
        self.assertEqual(first, second)
        self.assertEqual(first["target"]["bytes_sha256"], sha(bytes.fromhex("7c0802a6 4e800020")))
        self.assertTrue(first["byte_ledger"]["verification"]["passed"])
        self.assertEqual(first["byte_ledger"]["claims"][0]["classification"],
                         "analyst_claim; byte anchors verified")
        self.assertIn("the verifier does not decide whether a statement correctly explains instruction semantics",
                      first["byte_ledger"]["claim_semantics"]["analyst_residuals"])
        self.assertFalse(first["identity"]["registry_abi_verified"])
        self.assertEqual(first["cfg"]["status"], "derived_from_byte_verified_ppc")
        self.assertEqual(first["cfg"]["basic_block_count"], 1)
        self.assertEqual(first["cfg"]["blocks"][0]["successors"], [])
        self.assertEqual(first["ast"]["status"], "not_available")

    def test_extract_cpp_function_ignores_braces_in_strings_and_comments(self):
        source = '''void func_00000010() {\n  const char* s = "}"; /* { */\n  if (true) { }\n}\nvoid func_00000020() {}\n'''
        span = capsule.extract_cpp_function(source, "func_00000010")
        self.assertIsNotNone(span)
        start, end, body = span
        self.assertEqual((start, end), (1, 4))
        self.assertTrue(body.rstrip().endswith("}"))
        self.assertNotIn("func_00000020", body)

    def test_cfg_local_branch_has_taken_and_fallthrough_edges(self):
        # addi r3,r3,1 ; beq +4 ; blr ; blr
        code = bytes.fromhex("38630001 41820008 4e800020 4e800020")
        cfg = capsule.reconstruct_cfg(0x1000, code)
        self.assertEqual(cfg["basic_block_count"], 3)
        first_branch = next(row for row in cfg["branches"] if row["kind"] == "conditional_branch")
        self.assertEqual(first_branch["target"], "0x0000100C")
        entry = cfg["blocks"][0]
        self.assertEqual(entry["successors"], ["0x00001008", "0x0000100C"])


if __name__ == "__main__":
    unittest.main()
