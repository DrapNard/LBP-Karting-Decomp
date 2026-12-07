from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from check_evidence_ledger import LedgerError, verify_ledger  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_synthetic_ppc_elf(path: Path, code: bytes = bytes.fromhex("7c0802a6")) -> bytes:
    # One ELF64 big-endian PT_LOAD with caller-selected synthetic PPC64 bytes.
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


def synthetic_ledger(elf: bytes, code: bytes = bytes.fromhex("7c0802a6")) -> dict:
    return {
        "schema": "lbpk.claim-evidence.v1",
        "ledger_id": "synthetic-test",
        "source": {"elf_sha256": sha(elf)},
        "target": {
            "address": "0x10000",
            "size_bytes": len(code),
            "bytes_sha256": sha(code),
        },
        "claims": [{
            "id": "mflr-observed",
            "statement": "A PPC instruction is present at the function entry.",
            "verdict": "unresolved",
            "unresolved_reason": "The synthetic instruction is anchored, but this test uses no semantic predicate.",
            "evidence": [{
                "kind": "decoded_instruction",
                "relation": "supports",
                "address": "0x10000",
                "bytes_sha256": sha(code[:4]),
                "mnemonic": "mflr" if code == bytes.fromhex("7c0802a6") else "lwz",
                "operands": "r0" if code == bytes.fromhex("7c0802a6") else "r3, 0xc(r28)",
                "instruction_size": 4,
            }],
        }],
    }


def synthetic_increment_code() -> bytes:
    # Synthetic sequence: lwz r3,12(r28); addic r5,r3,7; stw r5,12(r28).
    words = (0x807C000C, 0x30A30007, 0x90BC000C)
    return struct.pack(">III", *words)


def synthetic_increment_ledger(elf: bytes, code: bytes, increment: int = 7) -> dict:
    rule = {
        "type": "ppc_load_add_store_increment", "base_reg": "r28", "displacement": 12,
        "loaded_reg": "r3", "result_reg": "r5", "increment": increment,
        "load_pc": "0x10000", "add_pc": "0x10004", "store_pc": "0x10008",
    }
    statement = (
        f"Memory [r28+0xC] is loaded into r3, then r5 receives r3 + {increment} "
        "and is stored back to [r28+0xC]."
    )
    return {
        "schema": "lbpk.claim-evidence.v1", "ledger_id": "synthetic-increment-test",
        "source": {"elf_sha256": sha(elf)},
        "target": {"address": "0x10000", "size_bytes": len(code), "bytes_sha256": sha(code)},
        "claims": [{"id": "increment_field", "statement": statement,
                    "verdict": "confirmed" if increment == 7 else "contradicted",
                    "machine_rule": rule, "evidence": []}],
    }


class EvidenceLedgerTests(unittest.TestCase):
    def test_synthetic_machine_evidence_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            elf = write_synthetic_ppc_elf(elf_path)
            report = verify_ledger(synthetic_ledger(elf), elf_path)
        self.assertTrue(report["passed"])
        self.assertEqual(report["target_instruction_count"], 1)

    def test_synthetic_load_add_store_predicate_derives_confirmed_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            code = synthetic_increment_code()
            elf = write_synthetic_ppc_elf(elf_path, code)
            report = verify_ledger(synthetic_increment_ledger(elf, code), elf_path)
        self.assertEqual(report["claims"], {"confirmed": 1, "contradicted": 0, "unresolved": 0})

    def test_synthetic_wrong_increment_is_machine_contradicted(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            code = synthetic_increment_code()
            elf = write_synthetic_ppc_elf(elf_path, code)
            report = verify_ledger(synthetic_increment_ledger(elf, code, increment=6), elf_path)
        self.assertEqual(report["claims"], {"confirmed": 0, "contradicted": 1, "unresolved": 0})

    def test_model_or_decompiler_text_cannot_confirm_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            elf = write_synthetic_ppc_elf(elf_path)
            ledger = synthetic_ledger(elf)
            ledger["claims"][0]["verdict"] = "confirmed"
            ledger["claims"][0].pop("unresolved_reason")
            ledger["claims"][0]["evidence"] = [{
                "kind": "decompiler_text", "detail": "The decompiler says so."
            }]
            with self.assertRaisesRegex(LedgerError, "requires a supported machine_rule"):
                verify_ledger(ledger, elf_path)

    def test_stale_instruction_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            elf = write_synthetic_ppc_elf(elf_path)
            ledger = synthetic_ledger(elf)
            ledger["claims"][0]["evidence"][0]["bytes_sha256"] = "0" * 64
            with self.assertRaisesRegex(LedgerError, "byte hash mismatch"):
                verify_ledger(ledger, elf_path)

    def test_mismatched_whole_elf_hash_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            elf = write_synthetic_ppc_elf(elf_path)
            ledger = synthetic_ledger(elf)
            ledger["source"]["elf_sha256"] = "0" * 64
            with self.assertRaisesRegex(LedgerError, "source ELF SHA-256"):
                verify_ledger(ledger, elf_path)

    def test_stale_callee_body_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            elf = write_synthetic_ppc_elf(elf_path)
            ledger = synthetic_ledger(elf)
            ledger["claims"][0]["verdict"] = "unresolved"
            ledger["claims"][0]["unresolved_reason"] = "Callee behavior needs review."
            ledger["claims"][0]["evidence"] = [{
                "kind": "callee_binary",
                "relation": "context_only",
                "address": "0x10000",
                "size_bytes": 4,
                "bytes_sha256": "0" * 64,
                "instruction_count": 1,
            }]
            with self.assertRaisesRegex(LedgerError, "callee byte hash mismatch"):
                verify_ledger(ledger, elf_path)

    def test_false_narrative_is_rejected_even_when_synthetic_machine_rule_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            elf_path = Path(directory) / "test.elf"
            code = synthetic_increment_code()
            elf = write_synthetic_ppc_elf(elf_path, code)
            ledger = synthetic_increment_ledger(elf, code)
            ledger["claims"][0]["statement"] = "The routine increments [r28+0x40]."
            with self.assertRaisesRegex(LedgerError, "statement does not match canonical"):
                verify_ledger(ledger, elf_path)


if __name__ == "__main__":
    unittest.main()
