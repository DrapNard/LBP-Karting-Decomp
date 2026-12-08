import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))

import audit_spu_literal_data as audit  # noqa: E402
from inventory_spu import fnv1a64  # noqa: E402


def encode_lqr(pc: int, target: int, register: int = 3) -> int:
    """Encode a small PC-relative SPU LQR using its signed I16 word offset."""
    offset = target - pc
    if offset % 4:
        raise ValueError("SPU LQR displacement must be word-scaled")
    immediate = offset // 4
    if not -(1 << 15) <= immediate < (1 << 15):
        raise ValueError("SPU LQR displacement is outside signed I16")
    return (audit.LQR_OPCODE9 << 23) | ((immediate & 0xFFFF) << 7) | register


def encode_br(pc: int, target: int) -> int:
    offset = target - pc
    if offset % 4:
        raise ValueError("SPU branch displacement must be word-scaled")
    immediate = offset // 4
    return (0x064 << 23) | ((immediate & 0xFFFF) << 7)


class SpuLiteralDataAuditTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.raw = self.root / "raw.bin"
        self.export = self.root / "ghidra.json"
        self.ranges = self.root / "ranges.tsv"
        data = bytearray(0x100)
        data[0x40:0x44] = encode_lqr(0x40, 0x20).to_bytes(4, "big")
        self.raw.write_bytes(data)
        self.record = {
            "fingerprint": fnv1a64(bytes(data)).upper(),
            "image_id": 7,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        self.function_ranges = [["0x00000040", "0x00000043"]]
        self.instructions = [{
            "address": "0x00000040",
            "bytes": data[0x40:0x44].hex(),
            "text": "lqr r3,0x00000020",
        }]
        self._write_evidence()

    def tearDown(self):
        self.temporary.cleanup()

    def _write_evidence(self):
        data = self.raw.read_bytes()
        export = {
            "schema": "lbpk.ghidra-spu-structure.v1",
            "fingerprint": self.record["fingerprint"],
            "source_sha256": hashlib.sha256(data).hexdigest(),
            "functions": [{"entry": "0x00000040", "ranges": self.function_ranges}],
            "instructions": self.instructions,
        }
        self.export.write_text(json.dumps(export), encoding="utf-8")
        rows = ["entry\tentry_exec\trange_min\trange_max\tfunction_name"]
        for index, (start, end_inclusive) in enumerate(self.function_ranges):
            rows.append(f"{int(start, 0):08x}\t1\t{int(start, 0):08x}\t{int(end_inclusive, 0):08x}\tf{index}")
        self.ranges.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def _run(self):
        return audit.analyze_image(
            self.record, self.raw, self.export, self.ranges,
            hashlib.sha256(self.ranges.read_bytes()).hexdigest(),
        )

    def test_signed_relative_offset_decodes_before_quadword_alignment(self):
        raw = encode_lqr(0x40, 0x20)
        self.assertEqual(audit.decode_lqr_target(raw, 0x40), 0x20)
        data = bytearray(0x100)
        data[0x40:0x44] = raw.to_bytes(4, "big")
        self.assertEqual(audit.disassemble_spu(data[0x40:0x44], 0x40)[0].mnemonic, "lqr")

    def test_target_is_aligned_to_sixteen_bytes(self):
        raw = encode_lqr(0x44, 0x40)
        self.assertEqual(audit.decode_lqr_target(raw, 0x44), 0x40)
        self.assertEqual(audit.decode_lqr_target(raw, 0x44) % 16, 0)

    def test_counts_only_in_bounds_unowned_literal_window(self):
        report = self._run()
        self.assertEqual(report["lqr_instruction_references"], 1)
        self.assertEqual(report["unique_literal_quadwords"], 1)
        self.assertEqual(report["literal_read_window_bytes"], 16)
        self.assertEqual(report["literal_data_read_bytes_outside_saved_code_evidence"], 16)
        self.assertEqual(report["saved_body_overlap_bytes"], 0)
        self.assertEqual(report["saved_ghidra_instruction_overlap_bytes"], 0)
        self.assertTrue(report["literal_windows"][0][
            "counted_as_literal_read_bytes_outside_saved_code_evidence"])

    def test_out_of_bounds_window_is_not_counted(self):
        data = bytearray(self.raw.read_bytes())
        data[0x40:0x44] = encode_lqr(0x40, 0x100).to_bytes(4, "big")
        self.raw.write_bytes(data)
        self.record.update({
            "fingerprint": fnv1a64(bytes(data)).upper(),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
        self.instructions[0]["bytes"] = data[0x40:0x44].hex()
        self.instructions[0]["text"] = "lqr r3,0x00000100"
        self._write_evidence()
        report = self._run()
        self.assertEqual(report["literal_read_window_bytes"], 16)
        self.assertEqual(report["literal_data_read_bytes_outside_saved_code_evidence"], 0)
        self.assertIn("target_window_outside_raw_blob", report["literal_windows"][0]["rejection_reasons"])

    def test_hash_mismatch_fails_closed(self):
        export = json.loads(self.export.read_text(encoding="utf-8"))
        export["source_sha256"] = "0" * 64
        self.export.write_text(json.dumps(export), encoding="utf-8")
        with self.assertRaisesRegex(audit.AuditError, "stale or mismatched"):
            self._run()

    def test_body_or_instruction_overlap_is_not_counted(self):
        self.function_ranges = [["0x00000020", "0x0000002f"], ["0x00000040", "0x00000043"]]
        self._write_evidence()
        body_report = self._run()
        self.assertEqual(body_report["literal_data_read_bytes_outside_saved_code_evidence"], 0)
        self.assertIn("overlaps_saved_function_body", body_report["literal_windows"][0]["rejection_reasons"])

        self.function_ranges = [["0x00000040", "0x00000043"]]
        self.instructions.append({
            "address": "0x00000020", "bytes": "00000000", "text": "nop"
        })
        self._write_evidence()
        instruction_report = self._run()
        self.assertEqual(instruction_report["literal_data_read_bytes_outside_saved_code_evidence"], 0)
        self.assertIn("overlaps_saved_ghidra_instruction",
                      instruction_report["literal_windows"][0]["rejection_reasons"])

    def test_direct_branch_target_overlap_is_reported_separately_and_excluded(self):
        data = bytearray(self.raw.read_bytes())
        data[0x60:0x64] = encode_br(0x60, 0x24).to_bytes(4, "big")
        self.raw.write_bytes(data)
        self.record.update({
            "fingerprint": fnv1a64(bytes(data)).upper(),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
        self.function_ranges = [["0x00000040", "0x00000043"], ["0x00000060", "0x00000063"]]
        self.instructions = [
            {"address": "0x00000040", "bytes": data[0x40:0x44].hex(), "text": "lqr r3,0x00000020"},
            {"address": "0x00000060", "bytes": data[0x60:0x64].hex(), "text": "br 0x00000024"},
        ]
        self._write_evidence()
        report = self._run()
        self.assertEqual(report["direct_branch_target_overlap_bytes"], 4)
        self.assertEqual(report["direct_branch_target_overlap_addresses"], ["0x0024"])
        self.assertEqual(report["literal_data_read_bytes_outside_saved_code_evidence"], 0)
        self.assertIn("overlaps_resolved_direct_branch_target",
                      report["literal_windows"][0]["rejection_reasons"])


if __name__ == "__main__":
    unittest.main()
