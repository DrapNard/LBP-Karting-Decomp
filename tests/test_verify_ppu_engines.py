import importlib.util
import json
import struct
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_ppu_engines", ROOT / "tools/verify_ppu_engines.py"
)
verify_ppu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_ppu)


class VerifyPpuEngineParserTests(unittest.TestCase):
    def test_parse_radare2_and_rizin_json_with_leading_warning(self):
        rows = [
            {"addr": 0x1000, "size": 4, "bytes": "48000005", "type": "call", "jump": 0x1004},
            {"addr": 0x1004, "size": 4, "bytes": "4e800020", "type": "ret"},
        ]
        parsed = verify_ppu.parse_disassembly_json("warning before output\n" + json.dumps(rows))
        self.assertEqual(len(parsed), 2)
        self.assertEqual(verify_ppu.instruction_address(parsed[0]), 0x1000)
        self.assertEqual(verify_ppu.direct_call_targets(parsed), [0x1004])

        rz_rows = [{"offset": "0x2000", "size": 4, "bytes": "60000000", "type": "mov"}]
        parsed_rz = verify_ppu.parse_disassembly_json(json.dumps(rz_rows))
        self.assertEqual(verify_ppu.instruction_address(parsed_rz[0]), 0x2000)

    def test_rejects_missing_or_malformed_json(self):
        with self.assertRaises(ValueError):
            verify_ppu.parse_disassembly_json("analysis failed")
        with self.assertRaises(json.JSONDecodeError):
            verify_ppu.parse_disassembly_json("prefix [not-json]")

    def test_exact_address_selection_reports_registry_misses(self):
        inventory = {
            "functions": [
                {"addr": "0x1000", "size_bytes": 8, "instruction_count": 2},
                {"addr": "0x2000", "size_bytes": 4, "instruction_count": 1},
            ]
        }
        registry = {"symbols": [
            {"address": "0x1000", "name": "exact"},
            {"address": "0x1001", "name": "interior is not a function start"},
        ]}
        selected, missing = verify_ppu.select_ranges(inventory, registry)
        self.assertEqual([row["addr"] for row in selected], ["0x1000"])
        self.assertEqual(missing, ["0x00001001"])

    def test_parses_elf64_program_header_and_maps_file_range(self):
        # Minimal ELF64 BE fixture with one PT_LOAD: VA 0x1000 -> file offset 0x80.
        data = bytearray(0x100)
        data[:6] = b"\x7fELF\x02\x02"
        struct.pack_into(">Q", data, 0x20, 64)  # e_phoff
        struct.pack_into(">HH", data, 0x36, 56, 1)  # e_phentsize, e_phnum
        struct.pack_into(">IIQQQQQQ", data, 64,
                         1, 5, 0x80, 0x1000, 0, 0x40, 0x40, 0x1000)
        segments = verify_ppu.parse_elf64_load_segments(bytes(data))
        self.assertEqual(len(segments), 1)
        self.assertEqual(verify_ppu.map_virtual_range(segments, 0x1010, 0x10), 0x90)
        self.assertIsNone(verify_ppu.map_virtual_range(segments, 0x1030, 0x20))

    @patch.object(verify_ppu.shutil, "which", return_value="/usr/bin/r2")
    @patch.object(verify_ppu.subprocess, "run")
    def test_command_fixture_checks_byte_coverage(self, run, _which):
        rows = [
            {"addr": 0x1000, "size": 4, "bytes": "60000000", "type": "nop"},
            {"addr": 0x1004, "size": 4, "bytes": "4e800020", "type": "ret"},
        ]
        run.return_value = SimpleNamespace(
            stdout=json.dumps(rows), stderr="", returncode=0
        )
        result = verify_ppu._run_json_disassembly("r2", Path("fixture.elf"), 0x1000, 8)
        self.assertTrue(result["available"])
        self.assertTrue(result["addresses_contiguous"])
        self.assertEqual(result["covered_bytes"], 8)
        self.assertEqual(result["direct_call_targets"], [])
        command = run.call_args.args[0]
        self.assertIn("pDj 8 @ 0x1000", command)

    @patch.object(verify_ppu.shutil, "which", return_value="/usr/bin/r2")
    @patch.object(verify_ppu.subprocess, "run")
    def test_pdc_fixture_uses_analysis_and_relocation_flag(self, run, _which):
        run.return_value = SimpleNamespace(
            stdout="void f() {\n loc_0x10: // orphan\n}\n",
            stderr="", returncode=0
        )
        result = verify_ppu._run_pdc("r2", Path("fixture.elf"), 0x10)
        self.assertTrue(result["contains_orphan_label"])
        self.assertFalse(result["relocation_warning"])
        command = run.call_args.args[0]
        self.assertIn("bin.relocs.apply=true", command)
        self.assertIn("af @ 0x10; pdc @ 0x10", command)


if __name__ == "__main__":
    unittest.main()
