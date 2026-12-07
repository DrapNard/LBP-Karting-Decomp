from __future__ import annotations

import sys
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/ghidra"))
import build_cell_vmx_sleigh as builder
import probe_cell_vmx as probe
import reanalyze_cell_vmx as reanalysis


class GhidraCellVmxToolTests(unittest.TestCase):
    def test_overlay_spec_adds_the_eight_cell_only_opcodes(self):
        source = (ROOT / "tools/ghidra/cell_vmx.sinc").read_text()
        mnemonics = re.findall(r"^:(\w+)\s", source, flags=re.MULTILINE)
        self.assertEqual(set(mnemonics), {
            "lvlx", "lvrx", "lvlxl", "lvrxl", "stvlx", "stvrx", "stvlxl", "stvrxl",
        })
        self.assertTrue(all("unimpl" in line for line in source.splitlines() if line.startswith(":")))

    def test_probe_parser_handles_ghidra_log_suffix(self):
        line = ('INFO CellVmxProbe.java> CELL_VMX_PROBE '
                '{"start":"00167110","end_inclusive":"001680a7",'
                '"disassemble_command_applied":true,"decoded_instructions":998,'
                '"decoded_bytes":3992,"unfilled_word_bytes":0,"cell_vmx_opcode_counts":{"lvlx":20}} '
                '(GhidraScript)')
        parsed = probe.parse_probe_output(line)
        self.assertEqual(parsed["decoded_instructions"], 998)
        self.assertEqual(parsed["cell_vmx_opcode_counts"]["lvlx"], 20)
        with self.assertRaisesRegex(ValueError, "did not emit"):
            probe.parse_probe_output("no marker")

    def test_private_output_guards(self):
        with self.assertRaisesRegex(ValueError, "under ROOT/build/private"):
            reanalysis.validate_output(ROOT / "reports")
        self.assertTrue((ROOT / "tools/ghidra/ppc_64_be_cell.slaspec").is_file())
        self.assertTrue((ROOT / "tools/ghidra/DisassembleCellVmxProbe.java").is_file())


if __name__ == "__main__":
    unittest.main()
