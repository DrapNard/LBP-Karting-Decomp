import unittest

from tools.audit_ppu_cell_vmx_reachability import (
    branch_info,
    contains,
    contains_range,
)
from ps3recomp.tools.ppu_disasm import decode


class CellVmxReachabilityTests(unittest.TestCase):
    def test_ppc_direct_branch_and_call_targets(self):
        # b +8 at 0x1000 and bl +8 at 0x1000.
        self.assertEqual(branch_info(0x48000008, 0x1000), ("branch", [0x1008], None))
        self.assertEqual(branch_info(0x48000009, 0x1000), ("call", [0x1004], 0x1008))

    def test_conditional_branch_keeps_both_paths(self):
        # bc with BO=12, BD=+8, no link.
        word = (16 << 26) | (12 << 21) | (2 << 2)
        self.assertEqual(branch_info(word, 0x2000), ("conditional_branch", [0x2008, 0x2004], None))

    def test_indirect_return_and_indirect_call(self):
        self.assertEqual(branch_info(0x4E800020, 0x3000), ("indirect_exit", [], None))
        self.assertEqual(branch_info(0x4E800021, 0x3000), ("indirect_call", [0x3004], None))

    def test_interval_helpers_use_half_open_boundaries(self):
        intervals = [(0x1000, 0x1010), (0x1020, 0x1030)]
        self.assertTrue(contains(intervals, 0x100F))
        self.assertFalse(contains(intervals, 0x1010))
        self.assertTrue(contains_range(intervals, 0x1004, 0x100C))
        self.assertFalse(contains_range(intervals, 0x1004, 0x1011))

    def test_cell_only_lvx_opcode_is_decoded_by_project_decoder(self):
        # IBM Cell VMX LVLX v31,r6,r5 (XO=519), at the known Ghidra decode gap.
        self.assertEqual(decode(0x7FE62C0E, 0x167170).mnemonic, "lvlx")


if __name__ == "__main__":
    unittest.main()
