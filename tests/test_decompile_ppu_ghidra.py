import unittest
from tools.decompile_ppu_ghidra import normalize_ghidra_c_code, select_module_addresses


class DecompilePpuGhidraTests(unittest.TestCase):
    def test_normalize_ghidra_c_code(self) -> None:
        raw = "undefined4 FUN_00a5df74(uint param_1, ulonglong param_2) { int *p = (int *)0x0; return 0; }"
        out = normalize_ghidra_c_code(raw, {"0x00a5df74": "rsx_queue_push"})
        self.assertIn("lbpk::u32 rsx_queue_push", out)
        self.assertIn("lbpk::u32 param_1", out)
        self.assertIn("lbpk::u64 param_2", out)
        self.assertIn("nullptr", out)

    def test_select_module_addresses_skips_subblocks(self) -> None:
        clf = {
            "functions": [
                {"address": "0x00010000", "module": "RSX.Callback", "is_subblock": False},
                {"address": "0x00010010", "module": "RSX.Callback", "is_subblock": True},
                {"address": "0x00020000", "module": "UFG.Kart", "is_subblock": False},
            ]
        }
        self.assertEqual(select_module_addresses(clf, "RSX.Callback"), ["0x00010000"])


if __name__ == "__main__":
    unittest.main()
