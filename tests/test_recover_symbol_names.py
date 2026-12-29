import unittest
from tools.recover_symbol_names import infer_name_from_strings, recover_symbols


class RecoverSymbolNamesTests(unittest.TestCase):
    def test_infer_name_from_cpp_and_class_method_strings(self) -> None:
        name, unit, _ev = infer_name_from_strings(
            "0x00A5DF74",
            [r"e:\k2_m\madscience\project\kart2\dev\RenderQueuePlat.cpp(824) : "],
        )
        self.assertEqual(name, "RenderQueuePlat_L824_00a5df74")
        self.assertEqual(unit, "RenderQueuePlat")

        name2, unit2, _ev2 = infer_name_from_strings("0x00123456", ["hkWorld::stepDeltaTime failed"])
        self.assertEqual(name2, "hkWorld__stepDeltaTime_00123456")
        self.assertEqual(unit2, "hkWorld")

    def test_recover_symbols_hle_wrappers_and_unit_locality(self) -> None:
        ppu_funcs = [
            {"address": "0x00010000", "callees": []},
            {"address": "0x00010020", "callees": []},
            {"address": "0x00010040", "callees": []},
            {"address": "0x00020000", "callees": []},
            {"address": "0x00020100", "callees": ["0x00020000"]},
        ]
        clf = {
            "functions": [
                {"address": "0x00010000", "bucket": "game", "module": "UFG.Render"},
                {"address": "0x00010020", "bucket": "game", "module": "UFG.Render"},
                {"address": "0x00010040", "bucket": "game", "module": "UFG.Render"},
                {"address": "0x00020000", "bucket": "sdk", "module": "HLE.cellGcmSys"},
                {"address": "0x00020100", "bucket": "game", "module": "UFG.Render"},
            ]
        }
        res = recover_symbols(
            ppu_funcs,
            clf,
            hle_imports={"0x00020000": "cellGcmSetFlip"},
            registry_symbols={},
            strings_by_addr={
                "0x00010000": ["RenderQueuePlat.cpp(10)"],
                "0x00010040": ["RenderQueuePlat.cpp(50)"],
            },
        )
        by_addr = {s["address"]: s for s in res["symbols"]}
        self.assertEqual(by_addr["0x00020000"]["name"], "cellGcmSetFlip")
        self.assertEqual(by_addr["0x00020100"]["name"], "wrap_cellGcmSetFlip_00020100")
        self.assertEqual(by_addr["0x00010020"]["source_unit"], "RenderQueuePlat")
        self.assertEqual(by_addr["0x00010020"]["kind"], "unit_locality")

    def test_dispatch_leaf_and_middleware_wrapper_naming(self) -> None:
        ppu_funcs = [
            {"address": "0x00030000", "callees": []},
            {"address": "0x00030010", "callees": ["0x00030000"]},
            {"address": "0x00030020", "callees": ["0x00030000", "0x00030030"]},
            {"address": "0x00030030", "callees": []},
        ]
        clf = {
            "functions": [
                {"address": "0x00030000", "bucket": "middleware", "module": "Havok"},
                {"address": "0x00030010", "bucket": "game", "module": "UFG.Kart"},
                {"address": "0x00030020", "bucket": "game", "module": "UFG.Kart"},
                {"address": "0x00030030", "bucket": "middleware", "module": "Havok"},
            ]
        }
        res = recover_symbols(
            ppu_funcs,
            clf,
            hle_imports={},
            registry_symbols={},
            strings_by_addr={},
            dispatch_symbols={"0x00030000": "tbl_parseInt_00030000"},
            leaf_symbols={"0x00030030": ("get_field_10_00030030", "lwz r3, 0x10(r3); blr")},
        )
        by_addr = {s["address"]: s for s in res["symbols"]}
        self.assertEqual(by_addr["0x00030000"]["kind"], "dispatch_table")
        self.assertEqual(by_addr["0x00030030"]["kind"], "trivial_leaf")
        self.assertEqual(by_addr["0x00030010"]["kind"], "callee_helper")
        self.assertEqual(by_addr["0x00030020"]["kind"], "middleware_wrapper")
        self.assertTrue(by_addr["0x00030020"]["name"].startswith("Physics_bridge_"))


if __name__ == "__main__":
    unittest.main()
