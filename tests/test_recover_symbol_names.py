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


if __name__ == "__main__":
    unittest.main()
