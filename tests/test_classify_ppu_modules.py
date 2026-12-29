import unittest
from tools.classify_ppu_modules import classify_functions, classify_strings


class ClassifyPpuModulesTests(unittest.TestCase):
    def test_classify_strings_identifies_middleware_and_game(self) -> None:
        self.assertEqual(classify_strings(["hkRigidBody::update"])[:2], ("middleware", "Havok"))
        self.assertEqual(classify_strings(["GFxLoader failed"])[:2], ("middleware", "Scaleform"))
        self.assertEqual(classify_strings(["AK::SoundEngine::Init"])[:2], ("middleware", "Wwise"))
        self.assertEqual(
            classify_strings([r"e:\k2_m\madscience\project\kart2\dev\package\netcode\foo.cpp"])[:2],
            ("game", "UFG.Net"),
        )

    def test_classify_functions_propagates_callgraph_and_locality(self) -> None:
        ppu_funcs = [
            {"address": "0x00010000", "range_bytes": 16, "callees": [], "callers": []},
            {"address": "0x00010100", "range_bytes": 64, "callees": [], "callers": []},
            {"address": "0x00010200", "range_bytes": 32, "callees": [], "callers": []},
            {"address": "0x00010300", "range_bytes": 64, "callees": [], "callers": []},
            {"address": "0x00020000", "range_bytes": 48, "callees": ["0x00010100", "0x00010300"], "callers": []},
        ]
        hle_imports = {"0x00010000": "cellGcmSys"}
        strings_by_addr = {
            "0x00010100": ["hkWorld::stepDeltaTime"],
            "0x00010300": ["hkpCollisionDispatcher"],
        }
        res = classify_functions(ppu_funcs, hle_imports, strings_by_addr, locality_window_bytes=2048)
        by_addr = {f["address"]: f for f in res["functions"]}

        self.assertEqual(by_addr["0x00010000"]["module"], "HLE.cellGcmSys")
        self.assertEqual(by_addr["0x00010000"]["confidence"], "verified_hle")

        self.assertEqual(by_addr["0x00010100"]["module"], "Havok")
        self.assertEqual(by_addr["0x00010100"]["confidence"], "direct_string")

        # Bounded between two Havok functions within 2048 bytes -> inferred_locality
        self.assertEqual(by_addr["0x00010200"]["module"], "Havok")
        self.assertEqual(by_addr["0x00010200"]["confidence"], "inferred_locality")

        # Calls two Havok functions -> inferred_callgraph
        self.assertEqual(by_addr["0x00020000"]["module"], "Havok")
        self.assertEqual(by_addr["0x00020000"]["confidence"], "inferred_callgraph")

        summary = res["summary"]
        self.assertEqual(summary["total_ppu_functions"], 5)
        self.assertEqual(summary["bucket_function_counts"]["middleware"], 4)
        self.assertEqual(summary["bucket_function_counts"]["sdk"], 1)

    def test_rtti_vtable_seeding(self) -> None:
        ppu_funcs = [{"address": "0x00010500", "range_bytes": 32, "callees": [], "callers": []}]
        res = classify_functions(
            ppu_funcs,
            hle_imports={},
            strings_by_addr={},
            rtti_func_domains={"0x00010500": ("middleware", "Havok", "hkWorld")},
        )
        fn = res["functions"][0]
        self.assertEqual(fn["bucket"], "middleware")
        self.assertEqual(fn["module"], "Havok")
        self.assertEqual(fn["confidence"], "rtti_vtable")

    def test_non_rtti_vtable_cluster_propagation(self) -> None:
        ppu_funcs = [
            {"address": "0x00010600", "range_bytes": 16, "callees": [], "callers": []},
            {"address": "0x00020600", "range_bytes": 16, "callees": [], "callers": []},
            {"address": "0x00030600", "range_bytes": 16, "callees": [], "callers": []},
        ]
        res = classify_functions(
            ppu_funcs,
            hle_imports={},
            strings_by_addr={"0x00010600": ["GFxLoader"]},
            vtable_clusters=[["0x00010600", "0x00020600", "0x00030600"]],
        )
        by_addr = {f["address"]: f for f in res["functions"]}
        self.assertEqual(by_addr["0x00020600"]["module"], "Scaleform")
        self.assertEqual(by_addr["0x00020600"]["confidence"], "inferred_vtable_cluster")
        self.assertEqual(by_addr["0x00030600"]["module"], "Scaleform")

    def test_bridge_and_extra_bl_edges(self) -> None:
        ppu_funcs = [
            {"address": "0x00010700", "range_bytes": 16, "callees": [], "callers": []},
            {"address": "0x00020700", "range_bytes": 16, "callees": [], "callers": []},
            {"address": "0x00030700", "range_bytes": 16, "callees": [], "callers": []},
        ]
        res = classify_functions(
            ppu_funcs,
            hle_imports={},
            strings_by_addr={
                "0x00010700": ["GFxLoader"],
                "0x00020700": ["AK::SoundEngine::Init"],
            },
            extra_bl_callees={"0x00030700": ["0x00010700", "0x00020700"]},
        )
        by_addr = {f["address"]: f for f in res["functions"]}
        self.assertEqual(by_addr["0x00030700"]["bucket"], "game")
        self.assertEqual(by_addr["0x00030700"]["module"], "UFG.Core")
        self.assertEqual(by_addr["0x00030700"]["confidence"], "inferred_callgraph_bridge")

    def test_compiler_helper_fallback(self) -> None:
        ppu_funcs = [{"address": "0x00040000", "range_bytes": 16, "callees": [], "callers": []}]
        res = classify_functions(
            ppu_funcs,
            hle_imports={},
            strings_by_addr={},
            compiler_helpers={"0x00040000"},
        )
        fn = res["functions"][0]
        self.assertEqual(fn["bucket"], "crt")
        self.assertEqual(fn["module"], "CRT.Stdlib")
        self.assertEqual(fn["confidence"], "compiler_helper")

    def test_complete_fallback_reaches_zero_unknown(self) -> None:
        ppu_funcs = [
            {"address": "0x00010000", "range_bytes": 16, "ghidra_analyzed": True, "callees": [], "callers": []},
            {"address": "0x00050000", "range_bytes": 0, "ghidra_analyzed": False, "callees": [], "callers": []},
        ]
        res = classify_functions(ppu_funcs, hle_imports={}, strings_by_addr={}, complete_fallback=True)
        self.assertNotIn("unknown", res["summary"]["bucket_function_counts"])
        by_addr = {f["address"]: f for f in res["functions"]}
        self.assertEqual(by_addr["0x00010000"]["confidence"], "linker_icf_leaf")
        self.assertEqual(by_addr["0x00050000"]["confidence"], "generated_only_unlinked")


if __name__ == "__main__":
    unittest.main()
