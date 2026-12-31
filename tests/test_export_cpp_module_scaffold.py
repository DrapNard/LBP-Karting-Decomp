import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools.export_cpp_module_scaffold import (
    build_scaffold,
    havok_subsystem_for_class,
    is_direct_cpp20_body_safe,
    parse_clean_ghidra_signature,
    rewrite_ghidra_cpp20_exprs,
    rewrite_ghidra_mem_derefs,
    synthesize_struct_for_body,
    topo_sort_classes,
)


class ExportCppModuleScaffoldTests(unittest.TestCase):
    def test_topo_sort_places_base_before_derived(self) -> None:
        classes = [
            {"name": "Derived", "base_name": "Base"},
            {"name": "Base", "base_name": None},
        ]
        ordered = [c["name"] for c in topo_sort_classes(classes)]
        self.assertEqual(ordered, ["Base", "Derived"])

    def test_havok_subsystem_routing(self) -> None:
        self.assertEqual(havok_subsystem_for_class("hkpRigidBody"), "physics")
        self.assertEqual(havok_subsystem_for_class("hkaSkeleton"), "animation")
        self.assertEqual(havok_subsystem_for_class("hkaiNavMesh"), "ai")
        self.assertEqual(havok_subsystem_for_class("hkReferencedObject"), "core")

    def test_build_sharded_scaffold_nested_rtti_and_syntax_check(self) -> None:
        classification = {
            "functions": [
                {"address": "0x00010000", "range_bytes": 32, "bucket": "game", "module": "UFG.Core", "confidence": "direct_string", "evidence": ["madscience"]},
                {"address": "0x00010020", "range_bytes": 32, "bucket": "game", "module": "UFG.Core", "confidence": "direct_string", "evidence": ["madscience"]},
                {"address": "0x00010040", "range_bytes": 32, "bucket": "game", "module": "UFG.Core", "confidence": "direct_string", "evidence": ["madscience"]},
                {"address": "0x00020000", "range_bytes": 16, "bucket": "sdk", "module": "HLE.cellGcmSys", "confidence": "verified_hle", "evidence": ["ELF import stub"]},
                {"address": "0x00030000", "range_bytes": 0, "bucket": "game", "module": "UFG.GeneratedEntry", "confidence": "generated_only_unlinked", "evidence": ["unlinked"]},
                {"address": "0x00040000", "range_bytes": 48, "bucket": "middleware", "module": "Havok", "confidence": "rtti_vtable", "evidence": ["vtable_slot:hkpDerived"]},
            ]
        }
        rtti_data = {
            "classes": [
                {"name": "hkpDerived", "base_name": "hkBase", "domain": "middleware:Havok", "fields": [{"offset": "0x10", "type": "f32", "size": 4}], "constructors": ["0x00041000"]},
                {"name": "hkBase", "base_name": None, "domain": "middleware:Havok"},
                {"name": "Outer::Inner", "base_name": "hkBase", "domain": "middleware:Havok"},
            ],
            "vtables": [
                {"offset_to_top": 0, "class_name": "hkpDerived", "slots": [{"slot_index": 0, "func_va": "0x00040000"}]},
                {"offset_to_top": 0, "class_name": "Outer::Inner", "slots": [{"slot_index": 0, "func_va": "0x00042000"}]},
            ],
        }
        res = build_scaffold(
            classification,
            rtti_data,
            inventory={"ppu_functions": [], "spu_programs": [{"kind": "raw_job", "label": "job_e", "fingerprint": "AABBCC", "size_bytes": 3472}]},
            recovered_symbols={"0x00020000": {"address": "0x00020000", "name": "cellGcmSetFlip", "source_unit": "RenderQueuePlat"}},
            max_funcs_per_file=2,
        )
        # Sharding: 3 functions with max_funcs_per_file=2 -> _001 and _002
        self.assertTrue(any(k.startswith("src/game/core/UFG_Core") and k.endswith("_001.cpp") for k in res["files"]))
        self.assertTrue(any(k.startswith("src/game/core/UFG_Core") and k.endswith("_002.cpp") for k in res["files"]))
        # Header-only hkBase (no slots/ctors -> no empty .cpp)
        self.assertIn("include/middleware/havok/core/hkBase.hpp", res["files"])
        self.assertNotIn("src/middleware/havok/core/hkBase.cpp", res["files"])
        # Nested RTTI class emitted
        self.assertIn("include/middleware/havok/core/Outer_Inner.hpp", res["files"])
        self.assertIn("src/middleware/havok/core/Outer_Inner.cpp", res["files"])
        # Constructor + field emitted
        self.assertIn("void ctor_00041000();", res["files"]["include/middleware/havok/physics/hkpDerived.hpp"])
        self.assertIn("float field_10{};", res["files"]["include/middleware/havok/physics/hkpDerived.hpp"])
        # Natural source_unit split & recovered symbol name + SYMBOLS_INDEX.md
        self.assertIn("src/sdk/RenderQueuePlat.cpp", res["files"])
        self.assertIn("void cellGcmSetFlip();", res["files"]["include/sdk/RenderQueuePlat.hpp"])
        self.assertIn("cellGcmSetFlip", res["files"]["SYMBOLS_INDEX.md"])
        # Shared SPU header & fallback isolation
        self.assertIn("include/spu/spu_task.hpp", res["files"])
        self.assertIn("src/spu/raw_jobs/job_e.cpp", res["files"])
        self.assertIn("src/fallback/generated_entries/UFG_GeneratedEntry.cpp", res["files"])
        self.assertEqual(res["summary"]["total_classes_emitted"], 3)
        self.assertEqual(res["summary"]["header_only_classes"], 1)

        gxx = shutil.which("g++")
        if gxx:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel, content in res["files"].items():
                    p = root / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(content, encoding="utf-8")
                cpps = [str(root / rel) for rel in res["files"] if rel.endswith(".cpp")]
                subprocess.run(
                    [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-Wsuggest-override", "-fsyntax-only", f"-I{root / 'include'}", *cpps],
                    check=True,
                )

    def test_direct_cpp20_body_promotion_and_safety_filters(self) -> None:
        self.assertEqual(
            parse_clean_ghidra_signature("int foo(lbpk::u32 arg0, char *arg1)"),
            ("int", "[[maybe_unused]] std::uint32_t arg0, [[maybe_unused]] char * arg1"),
        )
        self.assertEqual(parse_clean_ghidra_signature("char * get_name(void)"), ("const char *", ""))
        self.assertEqual(
            rewrite_ghidra_mem_derefs("*(int *)(*(int *)(arg0 + 4) + 8) = 1;"),
            "lbpk::mem_at<int>(lbpk::mem_at<int>(arg0 + 4) + 8) = 1;",
        )
        synth = synthesize_struct_for_body(
            "0x00066CFC",
            "[[maybe_unused]] int self",
            "return lbpk::mem_at<int>(self + 0x10) - lbpk::mem_at<int>(self + 0x14);",
        )
        self.assertIsNotNone(synth)
        assert synth is not None
        self.assertEqual(synth[0], "[[maybe_unused]] AutoObj_00066cfc *self")
        self.assertEqual(synth[1], "return self->field_10 - self->field_14;")
        self.assertEqual(synth[2], [(0x10, "int", "field_10"), (0x14, "int", "field_14")])
        self.assertEqual(
            rewrite_ghidra_cpp20_exprs("return (double)SQRT(f_1);"),
            "return static_cast<double>(std::sqrt(f_1));",
        )
        self.assertEqual(
            rewrite_ghidra_cpp20_exprs("return lbpk::zext48(u_1);"),
            "return static_cast<std::uint64_t>(u_1);",
        )
        self.assertEqual(
            rewrite_ghidra_cpp20_exprs("return CONCAT11(hi, lo);"),
            "return static_cast<std::uint16_t>(((static_cast<std::uint16_t>(hi) & 0xffU) << 8) | (static_cast<std::uint16_t>(lo) & 0xffU));",
        )
        synth_arr = synthesize_struct_for_body(
            "0x0001D4E8",
            "[[maybe_unused]] std::uint32_t *arg0",
            "*arg0 = 5;\narg0[1] = 0;",
        )
        self.assertIsNotNone(synth_arr)
        assert synth_arr is not None
        self.assertEqual(synth_arr[0], "[[maybe_unused]] AutoObj_0001d4e8 *arg0")
        self.assertEqual(synth_arr[1], "arg0->field_0 = 5;\narg0->field_4 = 0;")
        synth_vec3 = synthesize_struct_for_body(
            "0x0001D4EC",
            "[[maybe_unused]] float *arg0",
            "return *arg0 + arg0[1] + arg0[2];",
        )
        self.assertIsNotNone(synth_vec3)
        assert synth_vec3 is not None
        self.assertEqual(synth_vec3[0], "[[maybe_unused]] lbpk::Vec3 *arg0")
        self.assertEqual(synth_vec3[1], "return arg0->x + arg0->y + arg0->z;")
        self.assertEqual(synth_vec3[2], [])
        self.assertTrue(is_direct_cpp20_body_safe("int", "return arg0 + 1;", "[[maybe_unused]] int arg0"))
        self.assertTrue(is_direct_cpp20_body_safe("float", "return SQRT(arg0);", "[[maybe_unused]] float arg0"))
        self.assertTrue(is_direct_cpp20_body_safe("float", "return ROUND(arg0);", "[[maybe_unused]] float arg0"))
        self.assertFalse(is_direct_cpp20_body_safe("int", "trapWord(0x1f); return 0;", ""))
        self.assertFalse(is_direct_cpp20_body_safe("int", "return in_r13;", ""))
        self.assertFalse(is_direct_cpp20_body_safe("void", "arg0[3] = arg0 + 3;", "[[maybe_unused]] std::uint32_t *arg0"))
        self.assertFalse(is_direct_cpp20_body_safe("int", "return (int)arg0;", "[[maybe_unused]] char *arg0"))

        classification = {
            "functions": [
                {"address": "0x00010000", "range_bytes": 16, "bucket": "game", "module": "UFG.Core", "confidence": "direct_string", "evidence": ["test"]},
                {"address": "0x00010020", "range_bytes": 16, "bucket": "game", "module": "UFG.Core", "confidence": "direct_string", "evidence": ["test"]},
            ]
        }
        decompiled = {
            "0x00010000": {
                "normalized_signature": "int add_one(int arg0)",
                "body": "return arg0 + 1;",
            },
            "0x00010020": {
                "normalized_signature": "int bad_trap(void)",
                "body": "trapWord(0x1f); return 0;",
            },
        }
        res = build_scaffold(
            classification,
            {"classes": [], "vtables": []},
            decompiled_by_addr=decompiled,
        )
        self.assertEqual(res["summary"]["active_cpp20_bodies"], 1)
        hdr = res["files"]["include/game/core/UFG_Core.hpp"]
        src = res["files"]["src/game/core/UFG_Core.cpp"]
        self.assertIn("int fn_00010000([[maybe_unused]] int arg0);", hdr)
        self.assertIn("int fn_00010000(int arg0) {\n    return arg0 + 1;\n}", src)
        self.assertNotIn("trapWord(0x1f)", src.split("#if defined(LBPK_ENABLE_GHIDRA_DRAFT)")[0])
        self.assertIn("#if defined(LBPK_ENABLE_GHIDRA_DRAFT)", src)


if __name__ == "__main__":
    unittest.main()
