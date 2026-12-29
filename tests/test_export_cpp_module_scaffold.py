import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools.export_cpp_module_scaffold import build_scaffold, havok_subsystem_for_class, topo_sort_classes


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

    def test_build_class_split_scaffold_and_syntax_check(self) -> None:
        classification = {
            "functions": [
                {
                    "address": "0x00010000",
                    "range_bytes": 32,
                    "bucket": "game",
                    "module": "UFG.Kart2",
                    "confidence": "direct_string",
                    "evidence": ["madscience\\kart2"],
                },
                {
                    "address": "0x00020000",
                    "range_bytes": 16,
                    "bucket": "sdk",
                    "module": "HLE.cellGcmSys",
                    "confidence": "verified_hle",
                    "evidence": ["ELF import stub"],
                },
                {
                    "address": "0x00040000",
                    "range_bytes": 48,
                    "bucket": "middleware",
                    "module": "Havok",
                    "confidence": "rtti_vtable",
                    "evidence": ["vtable_slot:hkpDerived"],
                },
            ]
        }
        rtti_data = {
            "classes": [
                {"name": "hkpDerived", "base_name": "hkBase", "domain": "middleware:Havok", "fields": [{"offset": "0x10", "type": "f32", "size": 4}]},
                {"name": "hkBase", "base_name": None, "domain": "middleware:Havok"},
            ],
            "vtables": [
                {
                    "offset_to_top": 0,
                    "class_name": "hkpDerived",
                    "slots": [{"slot_index": 0, "func_va": "0x00040000"}],
                }
            ],
        }
        res = build_scaffold(
            classification,
            rtti_data,
            inventory={"ppu_functions": [], "spu_programs": [{"kind": "raw_job", "label": "job_e", "fingerprint": "AABBCC", "size_bytes": 3472}]},
        )
        self.assertIn("include/game/kart2/UFG_Kart2.hpp", res["files"])
        self.assertIn("src/game/kart2/UFG_Kart2.cpp", res["files"])
        self.assertIn("include/sdk/HLE_Imports.hpp", res["files"])
        self.assertIn("include/middleware/havok/core/hkBase.hpp", res["files"])
        self.assertIn("include/middleware/havok/physics/hkpDerived.hpp", res["files"])
        self.assertIn("lbpk::f32 field_10{};", res["files"]["include/middleware/havok/physics/hkpDerived.hpp"])
        self.assertIn("src/middleware/havok/physics/hkpDerived.cpp", res["files"])
        self.assertIn("src/spu/raw_jobs/job_e.cpp", res["files"])
        self.assertEqual(res["summary"]["total_classes_emitted"], 2)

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
                    [gxx, "-std=c++17", "-fsyntax-only", f"-I{root / 'include'}", *cpps],
                    check=True,
                )


if __name__ == "__main__":
    unittest.main()
