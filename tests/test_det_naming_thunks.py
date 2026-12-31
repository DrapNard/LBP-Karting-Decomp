import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.deterministic_passes.naming_and_thunks import (
    apply_pass,
    infer_function_name_from_body,
    rename_ghidra_locals_contextually,
    synthesize_leaf_or_thunk_cpp20,
)


class InferFunctionNameTests(unittest.TestCase):
    def test_infers_class_method_from_log_string(self) -> None:
        body = """
        if (ptr == nullptr) {
            UFG_LOG("CGame::Update: null state");
            return;
        }
        """
        self.assertEqual(infer_function_name_from_body(body, "fn_00201828"), "CGame_Update")

    def test_infers_context_identifier_from_error_message(self) -> None:
        body = 'assert(ok && "Invalid state in FooBar");'
        self.assertEqual(infer_function_name_from_body(body, "fn_00deadbe"), "FooBar")

    def test_infers_from_source_filename_literal(self) -> None:
        body = 'sceAssertFail("src/game/AudioSystem.cpp", 42);'
        self.assertEqual(infer_function_name_from_body(body, "fn_00112233"), "AudioSystem")

        body_simple = 'log_err("file.cpp");'
        self.assertEqual(infer_function_name_from_body(body_simple, "fn_00112244"), "file")

    def test_skips_non_fn_addr_names(self) -> None:
        body = 'UFG_LOG("CGame::Update: running");'
        self.assertIsNone(infer_function_name_from_body(body, "Video_bridge_00201828"))
        self.assertIsNone(infer_function_name_from_body(body, "CGame_Update"))

    def test_ignores_comments_and_uninformative_literals(self) -> None:
        body = """
        // UFG_LOG("FakeClass::FakeMethod");
        printf("%d %s\\n", a, b);
        """
        self.assertIsNone(infer_function_name_from_body(body, "fn_00001000"))

    def test_avoids_cpp_keywords(self) -> None:
        body = 'UFG_LOG("Invalid state in class");'
        self.assertIsNone(infer_function_name_from_body(body, "fn_00002000"))


class RenameGhidraLocalsTests(unittest.TestCase):
    def test_renames_all_contextual_categories(self) -> None:
        body = """
        float fVar1;
        int iVar2;
        unsigned int uVar3;
        bool bVar4;
        int *pSVar5;
        fVar1 = 0.016f;
        bVar4 = true;
        pSVar5 = nullptr;
        uVar3 = get_status();
        for (iVar2 = 0; iVar2 < 10; iVar2++) {
            fVar1 = fVar1 + 1.0f;
        }
        if (bVar4 && pSVar5 == nullptr) {
            return static_cast<int>(uVar3);
        }
        return 0;
        """
        renamed = rename_ghidra_locals_contextually(body)
        self.assertIn("deltaFloat_1", renamed)
        self.assertIn("loopIdx_1", renamed)
        self.assertIn("status_1", renamed)
        self.assertIn("flag_1", renamed)
        self.assertIn("ptr_1", renamed)
        for old_name in ("fVar1", "iVar2", "uVar3", "bVar4", "pSVar5"):
            self.assertNotIn(old_name, renamed)

    def test_avoids_collisions_with_existing_identifiers(self) -> None:
        body = """
        int loopIdx_1 = 99;
        int iVar1 = 0;
        while (iVar1 < loopIdx_1) {
            iVar1++;
        }
        """
        renamed = rename_ghidra_locals_contextually(body)
        self.assertIn("int loopIdx_1 = 99;", renamed)
        self.assertIn("int loopIdx_2 = 0;", renamed)
        self.assertIn("while (loopIdx_2 < loopIdx_1)", renamed)

    def test_preserves_strings_comments_and_member_accesses(self) -> None:
        body = """
        int iVar1 = 0;
        // iVar1 should stay in comment
        const char *msg = "fVar1 iVar1 uVar3";
        obj->uVar3 = iVar1;
        iVar1++;
        """
        renamed = rename_ghidra_locals_contextually(body)
        self.assertIn("// iVar1 should stay in comment", renamed)
        self.assertIn('"fVar1 iVar1 uVar3"', renamed)
        self.assertIn("obj->uVar3 = loopIdx_1;", renamed)
        self.assertIn("loopIdx_1++;", renamed)

    def test_apply_pass_is_deterministic_and_idempotent(self) -> None:
        body = """
        int iVar1 = 0;
        float fVar2 = 1.0f;
        while (iVar1 < 4) {
            fVar2 = fVar2 - 0.25f;
            iVar1++;
        }
        """
        once = apply_pass(body)
        twice = apply_pass(once)
        self.assertEqual(once, twice)


class SynthesizeLeafOrThunkTests(unittest.TestCase):
    def test_tail_call_thunk_from_instructions(self) -> None:
        body = synthesize_leaf_or_thunk_cpp20(
            {
                "instructions": ["0x00201000: b 0x00201828"],
                "return_type": "int",
                "args": ["int a", "int b"],
            }
        )
        self.assertEqual(body, "// tail-call thunk\nreturn fn_00201828(a, b);")

        void_body = synthesize_leaf_or_thunk_cpp20(
            {
                "instructions": ["nop", "b CGame_Update"],
                "return_type": "void",
            }
        )
        self.assertEqual(void_body, "// tail-call thunk\nCGame_Update();")

    def test_constant_return_leaves(self) -> None:
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["li r3, 0", "blr"], "return_type": "int"}
            ),
            "return 0;",
        )
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["li r3, -1", "blr"], "return_type": "int"}
            ),
            "return -1;",
        )
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["li r3, 1", "blr"], "return_type": "bool"}
            ),
            "return true;",
        )
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {
                    "instructions": ["lis r3, 0x8001", "ori r3, r3, 0x0002", "blr"],
                    "return_type": "unsigned int",
                }
            ),
            "return 0x80010002;",
        )
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["xor r3, r3, r3", "blr"], "return_type": "int"}
            ),
            "return 0;",
        )
        self.assertEqual(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["blr"], "return_type": "void"}
            ),
            "// empty leaf\nreturn;",
        )

    def test_hle_import_wrapper(self) -> None:
        body = synthesize_leaf_or_thunk_cpp20(
            {
                "kind": "hle_import",
                "hle_target": "cellPadGetData",
                "hle_module": "lbpk::hle::pad",
                "return_type": "int",
                "args": ["int port", "void *data"],
            }
        )
        self.assertEqual(
            body,
            "// HLE import wrapper\nreturn lbpk::hle::pad::cellPadGetData(port, data);",
        )

    def test_complex_function_returns_none(self) -> None:
        self.assertIsNone(
            synthesize_leaf_or_thunk_cpp20(
                {"instructions": ["mflr r0", "stwu r1, -0x20(r1)", "bl 0x1234", "blr"]}
            )
        )
        self.assertIsNone(synthesize_leaf_or_thunk_cpp20({}))

    def test_generated_cpp20_compiles_with_werror(self) -> None:
        gxx = shutil.which("g++" )
        if not gxx:
            self.skipTest("g++ not available")

        renamed_body = apply_pass(
            """
            float fVar1 = 0.5f;
            int iVar2 = 0;
            bool bVar4 = true;
            int *pSVar5 = nullptr;
            for (iVar2 = 0; iVar2 < 3; ++iVar2) {
                fVar1 = fVar1 + 1.0f;
            }
            if (bVar4 && pSVar5 == nullptr && fVar1 > 0.0f) {
                return iVar2;
            }
            return 0;
            """
        )
        leaf_body = synthesize_leaf_or_thunk_cpp20(
            {"instructions": ["li r3, 42", "blr"], "return_type": "int"}
        )
        thunk_body = synthesize_leaf_or_thunk_cpp20(
            {"instructions": ["b leaf_const"], "return_type": "int"}
        )
        self.assertIsNotNone(leaf_body)
        self.assertIsNotNone(thunk_body)

        cpp_src = (
            "int leaf_const() {\n"
            f"{leaf_body}\n"
            "}\n"
            "int thunk_call() {\n"
            f"{thunk_body}\n"
            "}\n"
            "int renamed_fn() {\n"
            f"{renamed_body}\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = Path(tmpdir) / "check.cpp"
            src_path.write_text(cpp_src, encoding="utf-8")
            proc = subprocess.run(
                [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", str(src_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


if __name__ == "__main__":
    unittest.main()
