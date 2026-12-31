"""Unit tests for tools/deterministic_passes/abi_and_pointers.py."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.deterministic_passes.abi_and_pointers import (
    apply_pass,
    can_safely_allow_pointer_call,
    cleanup_ppc_abi_artifacts,
    rewrite_pointer_casts_and_mem_at,
)


class TestCleanupPpcAbiArtifacts(unittest.TestCase):
    def test_strips_dead_unaff_save_restore_and_in_lr(self) -> None:
        body = (
            "    lbpk::u64 unaff_r14;\n"
            "    lbpk::u64 unaff_r25;\n"
            "    lbpk::u64 in_LR;\n"
            "    int i_1;\n"
            "    pu_3[0x10c] = in_LR;\n"
            "    pu_3[0x103] = unaff_r25;\n"
            "    pu_3[0xf8] = unaff_r14;\n"
            "    i_1 = arg0 + 1;\n"
            "    unaff_r14 = pu_3[0xf8];\n"
            "    return i_1;\n"
        )
        cleaned, params = cleanup_ppc_abi_artifacts(body, "int arg0")
        self.assertEqual(params, "int arg0")
        self.assertNotIn("unaff_r14", cleaned)
        self.assertNotIn("unaff_r25", cleaned)
        self.assertNotIn("in_LR", cleaned)
        self.assertIn("i_1 = arg0 + 1;", cleaned)
        self.assertIn("return i_1;", cleaned)

    def test_preserves_live_unaff_cr4_in_expression(self) -> None:
        body = (
            "    lbpk::u8 unaff_cr4;\n"
            "    lbpk::u32 u_1;\n"
            "    u_1 = (lbpk::u32)(unaff_cr4 & 0xf) << 0xc;\n"
            "    return u_1;\n"
        )
        cleaned, _ = cleanup_ppc_abi_artifacts(body, "")
        self.assertIn("unaff_cr4", cleaned)

    def test_promotes_in_r_and_in_f_to_params_and_drops_dead_in_r(self) -> None:
        body = (
            "    lbpk::u32 in_r8;\n"
            "    lbpk::u8 in_r9;\n"
            "    double in_f1;\n"
            "    lbpk::u64 in_r10;\n"
            "    int i_1;\n"
            "    i_1 = static_cast<int>(in_r8) + static_cast<int>(in_r9);\n"
            "    return static_cast<double>(i_1) + in_f1;\n"
        )
        cleaned, params = cleanup_ppc_abi_artifacts(body, "int arg0")
        self.assertNotIn("std::uint32_t in_r8;", cleaned)
        self.assertNotIn("std::uint8_t in_r9;", cleaned)
        self.assertNotIn("double in_f1;", cleaned)
        self.assertNotIn("in_r10", cleaned)
        self.assertEqual(
            params,
            "int arg0, [[maybe_unused]] std::uint32_t in_r8, "
            "[[maybe_unused]] std::uint8_t in_r9, [[maybe_unused]] double in_f1",
        )

    def test_promotes_to_empty_or_void_params(self) -> None:
        body = "    lbpk::u64 in_r6;\n    return in_r6;\n"
        cleaned, params = cleanup_ppc_abi_artifacts(body, "void")
        self.assertNotIn("lbpk::u64 in_r6;", cleaned)
        self.assertIn("return in_r6;", cleaned)
        self.assertEqual(params, "[[maybe_unused]] std::uint64_t in_r6")

    def test_does_not_promote_in_r2_or_reassigned_in_r6(self) -> None:
        body = (
            "    lbpk::u64 in_r2;\n"
            "    int in_r6;\n"
            "    in_r6 = 5;\n"
            "    return static_cast<int>(in_r2) + in_r6;\n"
        )
        cleaned, params = cleanup_ppc_abi_artifacts(body, "")
        self.assertEqual(params, "")
        self.assertIn("in_r2", cleaned)
        self.assertIn("in_r6 = 5;", cleaned)

    def test_extraout_dead_and_simple_post_call_alias(self) -> None:
        body = (
            "    double extraout_f1;\n"
            "    double extraout_f1_00;\n"
            "    double d_1;\n"
            "    double d_2;\n"
            "    d_1 = lbpk::game::ai::fn_0022cb58(1.0);\n"
            "    d_2 = extraout_f1;\n"
            "    return d_2;\n"
        )
        cleaned, _ = cleanup_ppc_abi_artifacts(body, "")
        self.assertNotIn("extraout_f1", cleaned)
        self.assertNotIn("extraout_f1_00", cleaned)
        self.assertIn("d_2 = d_1;", cleaned)


class TestRewritePointerCastsAndMemAt(unittest.TestCase):
    def test_rewrites_raw_casts_and_null_casts(self) -> None:
        body = (
            "    int *pi_1;\n"
            "    lbpk::u32 *pu_2;\n"
            "    pi_1 = (int *)(l_2 + 0x24);\n"
            "    pu_2 = (lbpk::u32 *)0x0;\n"
            "    if ((lbpk::u32 *)l_3 != nullptr) {\n"
            "        return (int *)0;\n"
            "    }\n"
            "    return pi_1;\n"
        )
        rewritten = rewrite_pointer_casts_and_mem_at(body)
        self.assertIn("lbpk::ptr_cast<int>(l_2 + 0x24)", rewritten)
        self.assertIn("static_cast<std::uint32_t *>(nullptr)", rewritten)
        self.assertIn("lbpk::ptr_cast<std::uint32_t>(l_3)", rewritten)
        self.assertIn("static_cast<int *>(nullptr)", rewritten)
        self.assertNotIn("(int *)", rewritten)
        self.assertNotIn("(std::uint32_t *)", rewritten)

    def test_rewrites_mem_at_load_and_store_to_memcpy(self) -> None:
        body = (
            "    float f_1{};\n"
            "    /* field_510 */ f_1 = lbpk::mem_at<float>(arg1 + 0x510);\n"
            "    /* field_50c */ lbpk::mem_at<float>(arg1 + 0x50c) = f_1;\n"
            "    if (lbpk::mem_at<int>(arg1 + 0xc) == -1) {\n"
            "        return 0;\n"
            "    }\n"
            "    return 1;\n"
        )
        rewritten = rewrite_pointer_casts_and_mem_at(body)
        self.assertIn("std::memcpy(&lbpk_tmp_, lbpk::ptr_cast<const void>(arg1 + 0x510), sizeof(float)); f_1 = lbpk_tmp_;", rewritten)
        self.assertIn("std::memcpy(lbpk::ptr_cast<void>(arg1 + 0x50c), &lbpk_tmp_, sizeof(float));", rewritten)
        # Inline expression mem_at remains valid
        self.assertIn("lbpk::mem_at<int>(arg1 + 0xc) == -1", rewritten)

    @unittest.skipUnless(shutil.which("g++"), "g++ required for C++20 compile check")
    def test_rewritten_output_compiles_with_cpp20_werror(self) -> None:
        raw_body = (
            "    lbpk::u64 unaff_r14;\n"
            "    lbpk::u32 in_r8;\n"
            "    float f_1{};\n"
            "    int *pi_1 = nullptr;\n"
            "    pu_stack[0] = unaff_r14;\n"
            "    pi_1 = (int *)(arg0 + 0x10);\n"
            "    f_1 = /* field_510 */ lbpk::mem_at<float>(arg0 + 0x510);\n"
            "    lbpk::mem_at<lbpk::u32>(arg0 + 0x514) = in_r8;\n"
            "    if (pi_1 == (int *)0x0) {\n"
            "        return -1;\n"
            "    }\n"
            "    return static_cast<int>(f_1);\n"
        )
        # Remove the hypothetical pu_stack line by using a self-contained stack save
        raw_body = raw_body.replace("    pu_stack[0] = unaff_r14;\n", "    *(lbpk::u64 *)(arg0 + 0x80) = unaff_r14;\n")
        new_body, new_params = apply_pass(raw_body, "std::uintptr_t arg0")
        cpp_src = (
            "#include <cstdint>\n"
            "#include <cstring>\n"
            "#include <type_traits>\n"
            "namespace lbpk {\n"
            "template <typename T, typename Addr>\n"
            "requires std::is_integral_v<Addr>\n"
            "inline T& mem_at(Addr addr) noexcept {\n"
            "    return *reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));\n"
            "}\n"
            "template <typename T, typename Addr>\n"
            "requires std::is_integral_v<Addr>\n"
            "inline T* ptr_cast(Addr addr) noexcept {\n"
            "    return reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));\n"
            "}\n"
            "template <typename T, typename Ptr>\n"
            "inline T* ptr_cast(Ptr* ptr) noexcept {\n"
            "    return reinterpret_cast<T*>(ptr);\n"
            "}\n"
            "} // namespace lbpk\n"
            f"int test_fn({new_params}) {{\n"
            f"{new_body}"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = Path(tmpdir) / "test_snippet.cpp"
            src_path.write_text(cpp_src, encoding="utf-8")
            proc = subprocess.run(
                ["g++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", str(src_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"g++ failed:\n{proc.stderr}\nSource:\n{cpp_src}")


class TestCanSafelyAllowPointerCall(unittest.TestCase):
    def test_allows_safe_pointer_calls(self) -> None:
        self.assertTrue(
            can_safely_allow_pointer_call(
                "int *",
                "const char *name, void *ctx, int flags",
                ['"CreateFX"', "nullptr", "0"],
            )
        )
        self.assertTrue(
            can_safely_allow_pointer_call(
                "void",
                "int *out, const std::uint32_t *in_ptr",
                ["pi_1", "lbpk::ptr_cast<std::uint32_t>(addr)"],
            )
        )
        self.assertTrue(
            can_safely_allow_pointer_call(
                "void *",
                "int *p",
                ["static_cast<int *>(nullptr)"],
            )
        )

    def test_rejects_unsafe_pointer_calls(self) -> None:
        # Scalar integer passed to pointer param
        self.assertFalse(can_safely_allow_pointer_call("void", "int *p", ["0x1234"]))
        self.assertFalse(can_safely_allow_pointer_call("void", "int *p", ["i_1"]))
        # String literal passed to non-const char*
        self.assertFalse(can_safely_allow_pointer_call("void", "char *s", ['"abc"']))
        # &DAT_ passed to pointer param
        self.assertFalse(can_safely_allow_pointer_call("void", "int *p", ["&DAT_0141a214"]))
        # Mismatched pointer cast
        self.assertFalse(
            can_safely_allow_pointer_call("void", "int *p", ["lbpk::ptr_cast<float>(x)"])
        )
        # Pointer passed to non-pointer param
        self.assertFalse(can_safely_allow_pointer_call("void", "int n", ["nullptr"]))
        # Function pointer return
        self.assertFalse(can_safely_allow_pointer_call("code *", "void", []))
        # Arity mismatch
        self.assertFalse(can_safely_allow_pointer_call("void", "int *p, int n", ["pi_1"]))


class TestApplyPassIdempotency(unittest.TestCase):
    def test_apply_pass_is_deterministic_and_idempotent(self) -> None:
        body = (
            "    lbpk::u64 unaff_r14;\n"
            "    lbpk::u32 in_r7;\n"
            "    int *pi_1;\n"
            "    *(lbpk::u64 *)(arg0 + 0x40) = unaff_r14;\n"
            "    pi_1 = (int *)(arg0 + 0x10);\n"
            "    *pi_1 = static_cast<int>(in_r7);\n"
            "    return *pi_1;\n"
        )
        b1, p1 = apply_pass(body, "std::uintptr_t arg0")
        b2, p2 = apply_pass(b1, p1)
        self.assertEqual(b1, b2)
        self.assertEqual(p1, p2)


if __name__ == "__main__":
    unittest.main()
