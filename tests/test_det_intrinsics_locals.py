"""Unit tests for tools.deterministic_passes.intrinsics_and_locals."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.deterministic_passes.intrinsics_and_locals import (
    apply_pass,
    declare_missing_locals_and_stacks,
    rewrite_all_ghidra_intrinsics,
    rewrite_ieee754_hex_floats,
)


class TestRewriteGhidraIntrinsics(unittest.TestCase):
    def test_concat_variants(self) -> None:
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("u = CONCAT11(a, b);"),
            "u = static_cast<std::uint16_t>(((static_cast<std::uint16_t>(a) & 0xffU) << 8) | (static_cast<std::uint16_t>(b) & 0xffU));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("u = CONCAT22(hi, lo);"),
            "u = static_cast<std::uint32_t>(((static_cast<std::uint32_t>(hi) & 0xffffU) << 16) | (static_cast<std::uint32_t>(lo) & 0xffffU));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("u = CONCAT44(hi, lo);"),
            "u = static_cast<std::uint64_t>(((static_cast<std::uint64_t>(hi) & 0xffffffffULL) << 32) | (static_cast<std::uint64_t>(lo) & 0xffffffffULL));",
        )

    def test_nested_concat(self) -> None:
        src = "return CONCAT13(u_3, CONCAT12(u_2, CONCAT11(u_1, u_4)));"
        out = rewrite_all_ghidra_intrinsics(src)
        self.assertNotIn("CONCAT", out)
        self.assertIn("static_cast<std::uint32_t>", out)

    def test_sub_variants(self) -> None:
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = SUB41(v, 0);"),
            "x = static_cast<std::uint8_t>(static_cast<std::uint32_t>(v));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = SUB42(v, 2);"),
            "x = static_cast<std::uint16_t>((static_cast<std::uint32_t>(v) >> 16));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("l = SUB168(ZEXT816(0x624dd2f1a9fbe77) * au_1, 8);"),
            "l = static_cast<std::uint64_t>((static_cast<__uint128_t>(static_cast<__uint128_t>(static_cast<std::uint64_t>(0x624dd2f1a9fbe77)) * au_1) >> 64));",
        )

    def test_zext_and_sext(self) -> None:
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = ZEXT14(c);"),
            "x = static_cast<std::uint32_t>(static_cast<std::uint8_t>(c));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = ZEXT48(u);"),
            "x = static_cast<std::uint64_t>(static_cast<std::uint32_t>(u));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = SEXT14(c);"),
            "x = static_cast<std::int32_t>(static_cast<std::int8_t>(c));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("x = SEXT48(i);"),
            "x = static_cast<std::int64_t>(static_cast<std::int32_t>(i));",
        )

    def test_carry_borrow_scarry_sborrow(self) -> None:
        for fn in ("CARRY4(a, b)", "CARRY8(a, b)", "BORROW4(a, b)", "BORROW8(a, b)",
                   "SCARRY4(a, b)", "SCARRY8(a, b)", "SBORROW4(a, b)", "SBORROW8(a, b)"):
            out = rewrite_all_ghidra_intrinsics(f"c = {fn};")
            self.assertNotIn("CARRY", out)
            self.assertNotIn("BORROW", out)

    def test_bit_and_mulhw_intrinsics(self) -> None:
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("n = LZCOUNT(x);"),
            "n = static_cast<std::uint32_t>(std::countl_zero(static_cast<std::uint32_t>(x)));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("n = POPCOUNT(x);"),
            "n = static_cast<std::uint32_t>(std::popcount(static_cast<std::uint32_t>(x)));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("r = ROTL32(x, 5);"),
            "r = std::rotl(static_cast<std::uint32_t>(x), static_cast<int>(5));",
        )
        self.assertEqual(
            rewrite_all_ghidra_intrinsics("r = ROTL64(x, k);"),
            "r = std::rotl(static_cast<std::uint64_t>(x), static_cast<int>(k));",
        )
        out_s = rewrite_all_ghidra_intrinsics("h = MULHW(a, b);")
        self.assertIn("std::int64_t", out_s)
        self.assertIn(">> 32", out_s)
        out_u = rewrite_all_ghidra_intrinsics("h = MULHWU(a, b);")
        self.assertIn("std::uint64_t", out_u)
        self.assertIn(">> 32", out_u)

    def test_ignores_strings_and_comments(self) -> None:
        src = '/* CONCAT11(a, b) */\nconst char* s = "ZEXT48(x)";\n// LZCOUNT(y)\n'
        self.assertEqual(rewrite_all_ghidra_intrinsics(src), src)

    def test_determinism(self) -> None:
        src = "u = CONCAT22(SUB42(x, 2), ZEXT12(y)) + LZCOUNT(z);"
        self.assertEqual(
            rewrite_all_ghidra_intrinsics(src),
            rewrite_all_ghidra_intrinsics(src),
        )


class TestDeclareMissingLocalsAndStacks(unittest.TestCase):
    def test_declares_missing_locals_and_stacks(self) -> None:
        body = (
            "    local_10 = 1;\n"
            "    local_14 = -5;\n"
            "    local_18 = 1.5f;\n"
            "    *local_20 = 0;\n"
            "    auStack_f0[19] = 1;\n"
            "    acStack_80[0] = 'a';\n"
            "    aiStack_40[2] = 7;\n"
            "    afStack_20[1] = 2.0f;\n"
        )
        out = declare_missing_locals_and_stacks(body)
        self.assertIn("std::uint32_t local_10{};", out)
        self.assertIn("std::int32_t local_14{};", out)
        self.assertIn("float local_18{};", out)
        self.assertIn("std::uint8_t* local_20{};", out)
        self.assertIn("std::array<std::uint8_t, 20> auStack_f0{};", out)
        self.assertIn("std::array<char, 16> acStack_80{};", out)
        self.assertIn("std::array<std::int32_t, 16> aiStack_40{};", out)
        self.assertIn("std::array<float, 16> afStack_20{};", out)

    def test_skips_already_declared_and_params(self) -> None:
        body = (
            "    std::uint32_t local_10 = 0;\n"
            "    local_10 = local_10 + local_14 + local_20;\n"
        )
        out = declare_missing_locals_and_stacks(body, params_decl="std::uint32_t local_14")
        self.assertEqual(out.count("local_10{"), 0)
        self.assertNotIn("local_14{}", out)
        self.assertIn("std::uint32_t local_20{};", out)

    def test_braced_body_insertion(self) -> None:
        body = "{\n    local_8 = 42;\n    return local_8;\n}\n"
        out = declare_missing_locals_and_stacks(body)
        self.assertTrue(out.startswith("{\n    std::uint32_t local_8{};\n"))


class TestRewriteIeee754HexFloats(unittest.TestCase):
    def test_explicit_float_casts_and_contexts(self) -> None:
        self.assertEqual(
            rewrite_ieee754_hex_floats("x = (float)0x3f800000;"),
            "x = 1.0f;",
        )
        self.assertEqual(
            rewrite_ieee754_hex_floats("x = static_cast<float>(0x40000000);"),
            "x = 2.0f;",
        )
        self.assertEqual(
            rewrite_ieee754_hex_floats("f_1 = 0x3f000000;"),
            "f_1 = 0.5f;",
        )
        self.assertEqual(
            rewrite_ieee754_hex_floats("*(float *)(p + 4) = 0xbf800000;"),
            "*(float *)(p + 4) = -1.0f;",
        )
        self.assertEqual(
            rewrite_ieee754_hex_floats("if (0x3f800000 < f_2) {}"),
            "if (1.0f < f_2) {}",
        )

    def test_does_not_rewrite_bitmasks_or_non_float_contexts(self) -> None:
        src = (
            "if ((arg0[3] & 0x40000000U) == 0) {}\n"
            "u = u & 0x3f800000 | 0x80000000;\n"
            "x = 0x3f800000;\n"
        )
        self.assertEqual(rewrite_ieee754_hex_floats(src), src)


class TestApplyPassAndCpp20Compilation(unittest.TestCase):
    def test_apply_pass_end_to_end(self) -> None:
        body = (
            "    local_10 = CONCAT22(a, b);\n"
            "    local_14 = LZCOUNT(local_10) + POPCOUNT(local_10);\n"
            "    local_18 = ROTL32(local_10, 3);\n"
            "    local_1c = MULHWU(local_10, local_14);\n"
            "    f_1 = 0x3f800000;\n"
            "    auStack_20[0] = SUB41(local_10, 0);\n"
        )
        out = apply_pass(body)
        self.assertIn("std::uint32_t local_10{};", out)
        self.assertIn("std::array<std::uint8_t, 16> auStack_20{};", out)
        self.assertIn("f_1 = 1.0f;", out)
        self.assertNotIn("CONCAT22", out)
        self.assertNotIn("LZCOUNT", out)

    @unittest.skipUnless(shutil.which("g++"), "g++ not installed")
    def test_compiles_with_strict_cpp20_flags(self) -> None:
        raw_body = (
            "    local_10 = CONCAT22(a, b);\n"
            "    local_14 = ZEXT14(c) + static_cast<std::uint32_t>(SEXT14(sc));\n"
            "    local_18 = LZCOUNT(local_10) + POPCOUNT(local_10);\n"
            "    local_1c = ROTL32(local_10, 5);\n"
            "    local_20 = CARRY4(local_10, local_14) + BORROW4(local_10, local_14);\n"
            "    local_24 = SCARRY4(local_10, local_14) + SBORROW4(local_10, local_14);\n"
            "    local_28 = MULHWU(local_10, local_14);\n"
            "    f_1 = (float)0x3f800000;\n"
            "    auStack_30[0] = SUB41(local_10, 0);\n"
            "    return local_18 + local_1c + local_20 + local_24 + local_28 + "
            "static_cast<std::uint32_t>(f_1) + auStack_30[0];\n"
        )
        lowered = apply_pass(raw_body)
        cpp_src = (
            "#include <array>\n"
            "#include <bit>\n"
            "#include <cstdint>\n"
            "std::uint32_t test_fn(std::uint16_t a, std::uint16_t b, std::uint8_t c, std::int8_t sc) {\n"
            "    float f_1{};\n"
            f"{lowered}"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = Path(tmpdir) / "test_lowered.cpp"
            obj_path = Path(tmpdir) / "test_lowered.o"
            src_path.write_text(cpp_src, encoding="utf-8")
            proc = subprocess.run(
                ["g++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-c", str(src_path), "-o", str(obj_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"g++ failed:\n{proc.stderr}\nCode:\n{cpp_src}")


if __name__ == "__main__":
    unittest.main()
