#!/usr/bin/env python3
"""Differential behavioral equivalence verifier for LLM-rewritten C++20 functions.

Compiles both the original Ghidra-derived C++20 function and the LLM-rewritten
function in isolated namespaces, executes both against deterministic edge-case
and PRNG test vectors, and verifies bit-exact equivalence of return values,
mutated pointer buffers, and mutated DAT_* globals.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

MINIMAL_PREAMBLE = """
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <random>
#include <type_traits>

namespace lbpk {
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using s8 = std::int8_t;
using s16 = std::int16_t;
using s32 = std::int32_t;
using s64 = std::int64_t;
using f32 = float;
using f64 = double;
using GuestAddr = std::uint32_t;

[[nodiscard]] constexpr u64 zext48(u32 v) noexcept { return static_cast<u64>(v); }
[[nodiscard]] constexpr s64 sext48(s32 v) noexcept { return static_cast<s64>(v); }
[[nodiscard]] constexpr u64 concat44(u32 hi, u32 lo) noexcept {
    return (static_cast<u64>(hi) << 32) | static_cast<u64>(lo);
}
template <typename T, typename Addr>
requires std::is_integral_v<Addr>
[[nodiscard]] inline T& mem_at_sandbox(std::array<u8, 4096>& ram, Addr addr) noexcept {
    const std::size_t max_off = 4096U - sizeof(T);
    const std::size_t off = (static_cast<std::size_t>(addr) % max_off) & ~std::size_t(3);
    return *reinterpret_cast<T*>(ram.data() + off);
}
template <typename T, typename Addr>
requires std::is_integral_v<Addr>
[[nodiscard]] inline T& mem_at(Addr addr) noexcept {
    return *reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));
}
template <typename T, typename Ptr>
[[nodiscard]] inline T& mem_at(Ptr* ptr) noexcept {
    return *reinterpret_cast<T*>(ptr);
}
template <typename T, typename Addr>
requires std::is_integral_v<Addr>
[[nodiscard]] inline T* ptr_cast(Addr addr) noexcept {
    return reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));
}
template <typename T, typename Ptr>
[[nodiscard]] inline T* ptr_cast(Ptr* ptr) noexcept {
    return reinterpret_cast<T*>(ptr);
}
} // namespace lbpk

[[nodiscard]] inline float SQRT(float x) noexcept { return std::sqrt(x); }
[[nodiscard]] inline double SQRT(double x) noexcept { return std::sqrt(x); }
template <typename T>
[[nodiscard]] inline double SQRT(T x) noexcept { return std::sqrt(static_cast<double>(x)); }
"""


def _strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", " ", code, flags=re.DOTALL)
    code = re.sub(r"//[^\n]*", "", code)
    return code


def parse_cpp_function_header(code: str) -> tuple[str, str, list[tuple[str, str]], int] | None:
    """Extract (ret_type, fn_name, [(ptype, pname), ...], body_open_brace_idx)."""
    cleaned = _strip_comments(code)
    m = re.search(
        r"(?:^|\n)\s*([A-Za-z0-9_:\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:noexcept\s*)?\{",
        cleaned,
    )
    if not m:
        return None
    ret_type = " ".join(m.group(1).split())
    fn_name = m.group(2)
    params_raw = m.group(3).strip()
    params: list[tuple[str, str]] = []
    if params_raw and params_raw != "void":
        for p in params_raw.split(","):
            p_s = " ".join(p.strip().split())
            p_s = p_s.replace("[[maybe_unused]]", "").strip()
            pm = re.match(r"^(.+?)(?:\s*(\*+)\s*|\s+)([A-Za-z_][A-Za-z0-9_]*)$", p_s)
            if not pm:
                return None
            stars = pm.group(2) or ""
            ptype = " ".join(pm.group(1).split()) + (f" {stars}" if stars else "")
            pname = pm.group(3)
            params.append((ptype, pname))
    return ret_type, fn_name, params, m.end() - 1


def _normalize_type(t: str) -> str:
    return " ".join(t.replace(" *", "*").replace("*", " *").split())


def _rewrite_fn_name_in_code(code: str, new_name: str) -> str:
    """Replace the top-level function definition name in C++ code."""
    m = re.search(
        r"((?:^|\n)\s*[A-Za-z0-9_:\s\*]+?\s+)([A-Za-z_][A-Za-z0-9_]*)(\s*\([^)]*\)\s*(?:noexcept\s*)?\{)",
        code,
    )
    if not m:
        return code
    return code[: m.start(2)] + new_name + code[m.end(2) :]


def _scalar_value_expr(ptype: str, vec_var: str) -> str:
    nt = _normalize_type(ptype)
    if nt == "bool":
        return f"(({vec_var} & 1ULL) != 0ULL)"
    if nt in {"float", "lbpk::f32"}:
        return f"static_cast<float>(static_cast<double>(static_cast<std::int32_t>({vec_var})) / 65536.0)"
    if nt in {"double", "lbpk::f64"}:
        return f"(static_cast<double>(static_cast<std::int32_t>({vec_var})) / 65536.0)"
    return f"static_cast<{nt}>({vec_var})"


def build_differential_harness(
    orig_code: str,
    rewritten_code: str,
    num_random_vectors: int = 64,
) -> tuple[str | None, str | None]:
    """Generate a self-contained C++20 differential test harness.

    Returns (harness_cpp_source, error_reason).
    """
    p_orig = parse_cpp_function_header(orig_code)
    p_new = parse_cpp_function_header(rewritten_code)
    if not p_orig or not p_new:
        return None, "failed_to_parse_function_signature"

    ret_orig, _name_orig, params_orig, _ = p_orig
    ret_new, _name_new, params_new, _ = p_new
    if _normalize_type(ret_orig) != _normalize_type(ret_new):
        return None, f"return_type_mismatch: {ret_orig} vs {ret_new}"
    if [_normalize_type(t) for t, _ in params_orig] != [_normalize_type(t) for t, _ in params_new]:
        return None, "parameter_type_mismatch"

    # Reject pointer params we cannot safely synthesize (e.g. void*, char** etc.)
    for ptype, _ in params_orig:
        nt = _normalize_type(ptype)
        if "*" in nt:
            base = nt.replace("const ", "").rstrip(" *").strip()
            if base == "void" or nt.count("*") > 1:
                return None, f"unsupported_pointer_param: {nt}"

    dats = sorted(set(re.findall(r"\bDAT_([0-9a-fA-F]{8})\b", orig_code + "\n" + rewritten_code)))
    dat_decls = "\n".join(f"inline lbpk::u32 DAT_{h.lower()} = 0x{h.lower()}U;" for h in dats)

    orig_fn_src = _rewrite_fn_name_in_code(orig_code, "fn_under_test")
    new_fn_src = _rewrite_fn_name_in_code(rewritten_code, "fn_under_test")
    uses_mem_at = "mem_at<" in (orig_code + rewritten_code)
    if uses_mem_at:
        orig_fn_src = re.sub(r"\blbpk::mem_at<", "mem_at_sandbox_ref<", orig_fn_src)
        new_fn_src = re.sub(r"\blbpk::mem_at<", "mem_at_sandbox_ref<", new_fn_src)

    sandbox_helpers = (
        "alignas(16) inline std::array<lbpk::u8, 4096> g_ram{};\n"
        "template <typename T, typename Addr>\n"
        "requires std::is_integral_v<Addr>\n"
        "[[nodiscard]] inline T& mem_at_sandbox_ref(Addr addr) noexcept {\n"
        "    return lbpk::mem_at_sandbox<T>(g_ram, addr);\n"
        "}\n"
        "template <typename T, typename Ptr>\n"
        "[[nodiscard]] inline T& mem_at_sandbox_ref(Ptr* ptr) noexcept {\n"
        "    return lbpk::mem_at<T>(ptr);\n"
        "}\n"
    ) if uses_mem_at else ""

    lines = [
        MINIMAL_PREAMBLE,
        "namespace orig_env {",
        dat_decls,
        sandbox_helpers,
        orig_fn_src,
        "} // namespace orig_env",
        "",
        "namespace new_env {",
        dat_decls,
        sandbox_helpers,
        new_fn_src,
        "} // namespace new_env",
        "",
        "template <typename T>",
        "bool bit_equal(const T& a, const T& b) {",
        "    if constexpr (std::is_floating_point_v<T>) {",
        "        if (std::isnan(a) && std::isnan(b)) return true;",
        "    }",
        "    return std::memcmp(&a, &b, sizeof(T)) == 0;",
        "}",
        "",
        "int main() {",
        "    static constexpr std::array<std::uint64_t, 12> kEdgeVals = {",
        "        0ULL, 1ULL, static_cast<std::uint64_t>(-1LL), 2ULL, 0x7fULL,",
        "        0x80ULL, 0xffULL, 0x7fffULL, 0x8000ULL, 0x7fffffffULL,",
        "        0x80000000ULL, 0xffffffffULL",
        "    };",
        "    std::mt19937_64 rng(0x4C42504BULL);",
        f"    const int total_vectors = static_cast<int>(kEdgeVals.size()) + {num_random_vectors};",
        "    for (int vec_idx = 0; vec_idx < total_vectors; ++vec_idx) {",
        "        const std::uint64_t base_v = (vec_idx < static_cast<int>(kEdgeVals.size()))",
        "            ? kEdgeVals[static_cast<std::size_t>(vec_idx)] : rng();",
        "        (void)base_v;",
    ]

    # Initialize sandbox RAM and DAT_ globals identically in both namespaces
    if uses_mem_at:
        lines.append("        for (std::size_t k = 0; k < 4096; ++k) {")
        lines.append("            orig_env::g_ram[k] = static_cast<lbpk::u8>((base_v + k) & 0xffU);")
        lines.append("            new_env::g_ram[k] = orig_env::g_ram[k];")
        lines.append("        }")
    for idx, h in enumerate(dats):
        lines.append(f"        orig_env::DAT_{h.lower()} = static_cast<lbpk::u32>(base_v ^ {idx + 1}U);")
        lines.append(f"        new_env::DAT_{h.lower()} = orig_env::DAT_{h.lower()};")

    orig_call_args: list[str] = []
    new_call_args: list[str] = []
    ptr_checks: list[str] = []
    for idx, (ptype, _pname) in enumerate(params_orig):
        nt = _normalize_type(ptype)
        if nt == "const char *":
            lines.append(f'        static constexpr std::array<const char*, 4> kStrs_{idx} = {{"", "a", "LBPK_test", "01234567"}};')
            lines.append(f"        const char* p_{idx} = kStrs_{idx}[static_cast<std::size_t>(vec_idx % 4)];")
            orig_call_args.append(f"p_{idx}")
            new_call_args.append(f"p_{idx}")
        elif "*" in nt:
            is_const = nt.startswith("const ")
            base = nt.removeprefix("const ").rstrip(" *").strip()
            lines.append(f"        std::array<{base}, 32> buf_orig_{idx}{{}};")
            lines.append(f"        std::array<{base}, 32> buf_new_{idx}{{}};")
            lines.append(f"        for (std::size_t j = 0; j < 32; ++j) {{")
            lines.append(f"            const std::uint64_t elem_v = (vec_idx < static_cast<int>(kEdgeVals.size())) ? (base_v + j) : rng();")
            lines.append(f"            buf_orig_{idx}[j] = {_scalar_value_expr(base, 'elem_v')};")
            lines.append(f"            buf_new_{idx}[j] = buf_orig_{idx}[j];")
            lines.append("        }")
            orig_call_args.append(f"buf_orig_{idx}.data()")
            new_call_args.append(f"buf_new_{idx}.data()")
            if not is_const:
                ptr_checks.append(f"        for (std::size_t j = 0; j < 32; ++j) {{ if (!bit_equal(buf_orig_{idx}[j], buf_new_{idx}[j])) return 2; }}")
        else:
            lines.append(f"        const std::uint64_t raw_{idx} = (vec_idx < static_cast<int>(kEdgeVals.size())) ? (base_v + {idx}ULL) : rng();")
            lines.append(f"        {nt} a_orig_{idx} = {_scalar_value_expr(nt, f'raw_{idx}')};")
            lines.append(f"        {nt} a_new_{idx} = a_orig_{idx};")
            orig_call_args.append(f"a_orig_{idx}")
            new_call_args.append(f"a_new_{idx}")

    orig_args_s = ", ".join(orig_call_args)
    new_args_s = ", ".join(new_call_args)
    if _normalize_type(ret_orig) == "void":
        lines.append(f"        orig_env::fn_under_test({orig_args_s});")
        lines.append(f"        new_env::fn_under_test({new_args_s});")
    else:
        lines.append(f"        auto r_orig = orig_env::fn_under_test({orig_args_s});")
        lines.append(f"        auto r_new = new_env::fn_under_test({new_args_s});")
        lines.append("        if (!bit_equal(r_orig, r_new)) return 1;")

    lines.extend(ptr_checks)
    for h in dats:
        lines.append(f"        if (orig_env::DAT_{h.lower()} != new_env::DAT_{h.lower()}) return 3;")
    if uses_mem_at:
        lines.append("        if (std::memcmp(orig_env::g_ram.data(), new_env::g_ram.data(), 4096) != 0) return 2;")

    lines.extend([
        "    }",
        "    return 0;",
        "}",
        "",
    ])
    return "\n".join(lines), None


def verify_equivalence(
    orig_code: str,
    rewritten_code: str,
    num_random_vectors: int = 64,
    timeout_sec: int = 5,
) -> dict[str, Any]:
    """Compile and run differential behavioral equivalence verification."""
    gxx = shutil.which("g++")
    if not gxx:
        return {"equivalent": False, "compile_ok": False, "abi_match": False, "error": "g++ not found"}

    harness_src, err = build_differential_harness(orig_code, rewritten_code, num_random_vectors=num_random_vectors)
    if harness_src is None:
        return {"equivalent": False, "compile_ok": False, "abi_match": False, "error": err}

    total_vectors = 12 + num_random_vectors
    with tempfile.TemporaryDirectory() as tmp:
        src_path = Path(tmp) / "equiv_test.cpp"
        bin_path = Path(tmp) / "equiv_test"
        src_path.write_text(harness_src, encoding="utf-8")

        comp = subprocess.run(
            [gxx, "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", str(src_path), "-o", str(bin_path)],
            capture_output=True,
            text=True,
        )
        if comp.returncode != 0:
            return {
                "equivalent": False,
                "compile_ok": False,
                "abi_match": True,
                "vectors_tested": 0,
                "error": comp.stderr.strip()[:600],
            }

        try:
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            return {
                "equivalent": False,
                "compile_ok": True,
                "abi_match": True,
                "vectors_tested": 0,
                "error": "execution_timeout",
            }

        if run.returncode == 0:
            return {
                "equivalent": True,
                "compile_ok": True,
                "abi_match": True,
                "vectors_tested": total_vectors,
                "error": None,
            }
        reason_map = {1: "return_value_mismatch", 2: "output_buffer_mismatch", 3: "global_dat_mismatch"}
        return {
            "equivalent": False,
            "compile_ok": True,
            "abi_match": True,
            "vectors_tested": total_vectors,
            "error": reason_map.get(run.returncode, f"runtime_exit_{run.returncode}"),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify exact C++20 behavioral equivalence of two functions.")
    parser.add_argument("--orig", type=Path, required=True, help="Path to original C++20 function file.")
    parser.add_argument("--rewritten", type=Path, required=True, help="Path to rewritten C++20 function file.")
    parser.add_argument("--vectors", type=int, default=64, help="Number of PRNG vectors in addition to edge cases.")
    args = parser.parse_args()

    res = verify_equivalence(
        args.orig.read_text(encoding="utf-8"),
        args.rewritten.read_text(encoding="utf-8"),
        num_random_vectors=args.vectors,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["equivalent"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
