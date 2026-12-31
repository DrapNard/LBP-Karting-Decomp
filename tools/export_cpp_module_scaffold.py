#!/usr/bin/env python3
"""Export an organized, sharded, class-split C++ scaffold from PPU modules & RTTI.

Fixes monolithic files, empty .cpp stubs, skipped nested RTTI classes,
duplicated SPU context structs, and monolithic CMake targets:
  - Shards large non-vtable modules into <= 250 functions per .cpp/.hpp
  - Emits header-only .hpp for classes without virtual slots or constructors
  - Includes nested RTTI classes (e.g. Outer::Inner -> namespace Outer { struct Inner })
  - Shares `include/spu/spu_task.hpp` across all 40 SPU tasks
  - Isolates unconfirmed `generated_only` entries under `fallback/generated_entries/`
  - Generates per-layer static libraries in `CMakeLists.txt`
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    from deterministic_passes import (
        abi_and_pointers,
        control_flow_structurer,
        elf_data_and_rtti,
        intrinsics_and_locals,
        naming_and_thunks,
    )
except ImportError:  # pragma: no cover - package import fallback
    from tools.deterministic_passes import (
        abi_and_pointers,
        control_flow_structurer,
        elf_data_and_rtti,
        intrinsics_and_locals,
        naming_and_thunks,
    )

VALID_IDENT_RE = re.compile(r"[^A-Za-z0-9_]")


def sanitize_ident(name: str, prefix: str = "fn_") -> str:
    """Convert an arbitrary symbol/module name into a valid C++ identifier."""
    cleaned = VALID_IDENT_RE.sub("_", name).strip("_")
    if not cleaned:
        return f"{prefix}unnamed"
    if cleaned[0].isdigit():
        cleaned = f"{prefix}{cleaned}"
    return cleaned


def sanitize_module_filename(module: str) -> str:
    """Convert a module label like 'UFG.Kart' or 'HLE.cellGcmSys' to 'UFG_Kart'."""
    return sanitize_ident(module.replace(".", "_"), prefix="mod_")


def havok_subsystem_for_class(class_name: str) -> str:
    """Map a Havok class prefix to a clean subsystem subfolder."""
    low = class_name.lower()
    if low.startswith("hkp"):
        return "physics"
    if low.startswith("hka") and not low.startswith("hkai"):
        return "animation"
    if low.startswith("hkai"):
        return "ai"
    if low.startswith("hkx"):
        return "scene"
    if "serialize" in low or "tagfile" in low or "packfile" in low or "reflection" in low:
        return "serialize"
    return "core"


def split_nested_class_name(raw_name: str) -> tuple[list[str], str]:
    """Split 'Outer::Inner' into (['Outer'], 'Inner'), or ([], 'Name')."""
    parts = [sanitize_ident(p, "cls_") for p in raw_name.split("::") if p]
    if not parts:
        return [], "cls_unnamed"
    return parts[:-1], parts[-1]


def class_subdir(bucket: str, mod_name: str, leaf_name: str) -> str:
    """Return the relative subfolder under include/ and src/ for a given RTTI class."""
    if bucket == "middleware" and mod_name.lower() == "havok":
        return f"middleware/havok/{havok_subsystem_for_class(leaf_name)}"
    if bucket == "middleware":
        return f"middleware/{mod_name.lower()}"
    if bucket == "game":
        return "game/classes"
    return f"{bucket}/classes"


def module_subdir_and_ns(bucket: str, mod_name: str) -> tuple[str, str]:
    """Return (relative subfolder, clean C++ namespace) for module-level functions."""
    if mod_name == "UFG_GeneratedEntry":
        return "fallback/generated_entries", "lbpk::fallback::generated"
    if bucket == "middleware":
        low = mod_name.lower()
        return f"middleware/{low}", f"lbpk::middleware::{low}"
    if bucket == "game":
        short = mod_name[4:].lower() if mod_name.startswith("UFG_") else mod_name.lower()
        return f"game/{short}", f"lbpk::game::{short}"
    if bucket == "crt":
        short = mod_name[4:].lower() if mod_name.startswith("CRT_") else mod_name.lower()
        return f"crt/{short}", f"lbpk::crt::{short}"
    return bucket, f"lbpk::{sanitize_ident(bucket)}::{sanitize_ident(mod_name).lower()}"


def cmake_target_for_src(src_rel: str) -> str:
    """Map a source path to a modular CMake target name."""
    if src_rel.startswith("src/crt/"):
        return "lbpk_crt"
    if src_rel.startswith("src/sdk/"):
        return "lbpk_sdk"
    if src_rel.startswith("src/spu/"):
        return "lbpk_spu"
    if src_rel.startswith("src/fallback/"):
        return "lbpk_fallback"
    if src_rel.startswith("src/middleware/havok"):
        return "lbpk_middleware_havok"
    if src_rel.startswith("src/middleware/scaleform"):
        return "lbpk_middleware_scaleform"
    if src_rel.startswith("src/middleware/wwise"):
        return "lbpk_middleware_wwise"
    if src_rel.startswith("src/middleware/bink"):
        return "lbpk_middleware_bink"
    return "lbpk_game"


def topo_sort_classes(classes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Topologically sort RTTI classes (including nested) so bases precede derived."""
    by_name: dict[str, dict[str, Any]] = {}
    for cls in classes:
        name = cls["name"]
        if name not in by_name:
            by_name[name] = cls

    ordered: list[dict[str, Any]] = []
    visited: set[str] = set()
    visiting: set[str] = set()

    def visit(name: str) -> None:
        if name in visited or name in visiting:
            return
        cls = by_name.get(name)
        if cls is None:
            return
        visiting.add(name)
        base = cls.get("base_name")
        if base and base in by_name:
            visit(base)
        visiting.remove(name)
        visited.add(name)
        ordered.append(cls)

    for name in sorted(by_name):
        visit(name)
    return ordered


def semantic_game_module_override(bucket: str, module_group: str, sym_name: str | None) -> str:
    """Route game/core functions with clear symbol prefixes into semantic submodules."""
    if bucket != "game" or module_group != "UFG_Core" or not sym_name:
        return module_group
    if sym_name.startswith("Physics_bridge_"):
        return "UFG_Physics"
    if sym_name.startswith("Audio_bridge_"):
        return "UFG_Audio"
    if sym_name.startswith("Video_bridge_"):
        return "UFG_Video"
    if sym_name.startswith("UI_bridge_"):
        return "UFG_UI"
    if sym_name.startswith("wrap_"):
        return "UFG_PlatformWrappers"
    if sym_name.startswith(("get_field_", "get_f32_field_", "set_field_", "const_ret_")):
        return "UFG_Accessors"
    return module_group


def pick_shard_hub_label(
    chunk: list[dict[str, Any]],
    recovered_symbols: dict[str, dict[str, Any]] | None,
    inv_by_addr: dict[str, dict[str, Any]],
) -> str | None:
    """Pick a concise dominant symbol tag for a shard based on its highest-degree named function."""
    if not recovered_symbols:
        return None
    best_score = -1
    best_tag: str | None = None
    for fn in chunk:
        addr = fn["address"]
        sym = recovered_symbols.get(addr, {}).get("name")
        if not sym:
            continue
        ie = inv_by_addr.get(addr, {})
        deg = len(ie.get("callers") or []) + len(ie.get("callees") or [])
        # Prefer direct string/assert/dispatch names over propagated helper_/sub_
        kind = recovered_symbols.get(addr, {}).get("kind", "")
        bonus = 100 if kind in ("string_assert", "string_ident", "dispatch_table", "semantic_registry") else 0
        score = deg + bonus
        if score > best_score:
            tag = re.sub(r"^(?:helper|sub|wrap|Physics_bridge|Audio_bridge|UI_bridge|Video_bridge)_", "", sym)
            tag = re.sub(r"_[0-9a-f]{8}$", "", tag)
            tag = sanitize_ident(tag, "")[:24].strip("_")
            if len(tag) >= 3:
                best_score = score
                best_tag = tag
    return best_tag


NATIVE_TYPE_MAP: dict[str, str] = {
    "u8": "std::uint8_t",
    "u16": "std::uint16_t",
    "u32": "std::uint32_t",
    "u64": "std::uint64_t",
    "s8": "std::int8_t",
    "s16": "std::int16_t",
    "s32": "std::int32_t",
    "s64": "std::int64_t",
    "f32": "float",
    "f64": "double",
}

NATIVE_LBPK_RE = re.compile(r"\blbpk::(u8|u16|u32|u64|s8|s16|s32|s64|f32|f64)\b")


def to_native_cpp_type(t: str) -> str:
    """Convert lbpk:: primitive aliases to standard C++20 native types."""
    t_norm = " ".join(t.split())
    return NATIVE_LBPK_RE.sub(lambda m: NATIVE_TYPE_MAP[m.group(1)], t_norm)


ALLOWED_GHIDRA_BASE_TYPES = {
    "void", "bool", "char", "short", "int", "long", "float", "double",
    "std::uint8_t", "std::uint16_t", "std::uint32_t", "std::uint64_t",
    "std::int8_t", "std::int16_t", "std::int32_t", "std::int64_t",
}

UNSAFE_BODY_PAT = re.compile(
    r"(?:\bFUN_[0-9a-fA-F]+\b|\b(?:s_|LAB_|switchD_|caseD_|_opd_|[a-z]+Ram[0-9a-fA-F]+)|"
    r"(?:&\s*)?\b(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\s*\)?\s*\[|\*\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\b|"
    r"\bsyscall\s*\(|\b(?:trapWord|TBLr|sync|instructionSynchronize|thunk_FUN_[0-9a-fA-F]+|(?:store|load)Vector[A-Za-z0-9_]*|vector[A-Z][A-Za-z0-9_]*)\b|\bstack0x|\b[a-z]+Stack[0-9a-fA-F]{8}\b|\._\d+_\d+_|\b(?:in_stack_|in_[rfv]\d+|in_cr\d*|in_lr|in_ctr|in_xer|extraout_|unaff_)|"
    r"ZEXT|SEXT|SUB\d|CARRY|SCARRY|SBORROW|CONCAT|POPCOUNT|"
    r"\bcode\b|\bunkbyte|\bundefined|->|\(void\)|"
    r"\b(?:true|false)\s*\+\s*|\breturn\s*;)"
)

ALLOWED_LBPK_PRIMITIVES = {
    "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64", "f32", "f64",
    "zext48", "sext48", "concat44", "mem_at", "ptr_cast",
}


def rewrite_ghidra_mem_derefs(body: str) -> str:
    """Deterministically rewrite *(T *)(expr) into C++20-safe lbpk::mem_at<T>(expr)."""
    if "lbpk::" in body:
        body = NATIVE_LBPK_RE.sub(lambda m: NATIVE_TYPE_MAP[m.group(1)], body)
    pat = re.compile(r"\*\(\s*([A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*\(")
    for _ in range(6):
        out: list[str] = []
        pos = 0
        changed = False
        for m in pat.finditer(body):
            if m.start() < pos:
                continue
            raw_t = " ".join(m.group(1).split())
            base_t = raw_t.rstrip("* ").strip()
            if base_t not in ALLOWED_GHIDRA_BASE_TYPES or raw_t == "void":
                continue
            open_idx = m.end() - 1
            depth = 0
            in_str = False
            esc = False
            close_idx = -1
            for i in range(open_idx, len(body)):
                ch = body[i]
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_str:
                    esc = True
                    continue
                if ch == '"':
                    in_str = not in_str
                    continue
                if in_str:
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
            if close_idx == -1:
                continue
            inner = body[open_idx + 1 : close_idx]
            out.append(body[pos : m.start()])
            out.append(f"lbpk::mem_at<{raw_t}>({inner})")
            pos = close_idx + 1
            changed = True
        if not changed:
            break
        out.append(body[pos:])
        body = "".join(out)
    # Also rewrite *(T *)var_or_hex (without parentheses around operand)
    noparen_pat = re.compile(r"\*\(\s*([A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*(0x[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\b(?!\s*(?:\(|::))")

    def _repl_noparen(m: re.Match[str]) -> str:
        raw_t = " ".join(m.group(1).split())
        base_t = raw_t.rstrip("* ").strip()
        if base_t not in ALLOWED_GHIDRA_BASE_TYPES or raw_t == "void":
            return m.group(0)
        return f"lbpk::mem_at<{raw_t}>({m.group(2)})"

    body = noparen_pat.sub(_repl_noparen, body)
    return body


def rewrite_ghidra_cpp20_exprs(body: str, params_decl: str = "") -> str:
    """Deterministically rewrite *(T *)(expr) and (T *)(expr) into C++20 mem_at/ptr_cast."""
    body = intrinsics_and_locals.rewrite_all_ghidra_intrinsics(body)
    body = rewrite_ghidra_mem_derefs(body)
    # Rewrite (T *)0x0 -> static_cast<T *>(nullptr)
    null_cast_pat = re.compile(r"(?<!\*)\(\s*([A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*0x0+\b")

    def _repl_null(m: re.Match[str]) -> str:
        raw_t = " ".join(m.group(1).split())
        base_t = raw_t.rstrip("* ").strip()
        if base_t not in ALLOWED_GHIDRA_BASE_TYPES:
            return m.group(0)
        return f"static_cast<{raw_t} *>(nullptr)"

    body = null_cast_pat.sub(_repl_null, body)

    # Rewrite (T *)(expr) -> lbpk::ptr_cast<T>(expr)
    cast_paren_pat = re.compile(r"(?<!\*)(?<![A-Za-z0-9_>])\(\s*([A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*\(")
    for _ in range(4):
        out: list[str] = []
        pos = 0
        changed = False
        for m in cast_paren_pat.finditer(body):
            if m.start() < pos:
                continue
            raw_t = " ".join(m.group(1).split())
            base_t = raw_t.rstrip("* ").strip()
            if base_t not in ALLOWED_GHIDRA_BASE_TYPES or raw_t == "void":
                continue
            open_idx = m.end() - 1
            depth = 0
            in_str = False
            esc = False
            close_idx = -1
            for i in range(open_idx, len(body)):
                ch = body[i]
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_str:
                    esc = True
                    continue
                if ch == '"':
                    in_str = not in_str
                    continue
                if in_str:
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
            if close_idx == -1:
                continue
            inner = body[open_idx + 1 : close_idx]
            out.append(body[pos : m.start()])
            out.append(f"lbpk::ptr_cast<{raw_t}>({inner})")
            pos = close_idx + 1
            changed = True
        if not changed:
            break
        out.append(body[pos:])
        body = "".join(out)

    # Rewrite (T *)var_or_hex -> lbpk::ptr_cast<T>(var_or_hex)
    cast_var_pat = re.compile(r"(?<!\*)(?<![A-Za-z0-9_>])\(\s*([A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*(0x[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\b(?!\s*(?:\(|::))")

    def _repl_cast_var(m: re.Match[str]) -> str:
        raw_t = " ".join(m.group(1).split())
        base_t = raw_t.rstrip("* ").strip()
        if base_t not in ALLOWED_GHIDRA_BASE_TYPES or raw_t == "void":
            return m.group(0)
        return f"lbpk::ptr_cast<{raw_t}>({m.group(2)})"

    body = cast_var_pat.sub(_repl_cast_var, body)
    # Rewrite uppercase Ghidra math intrinsics to native C++20 <cmath>
    for g_name, std_name in (
        ("SQRT", "std::sqrt"),
        ("ROUND", "std::round"),
        ("FLOOR", "std::floor"),
        ("CEIL", "std::ceil"),
        ("FABS", "std::fabs"),
    ):
        body = re.sub(rf"\b{g_name}\s*\(", f"{std_name}(", body)
    # Rewrite Ghidra zext48/sext48/CONCAT11/CONCAT22 to native C++20 casts & shifts
    for g_fn, cpp_cast in (("lbpk::zext48", "std::uint64_t"), ("lbpk::sext48", "std::int64_t")):
        z_pat = re.compile(rf"\b{re.escape(g_fn)}\s*\(")
        while True:
            zm = z_pat.search(body)
            if not zm:
                break
            open_i = zm.end() - 1
            depth, in_s, esc, close_i = 0, False, False, -1
            for i in range(open_i, len(body)):
                c = body[i]
                if esc:
                    esc = False
                    continue
                if c == "\\" and in_s:
                    esc = True
                    continue
                if c == '"':
                    in_s = not in_s
                    continue
                if in_s:
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        close_i = i
                        break
            if close_i == -1:
                break
            inner = body[open_i + 1 : close_i]
            body = body[: zm.start()] + f"static_cast<{cpp_cast}>({inner})" + body[close_i + 1 :]

    for cname, out_t, shift in (("CONCAT11", "std::uint16_t", 8), ("CONCAT22", "std::uint32_t", 16)):
        c_pat = re.compile(rf"\b{cname}\s*\(")
        while True:
            cm = c_pat.search(body)
            if not cm:
                break
            open_i = cm.end() - 1
            depth, in_s, esc, comma_i, close_i = 0, False, False, -1, -1
            for i in range(open_i, len(body)):
                c = body[i]
                if esc:
                    esc = False
                    continue
                if c == "\\" and in_s:
                    esc = True
                    continue
                if c == '"':
                    in_s = not in_s
                    continue
                if in_s:
                    continue
                if c == "(":
                    depth += 1
                elif c == "," and depth == 1 and comma_i == -1:
                    comma_i = i
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        close_i = i
                        break
            if comma_i == -1 or close_i == -1:
                break
            hi = body[open_i + 1 : comma_i].strip()
            lo = body[comma_i + 1 : close_i].strip()
            repl = f"static_cast<{out_t}>((static_cast<{out_t}>({hi}) << {shift}) | static_cast<{out_t}>({lo}))"
            body = body[: cm.start()] + repl + body[close_i + 1 :]

    # Rewrite C-style scalar casts (double)x, (double)(expr), (double)fn(args) -> static_cast<T>(...)
    scalar_pat = re.compile(
        r"(?<![A-Za-z0-9_>])\(\s*(bool|char|short|int|long|float|double|std::u?int(?:8|16|32|64)_t)\s*\)\s*"
        r"(0x[0-9a-fA-F]+|[0-9]+(?:\.[0-9]+)?[fFuUlL]*|[A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?)\b(?!\s*(?:\(|::|\[))"
    )
    body = scalar_pat.sub(r"static_cast<\1>(\2)", body)
    scalar_call_pat = re.compile(
        r"(?<![A-Za-z0-9_>])\(\s*(bool|char|short|int|long|float|double|std::u?int(?:8|16|32|64)_t)\s*\)\s*"
        r"(?:([A-Za-z_][A-Za-z0-9_:]*|<[A-Za-z0-9_:\s]+>|[A-Za-z_][A-Za-z0-9_:]*<[A-Za-z0-9_:\s]+>)\s*)?\("
    )
    for _ in range(6):
        out: list[str] = []
        pos = 0
        changed = False
        for m in scalar_call_pat.finditer(body):
            if m.start() < pos:
                continue
            cast_t = m.group(1)
            fn_prefix = m.group(2) or ""
            open_i = m.end() - 1
            depth, in_s, esc, close_i = 0, False, False, -1
            for i in range(open_i, len(body)):
                c = body[i]
                if esc:
                    esc = False
                    continue
                if c == "\\" and in_s:
                    esc = True
                    continue
                if c == '"':
                    in_s = not in_s
                    continue
                if in_s:
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        close_i = i
                        break
            if close_i == -1:
                continue
            inner = body[open_i + 1 : close_i]
            if not fn_prefix and " ".join(inner.split()) in ALLOWED_GHIDRA_BASE_TYPES:
                continue
            arg_s = f"{fn_prefix}({inner})" if fn_prefix else inner
            out.append(body[pos : m.start()])
            out.append(f"static_cast<{cast_t}>({arg_s})")
            pos = close_i + 1
            changed = True
        if not changed:
            break
        out.append(body[pos:])
        body = "".join(out)
    # Zero-initialize uninitialized local declarations (e.g. local_38, uStack_10, i_1)
    body = re.sub(
        r"^([ \t]*(?:int|short|char|long|float|double|bool|std::u?int(?:8|16|32|64)_t)(?:\s*\*+)?\s*[A-Za-z_][A-Za-z0-9_]*)\s*;\s*$",
        r"\1{};",
        body,
        flags=re.MULTILINE,
    )
    body = intrinsics_and_locals.rewrite_ieee754_hex_floats(body)
    body = control_flow_structurer.apply_pass(body)
    body = intrinsics_and_locals.declare_missing_locals_and_stacks(body, params_decl)
    body = naming_and_thunks.rename_ghidra_locals_contextually(body)
    return body


def synthesize_struct_for_body(
    addr: str,
    params_decl: str,
    body: str,
) -> tuple[str, str, list[tuple[int, str, str]]] | None:
    """Upgrade `int self/arg0` or `T* arg0` + mem_at/array indexing to `AutoObj_<addr>*` + `->field_xx`.

    Returns (new_params_decl, new_body, sorted_fields[(offset, c_type, field_name)]) or None.
    """
    if not params_decl:
        return None
    parts = [p.strip() for p in params_decl.split(",")]
    m_int = re.match(r"^(?:\[\[maybe_unused\]\]\s+)?(?:int|std::uint32_t)\s+(self|arg0)$", parts[0])
    m_ptr = re.match(r"^(?:\[\[maybe_unused\]\]\s+)?(int|std::uint32_t|std::int32_t|float)\s*\*\s*(self|arg0)$", parts[0])
    if not m_int and not m_ptr:
        return None
    if m_int:
        base_param = m_int.group(1)
        elem_type: str | None = None
        if "lbpk::mem_at<" not in body:
            return None
    else:
        assert m_ptr is not None
        elem_type = m_ptr.group(1)
        base_param = m_ptr.group(2)

    fields_by_off: dict[int, tuple[str, str]] = {}

    def _add_field(off: int, ftype: str) -> bool:
        fname = f"field_{off:x}"
        prev = fields_by_off.get(off)
        if prev and prev[0] != ftype:
            return False
        fields_by_off[off] = (ftype, fname)
        return True

    mem_pat = re.compile(
        rf"\blbpk::mem_at<\s*([A-Za-z0-9_:\s\*]+?)\s*>\(\s*{re.escape(base_param)}"
        rf"(?:\s*\+\s*(0x[0-9a-fA-F]+|[0-9]+))?\s*\)"
    )
    for m in mem_pat.finditer(body):
        ftype = " ".join(m.group(1).split())
        off_str = m.group(2)
        off = int(off_str, 16) if (off_str and off_str.startswith("0x")) else (int(off_str) if off_str else 0)
        if not _add_field(off, ftype):
            return None

    deref_pat = re.compile(rf"((?:^|\breturn\s+|[(=+\-*/!,;?:<>|&^{{])\s*)\*\s*{re.escape(base_param)}\b(?!\s*\[)")
    idx_pat = re.compile(rf"\b{re.escape(base_param)}\s*\[\s*(0x[0-9a-fA-F]+|[0-9]+)\s*\]")
    if elem_type is not None:
        if deref_pat.search(body) and not _add_field(0, elem_type):
            return None
        for m in idx_pat.finditer(body):
            idx_s = m.group(1)
            idx_v = int(idx_s, 16) if idx_s.startswith("0x") else int(idx_s)
            if not _add_field(idx_v * 4, elem_type):
                return None

    if not fields_by_off:
        return None

    def _repl_mem(m: re.Match[str]) -> str:
        off_str = m.group(2)
        off = int(off_str, 16) if (off_str and off_str.startswith("0x")) else (int(off_str) if off_str else 0)
        return f"{base_param}->{fields_by_off[off][1]}"

    new_body = mem_pat.sub(_repl_mem, body)
    if elem_type is not None:
        new_body = deref_pat.sub(rf"\1{base_param}->field_0", new_body)
        new_body = idx_pat.sub(
            lambda m: f"{base_param}->{fields_by_off[(int(m.group(1), 16) if m.group(1).startswith('0x') else int(m.group(1))) * 4][1]}",
            new_body,
        )
    new_body = re.sub(rf"\b{re.escape(base_param)}\s*(==|!=)\s*0\b", rf"{base_param} \1 nullptr", new_body)

    body_nc = re.sub(r"/\*.*?\*/", " ", new_body, flags=re.DOTALL)
    body_nc = re.sub(r"//[^\n]*", "", body_nc)
    # Ensure base_param is ONLY used via ->field_... or ==/!= nullptr
    if re.search(rf"\b{re.escape(base_param)}\b(?!->|\s*(?:==|!=)\s*nullptr)", body_nc):
        return None

    struct_name = f"AutoObj_{addr[2:].lower()}"
    sorted_fields = [(off, ft, fn) for off, (ft, fn) in sorted(fields_by_off.items())]
    # Recognize concrete Vec3 / Vec4 geometry structs
    if sorted_fields == [(0, "float", "field_0"), (4, "float", "field_4"), (8, "float", "field_8")]:
        new_body = new_body.replace(f"{base_param}->field_0", f"{base_param}->x")
        new_body = new_body.replace(f"{base_param}->field_4", f"{base_param}->y")
        new_body = new_body.replace(f"{base_param}->field_8", f"{base_param}->z")
        parts[0] = f"[[maybe_unused]] lbpk::Vec3 *{base_param}"
        return ", ".join(parts), new_body, []
    if sorted_fields == [
        (0, "float", "field_0"),
        (4, "float", "field_4"),
        (8, "float", "field_8"),
        (12, "float", "field_c"),
    ]:
        new_body = new_body.replace(f"{base_param}->field_0", f"{base_param}->x")
        new_body = new_body.replace(f"{base_param}->field_4", f"{base_param}->y")
        new_body = new_body.replace(f"{base_param}->field_8", f"{base_param}->z")
        new_body = new_body.replace(f"{base_param}->field_c", f"{base_param}->w")
        parts[0] = f"[[maybe_unused]] lbpk::Vec4 *{base_param}"
        return ", ".join(parts), new_body, []
    parts[0] = f"[[maybe_unused]] {struct_name} *{base_param}"
    return ", ".join(parts), new_body, sorted_fields


def parse_clean_ghidra_signature(sig_str: str) -> tuple[str, str] | None:
    """Parse (ret_type, params_str) from a normalized Ghidra signature if C++20-safe."""
    sig_str = re.sub(r"/\*.*?\*/", " ", sig_str).strip()
    m = re.match(r"^\s*([A-Za-z0-9_:\s\*]+?)\s+[A-Za-z0-9_:~]+\(([^)]*)\)\s*$", sig_str)
    if not m:
        return None
    ret_raw = to_native_cpp_type(" ".join(m.group(1).split()))
    if ret_raw == "char *":
        ret_raw = "const char *"
    params_raw = m.group(2).strip()
    if ret_raw.removeprefix("const ").rstrip("* ").strip() not in ALLOWED_GHIDRA_BASE_TYPES:
        return None
    if not params_raw or params_raw == "void":
        return ret_raw, ""
    if "..." in params_raw:
        return None
    clean_params: list[str] = []
    for p in params_raw.split(","):
        p_s = " ".join(p.strip().split())
        pm = re.match(r"^([A-Za-z0-9_:\s]+?)(?:\s*(\*+)\s*|\s+)([A-Za-z_][A-Za-z0-9_]*)$", p_s)
        if not pm:
            return None
        stars = pm.group(2) or ""
        ptype = to_native_cpp_type(" ".join(pm.group(1).split())) + (f" {stars}" if stars else "")
        pname = pm.group(3)
        base = ptype.rstrip("* ").strip()
        if base not in ALLOWED_GHIDRA_BASE_TYPES:
            return None
        clean_params.append(f"[[maybe_unused]] {ptype} {pname}")
    return ret_raw, ", ".join(clean_params)


def _count_call_args_at(body: str, open_paren_idx: int) -> int | None:
    """Count top-level comma-separated arguments starting at '('; returns None if unbalanced."""
    depth = 0
    in_str = False
    escape = False
    has_tokens = False
    commas = 0
    for ch in body[open_paren_idx:]:
        if escape:
            escape = False
            continue
        if ch == "\\" and in_str:
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            has_tokens = True
            continue
        if in_str:
            continue
        if ch == "(":
            depth += 1
            if depth > 1:
                has_tokens = True
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return (commas + 1) if has_tokens else 0
            has_tokens = True
        elif ch == "," and depth == 1:
            commas += 1
        elif depth >= 1 and not ch.isspace():
            has_tokens = True
    return None


def is_direct_cpp20_body_safe(
    ret_type: str,
    body: str,
    params_decl: str = "",
    promoted_sigs: dict[str, tuple[str, str, str, str, int]] | None = None,
) -> bool:
    """Conservative check that a self-contained Ghidra body compiles under -Wall -Wextra -Werror."""
    if not body or UNSAFE_BODY_PAT.search(body):
        return False
    # Validate all lbpk:: references (allow primitives/intrinsics and promoted fn_ calls only)
    for m in re.finditer(r"\blbpk::([A-Za-z0-9_:]+)", body):
        tail = m.group(1)
        if tail in ALLOWED_LBPK_PRIMITIVES:
            continue
        cm = re.match(r"^([a-z0-9_]+::[a-z0-9_]+)::(fn_([0-9a-fA-F]{8}))$", tail)
        if not cm or promoted_sigs is None:
            return False
        call_ns = f"lbpk::{cm.group(1)}"
        call_fn = cm.group(2)
        callee_key = f"0x{cm.group(3).lower()}"
        info = promoted_sigs.get(callee_key)
        if not info or info[0] != call_ns or info[1] != call_fn:
            return False
        # Verify call parentheses & exact arity
        after = body[m.end():]
        ws_m = re.match(r"\s*\(", after)
        if not ws_m:
            return False
        n_args = _count_call_args_at(body, m.end() + ws_m.end() - 1)
        if n_args is None or n_args != info[4]:
            return False
        # Do not use void callee in an assignment/return/subexpression
        if info[2] == "void":
            line_start = body.rfind("\n", 0, m.start()) + 1
            prefix = body[line_start:m.start()].strip()
            if prefix and not prefix.endswith(("{", "}", ";")):
                return False
        if "*" in info[2]:
            line_start = body.rfind("\n", 0, m.start()) + 1
            prefix = body[line_start:m.start()].strip()
            if prefix and not prefix.endswith(("{", "}", ";")):
                return False
        if "*" in info[3] or "*" in info[2]:
            open_pos = m.end() + ws_m.end() - 1
            # Extract argument expressions cleanly for pointer-call compatibility check
            depth, in_s, esc, close_pos = 0, False, False, -1
            for idx in range(open_pos, len(body)):
                ch = body[idx]
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_s:
                    esc = True
                    continue
                if ch == '"':
                    in_s = not in_s
                    continue
                if in_s:
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_pos = idx
                        break
            if close_pos == -1:
                return False
            args_raw = body[open_pos + 1 : close_pos].strip()
            arg_list = [a.strip() for a in args_raw.split(",")] if args_raw else []
            if len(arg_list) != info[4] or not abi_and_pointers.can_safely_allow_pointer_call(info[2], info[3], arg_list):
                return False
        if re.search(r"&\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)", body):
            return False
    # Reject raw integer-to-pointer casts like (int *)0x1234 or (float *)i_1
    if re.search(r"\([A-Za-z0-9_:\s]+\*\)", body):
        return False
    # Reject pointer casts to int/u32
    if re.search(r"\(\s*(?:int|std::[ui]?int32_t|long)\s*\)\s*[A-Za-z_]+\*", body):
        return False
    if ("*" in params_decl or "*" in body) and re.search(
        r"(?:\(\s*|static_cast<\s*)(?:int|short|char|long|unsigned(?:\s+int)?|std::u?int(?:8|16|32)_t)(?:\s*\)|\s*>)",
        body,
    ):
        return False
    ptr_vars = re.findall(
        r"\b(?:int|short|char|long|float|double|std::u?int(?:8|16|32|64)_t)\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\b",
        params_decl + "\n" + body,
    ) + re.findall(
        r"\b(?:int|short|char|long|float|double|std::u?int(?:8|16|32|64)_t)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[",
        body,
    )
    if ptr_vars:
        ptr_alt = "|".join(re.escape(p) for p in sorted(set(ptr_vars)))
        if re.search(rf"(?:\*\s*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]|DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+|lbpk::mem_at<\s*(?:int|std::u?int(?:8|16|32)_t)\s*>\([^;]+\)|\b[ui]_\d+)\s*=\s*(?:{ptr_alt})\b", body):
            return False
        if re.search(rf"\b(?:{ptr_alt})\s*=\s*(?:[ui]_\d+|DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+|0x[1-9a-fA-F][0-9a-fA-F]*|[1-9][0-9]*|lbpk::mem_at<[^>*]+>\([^;]+\)|[^;]+\[[^\]]+\]|\*[^;]+)\s*;", body):
            return False
        if re.search(rf"\b(?:{ptr_alt})\s*=\s*&\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\b", body):
            return False
        if re.search(rf"fn_[0-9a-fA-F]{{8}}\s*\([^;]*\b(?:{ptr_alt})\b", body):
            return False
    if "*" in ret_type and re.search(r"\breturn\s+(?:[ui]_\d+|DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+|0x[1-9a-fA-F][0-9a-fA-F]*|[1-9][0-9]*)\s*;", body):
        return False
    if ret_type != "std::uint32_t *" and re.search(r"\breturn\s+&\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\s*;", body):
        return False
    # Reject 64-bit hex literals narrowing into 32-bit int/u32 (-Werror=overflow)
    if re.search(r"\b0x[0-9a-fA-F]{9,16}\b", body) and (
        re.search(r"\b(?:int|std::u?int32_t)\b", ret_type + " " + params_decl + " " + body)
        or "lbpk::" in body
    ):
        return False
    # Reject pointer arithmetic compared to nullptr/NULL/0 (-Werror=address) and inc/dec on non-lvalue
    if re.search(r"[+-]\s*(?:0x)?[0-9a-fA-F]+\s*\)?\s*(?:==|!=)\s*(?:nullptr|NULL|0)\b|\)\s*(?:--|\+\+)|(?:--|\+\+)\s*\(", body):
        return False
    # Reject bitwise & on float expressions
    if re.search(r"\bf_\d+\s*(?<!&)&(?!&)|(?<!&)&(?!&)\s*f_\d+|lbpk::mem_at<\s*float\s*>[^;]*(?<!&)&(?!&)", body):
        return False
    # Reject &DAT_ / &PTR_ assigned to scalar integer targets (pointer -> u32)
    if re.search(
        r"(?:\*\s*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]+\]|(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)|lbpk::mem_at<\s*(?:int|std::u?int(?:8|16|32)_t)\s*>\([^;]+\)|\b[ui]_\d+)\s*=\s*&\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\b",
        body,
    ):
        return False
    # Reject DAT_/PTR_ signed/unsigned comparisons (-Werror=sign-compare)
    if ("DAT_" in body or "PTR_" in body) and re.search(r"(?:==|!=|<=|>=|<|>)", body) and (
        re.search(r"\bint\b", params_decl + " " + body)
        or re.search(r"(?:==|!=|<=|>=|<|>)\s*-\s*(?:0x)?[0-9a-fA-F]+", body)
    ):
        return False
    # Reject string literals assigned/passed to non-const-char* (-Werror=write-strings / const char* -> u32)
    if '"' in body and ret_type != "const char *":
        return False
    # Reject char* assigned string literals (-Werror=write-strings)
    if '"' in body and re.search(r"\bchar\s*\*", params_decl + " " + body):
        return False
    # Reject unparenthesized +/-, comparisons, or shifts mixed with bitwise ops (-Werror=parentheses)
    for stmt in body.split(";"):
        has_shift = bool(re.search(r"<<|>>", stmt))
        has_bit = bool(re.search(r"(?<!&)&(?!&)|(?<!\|)\|(?!\|)|\^", stmt))
        has_arith = bool(re.search(r"(?<![<>+-])[+-](?![>+-])", stmt))
        has_cmp = bool(re.search(r"==|!=|<=|>=|<|>", stmt))
        if (has_shift and (has_arith or has_bit)) or (has_bit and (has_arith or has_cmp)):
            return False
        if re.search(r"(?<!&)&(?!&)[^;]*(?<!\|)\|(?!\|)|(?<!\|)\|(?!\|)[^;]*(?<!&)&(?!&)", stmt):
            return False
    # Reject goto or labels or asm
    if re.search(r"\b(?:goto|asm|__asm__|halt_baddata|swi)\b", body):
        return False
    # Ensure non-void functions have a top-level trailing return and void functions don't return values
    has_val_ret = bool(re.search(r"\breturn\s+[^;]+;", body))
    if ret_type == "void" and has_val_ret:
        return False
    if ret_type != "void":
        last_line = next((ln for ln in reversed(body.splitlines()) if ln.strip()), "")
        if not has_val_ret or not re.match(r"^\s*return\s+[^;]+;\s*$", last_line):
            return False
    return True


def cluster_functions_by_callgraph(
    mod_funcs: list[dict[str, Any]],
    inv_by_addr: dict[str, dict[str, Any]],
    max_funcs_per_file: int,
) -> list[list[dict[str, Any]]]:
    """Group functions without a source_unit by call-graph connected components, then chunk."""
    if len(mod_funcs) <= max_funcs_per_file:
        return [mod_funcs]

    addr_set = {fn["address"] for fn in mod_funcs}
    fn_by_addr = {fn["address"]: fn for fn in mod_funcs}
    adj: dict[str, list[str]] = defaultdict(list)
    for fn in mod_funcs:
        a = fn["address"]
        ie = inv_by_addr.get(a, {})
        for nb in (ie.get("callees") or []) + (ie.get("callers") or []):
            if nb in addr_set and nb != a:
                adj[a].append(nb)
                adj[nb].append(a)

    visited: set[str] = set()
    components: list[list[dict[str, Any]]] = []
    for fn in sorted(mod_funcs, key=lambda x: int(x["address"], 16)):
        start = fn["address"]
        if start in visited:
            continue
        comp: list[dict[str, Any]] = []
        stack = [start]
        visited.add(start)
        while stack:
            cur = stack.pop()
            comp.append(fn_by_addr[cur])
            for nb in adj.get(cur, ()):
                if nb not in visited:
                    visited.add(nb)
                    stack.append(nb)
        comp.sort(key=lambda x: int(x["address"], 16))
        components.append(comp)

    # Pack small components together and split oversized components cleanly
    chunks: list[list[dict[str, Any]]] = []
    cur_bucket: list[dict[str, Any]] = []
    for comp in components:
        if len(comp) > max_funcs_per_file:
            if cur_bucket:
                chunks.append(cur_bucket)
                cur_bucket = []
            for i in range(0, len(comp), max_funcs_per_file):
                chunks.append(comp[i : i + max_funcs_per_file])
        elif len(cur_bucket) + len(comp) > max_funcs_per_file:
            chunks.append(cur_bucket)
            cur_bucket = list(comp)
        else:
            cur_bucket.extend(comp)
    if cur_bucket:
        chunks.append(cur_bucket)
    return chunks


def build_scaffold(
    classification: dict[str, Any],
    rtti_data: dict[str, Any],
    inventory: dict[str, Any] | None = None,
    decompiled_by_addr: dict[str, dict[str, Any]] | None = None,
    recovered_symbols: dict[str, dict[str, Any]] | None = None,
    include_unknown: bool = False,
    max_funcs_per_file: int = 250,
) -> dict[str, Any]:
    """Build in-memory file contents for the sharded, class-split modular C++ scaffold."""
    inv_by_addr: dict[str, dict[str, Any]] = {}
    if inventory:
        for fn in inventory.get("ppu_functions", []):
            inv_by_addr[fn["address"]] = fn

    # Map RTTI classes & primary vtables (offset_to_top == 0)
    sorted_classes = topo_sort_classes(rtti_data.get("classes", []))
    vt_by_class: dict[str, dict[str, Any]] = {}
    class_owned_addrs: set[str] = set()
    for vt in rtti_data.get("vtables", []):
        if vt.get("offset_to_top") == 0 and vt["class_name"] not in vt_by_class:
            vt_by_class[vt["class_name"]] = vt
            for slot in vt.get("slots", []):
                if slot.get("func_va"):
                    class_owned_addrs.add(slot["func_va"])
    for cls in sorted_classes:
        for ctor_va in cls.get("constructors", []):
            class_owned_addrs.add(ctor_va)

    # Assign unique header/source paths for every RTTI class (top-level & nested)
    class_info: dict[str, dict[str, Any]] = {}
    used_file_stems: set[str] = set()
    for cls in sorted_classes:
        dom = cls.get("domain", "unknown:unknown")
        bucket, mod = dom.split(":", 1) if ":" in dom else ("unknown", "unknown")
        if bucket == "unknown":
            bucket, mod = "game", "Recovered_RTTI"
        else:
            mod = sanitize_module_filename(mod)
        ns_parts, leaf_name = split_nested_class_name(cls["name"])
        sub = class_subdir(bucket, mod, leaf_name)
        stem_base = "_".join([*ns_parts, leaf_name]) if ns_parts else leaf_name
        stem = stem_base
        if f"{sub}/{stem}".lower() in used_file_stems:
            stem = f"{stem_base}_{cls.get('ti_va', 'x')[2:]}"
        used_file_stems.add(f"{sub}/{stem}".lower())

        qual_name = "::".join([*ns_parts, leaf_name]) if ns_parts else leaf_name
        class_info[cls["name"]] = {
            "cls": cls,
            "ns_parts": ns_parts,
            "leaf": leaf_name,
            "qual_name": qual_name,
            "bucket": bucket,
            "mod": mod,
            "subdir": sub,
            "hdr_rel": f"include/{sub}/{stem}.hpp",
            "hdr_inc": f"{sub}/{stem}.hpp",
            "src_rel": f"src/{sub}/{stem}.cpp",
        }

    # Group remaining non-vslot, non-ctor, non-subblock functions by (bucket, module_group, source_unit)
    funcs_by_mod: dict[tuple[str, str, str | None], list[dict[str, Any]]] = defaultdict(list)
    for fn in classification.get("functions", []):
        if fn["address"] in class_owned_addrs or fn.get("is_subblock"):
            continue
        bucket = fn["bucket"]
        module = fn["module"]
        if bucket == "unknown" and not include_unknown:
            continue
        if bucket == "sdk" and module.startswith("HLE."):
            module_group = "HLE_Imports"
        else:
            module_group = sanitize_module_filename(module)
        sym_rec = (recovered_symbols or {}).get(fn["address"], {})
        unit = sym_rec.get("source_unit")
        if unit:
            unit = sanitize_ident(unit, "unit_")
        module_group = semantic_game_module_override(bucket, module_group, sym_rec.get("name"))
        funcs_by_mod[(bucket, module_group, unit)].append(fn)

    files: dict[str, str] = {}
    files["include/lbpk/types.hpp"] = "\n".join([
        "// Common C++20 primitive types and concepts for the modular LBPK codebase.",
        "#pragma once",
        "#include <array>",
        "#include <concepts>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstring>",
        "#include <span>",
        "#include <type_traits>",
        "",
        "namespace lbpk {",
        "using u8 = std::uint8_t;",
        "using u16 = std::uint16_t;",
        "using u32 = std::uint32_t;",
        "using u64 = std::uint64_t;",
        "using s8 = std::int8_t;",
        "using s16 = std::int16_t;",
        "using s32 = std::int32_t;",
        "using s64 = std::int64_t;",
        "using f32 = float;",
        "using f64 = double;",
        "using byte = std::byte;",
        "using GuestAddr = std::uint32_t;",
        "using ByteSpan = std::span<std::byte>;",
        "using ConstByteSpan = std::span<const std::byte>;",
        "",
        "struct Vec3 { f32 x{}; f32 y{}; f32 z{}; };",
        "struct Vec4 { f32 x{}; f32 y{}; f32 z{}; f32 w{}; };",
        "",
        "template <typename T>",
        "concept GuestPod = std::is_trivially_copyable_v<T>;",
        "",
        "[[nodiscard]] constexpr u32 align_up(u32 value, u32 alignment) noexcept {",
        "    return (value + alignment - 1U) & ~(alignment - 1U);",
        "}",
        "[[nodiscard]] constexpr u64 zext48(u32 v) noexcept { return static_cast<u64>(v); }",
        "[[nodiscard]] constexpr s64 sext48(s32 v) noexcept { return static_cast<s64>(v); }",
        "[[nodiscard]] constexpr u64 concat44(u32 hi, u32 lo) noexcept {",
        "    return (static_cast<u64>(hi) << 32) | static_cast<u64>(lo);",
        "}",
        "} // namespace lbpk",
        "",
    ])

    # Collect any DAT_xxxxxxxx and PTR_* guest globals referenced in Ghidra decompiled bodies
    dat_globals: set[str] = set()
    ptr_globals: set[str] = set()
    for dec in (decompiled_by_addr or {}).values():
        txt = dec.get("body") or dec.get("normalized_c") or ""
        dat_globals.update(re.findall(r"\bDAT_([0-9a-fA-F]{8})\b", txt))
        ptr_globals.update(re.findall(r"\bPTR_([A-Za-z0-9_]+)\b", txt))

    dat_lines = [
        "// Guest global addresses referenced by Ghidra-decompiled functions.",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "",
        "namespace lbpk::globals {",
    ]
    for hex_addr in sorted(dat_globals):
        dat_lines.append(f"inline std::uint32_t DAT_{hex_addr.lower()} = 0x{hex_addr.lower()}U;")
    for ptr_name in sorted(ptr_globals):
        dat_lines.append(f"inline std::uint32_t PTR_{ptr_name} = 0U;")
    dat_lines.extend(["} // namespace lbpk::globals", ""])
    files["include/lbpk/globals.hpp"] = "\n".join(dat_lines)

    files["include/lbpk/ghidra_bridge.hpp"] = "\n".join([
        "// C++20 safe pointer/address bridge helpers for Ghidra-decompiled code.",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "#include <bit>",
        "#include <cmath>",
        "#include <cstdint>",
        "#include <type_traits>",
        "",
        "namespace lbpk {",
        "template <typename T>",
        "[[nodiscard]] inline GuestAddr to_guest_addr(const T* ptr) noexcept {",
        "    return static_cast<GuestAddr>(reinterpret_cast<std::uintptr_t>(ptr));",
        "}",
        "template <typename T>",
        "[[nodiscard]] inline T* from_guest_addr(GuestAddr addr) noexcept {",
        "    return reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));",
        "}",
        "template <typename T, typename Addr>",
        "requires std::is_integral_v<Addr>",
        "[[nodiscard]] inline T& mem_at(Addr addr) noexcept {",
        "    return *reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));",
        "}",
        "template <typename T, typename Ptr>",
        "[[nodiscard]] inline T& mem_at(Ptr* ptr) noexcept {",
        "    return *reinterpret_cast<T*>(ptr);",
        "}",
        "template <typename T, typename Addr>",
        "requires std::is_integral_v<Addr>",
        "[[nodiscard]] inline T* ptr_cast(Addr addr) noexcept {",
        "    return reinterpret_cast<T*>(static_cast<std::uintptr_t>(addr));",
        "}",
        "template <typename T, typename Ptr>",
        "[[nodiscard]] inline T* ptr_cast(Ptr* ptr) noexcept {",
        "    return reinterpret_cast<T*>(ptr);",
        "}",
        "} // namespace lbpk",
        "[[nodiscard]] inline float SQRT(float x) noexcept { return std::sqrt(x); }",
        "[[nodiscard]] inline double SQRT(double x) noexcept { return std::sqrt(x); }",
        "template <typename T>",
        "[[nodiscard]] inline double SQRT(T x) noexcept { return std::sqrt(static_cast<double>(x)); }",
        "[[nodiscard]] inline float ROUND(float x) noexcept { return std::round(x); }",
        "[[nodiscard]] inline double ROUND(double x) noexcept { return std::round(x); }",
        "[[nodiscard]] inline float FLOOR(float x) noexcept { return std::floor(x); }",
        "[[nodiscard]] inline double FLOOR(double x) noexcept { return std::floor(x); }",
        "[[nodiscard]] inline float CEIL(float x) noexcept { return std::ceil(x); }",
        "[[nodiscard]] inline double CEIL(double x) noexcept { return std::ceil(x); }",
        "[[nodiscard]] inline float FABS(float x) noexcept { return std::fabs(x); }",
        "[[nodiscard]] inline double FABS(double x) noexcept { return std::fabs(x); }",
        "template <typename T>",
        "[[nodiscard]] inline auto ABS(T x) noexcept { return x < T(0) ? -x : x; }",
        "template <typename T>",
        "[[nodiscard]] inline lbpk::u32 LZCOUNT(T x) noexcept {",
        "    return static_cast<lbpk::u32>(std::countl_zero(static_cast<lbpk::u32>(x)));",
        "}",
        "",
    ])

    files["include/spu/spu_task.hpp"] = "\n".join([
        "// Shared C++20 SPU task context for ported SPU raw jobs and ELF images.",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "",
        "namespace lbpk::spu {",
        "struct SpuTaskContext {",
        "    lbpk::u32 image_id{0};",
        "    lbpk::u64 dma_ea{0};",
        "    lbpk::u32 ls_size{0};",
        "    lbpk::ByteSpan local_store{};",
        "",
        "    [[nodiscard]] constexpr bool is_valid() const noexcept {",
        "        return image_id != 0U && ls_size > 0U;",
        "    }",
        "};",
        "} // namespace lbpk::spu",
        "",
    ])

    files["include/platform/fs.hpp"] = "\n".join([
        "// Platform C++20 filesystem abstraction (replacing cellFs / sys_fs).",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "#include <string_view>",
        "",
        "namespace lbpk::platform::fs {",
        "struct FileHandle { lbpk::u64 fd{0}; bool valid() const noexcept { return fd != 0U; } };",
        "lbpk::s32 open(std::string_view path, FileHandle& out);",
        "lbpk::s32 read(FileHandle handle, lbpk::ByteSpan dst, lbpk::u64& bytes_read);",
        "lbpk::s32 close(FileHandle handle);",
        "} // namespace lbpk::platform::fs",
        "",
    ])

    files["include/platform/sync.hpp"] = "\n".join([
        "// Platform C++20 synchronization abstraction (replacing sys_event_flag / cellSync).",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "",
        "namespace lbpk::platform::sync {",
        "struct EventFlag { lbpk::u64 id{0}; lbpk::u64 pattern{0}; };",
        "lbpk::s32 set(EventFlag& flag, lbpk::u64 bitptn) noexcept;",
        "lbpk::s32 clear(EventFlag& flag, lbpk::u64 bitptn) noexcept;",
        "lbpk::s32 wait(EventFlag& flag, lbpk::u64 bitptn, lbpk::u32 mode) noexcept;",
        "} // namespace lbpk::platform::sync",
        "",
    ])

    files["include/platform/gfx.hpp"] = "\n".join([
        "// Platform C++20 graphics abstraction (replacing cellGcmSys / RSX).",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "",
        "namespace lbpk::platform::gfx {",
        "struct FlipRequest { lbpk::u32 buffer_id{0}; lbpk::u32 label_addr{0}; lbpk::u32 label_val{0}; };",
        "lbpk::s32 submit_flip(const FlipRequest& req) noexcept;",
        "} // namespace lbpk::platform::gfx",
        "",
    ])

    cmake_targets: dict[str, list[str]] = defaultdict(list)
    subdir_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"classes": 0, "functions": 0})
    header_only_classes = 0
    active_cpp20_count = 0

    # 1. Emit one .hpp per RTTI class, and .cpp only if the class has methods/constructors
    for raw_name, info in class_info.items():
        cls = info["cls"]
        leaf = info["leaf"]
        ns_parts = info["ns_parts"]
        sub = info["subdir"]
        base_raw = cls.get("base_name")
        base_info = class_info.get(base_raw) if base_raw else None

        hdr_lines = [
            f"// RTTI Class: {info['qual_name']} ({info['bucket']}/{info['mod']})",
            "#pragma once",
            '#include "lbpk/types.hpp"',
        ]
        if base_info:
            hdr_lines.append(f'#include "{base_info["hdr_inc"]}"')
        hdr_lines.append("")

        if base_raw and not base_info:
            b_ns, b_leaf = split_nested_class_name(base_raw)
            if not b_ns:
                hdr_lines.append(f"struct {b_leaf} {{ virtual ~{b_leaf}() = default; }};")
                hdr_lines.append("")

        for p in ns_parts:
            hdr_lines.append(f"namespace {p} {{")

        inherit = ""
        if base_info:
            inherit = f" : public {base_info['qual_name']}"
        elif base_raw:
            b_ns, b_leaf = split_nested_class_name(base_raw)
            if not b_ns:
                inherit = f" : public {b_leaf}"

        vt = vt_by_class.get(raw_name)
        slots = vt.get("slots", []) if vt else []
        fields = cls.get("fields", [])
        ctors = cls.get("constructors", [])
        # Walk full ancestor chain to find maximum inherited virtual slot count
        base_slot_count = 0
        walk = base_raw
        seen_bases: set[str] = set()
        while walk and walk not in seen_bases:
            seen_bases.add(walk)
            anc_vt = vt_by_class.get(walk)
            if anc_vt:
                base_slot_count = max(base_slot_count, len(anc_vt.get("slots", [])))
            anc_info = class_info.get(walk)
            walk = anc_info["cls"].get("base_name") if anc_info else None

        hdr_lines.append(f"struct {leaf}{inherit} {{")
        if not inherit:
            hdr_lines.append(f"    virtual ~{leaf}() = default;")
        for fld in fields:
            fname = f"field_{fld['offset'][2:]}"
            native_ft = to_native_cpp_type(f"lbpk::{fld['type']}")
            hdr_lines.append(f"    {native_ft} {fname}{{}}; // offset {fld['offset']} ({fld['size']} B)")
        for c_va in ctors:
            hdr_lines.append(f"    void ctor_{c_va[2:].lower()}(); // vtable init @ {c_va}")
        for slot in slots:
            fva = slot.get("func_va") or "pure_virtual"
            idx_s = slot["slot_index"]
            if inherit and idx_s < base_slot_count:
                hdr_lines.append(f"    void vslot_{idx_s}() override; // {fva}")
            else:
                hdr_lines.append(f"    virtual void vslot_{idx_s}(); // {fva}")
        hdr_lines.append("};")

        for p in reversed(ns_parts):
            hdr_lines.append(f"}} // namespace {p}")
        hdr_lines.append("")
        files[info["hdr_rel"]] = "\n".join(hdr_lines)

        subdir_counts[sub]["classes"] += 1
        subdir_counts[sub]["functions"] += len(slots) + len(ctors)

        if not slots and not ctors:
            header_only_classes += 1
            continue

        src_lines = [
            f'#include "{info["hdr_inc"]}"',
            "",
        ]
        for p in ns_parts:
            src_lines.append(f"namespace {p} {{")
        for c_va in ctors:
            src_lines.append(f"// constructor/vtable-init | guest_va: {c_va}")
            src_lines.append(f"void {leaf}::ctor_{c_va[2:].lower()}() {{")
            src_lines.append("    // TODO: decompile constructor")
            src_lines.append("}")
            src_lines.append("")
        for slot in slots:
            fva = slot.get("func_va")
            src_lines.append(f"// slot {slot['slot_index']} | guest_va: {fva or 'pure_virtual'}")
            src_lines.append(f"void {leaf}::vslot_{slot['slot_index']}() {{")
            src_lines.append("    // TODO: decompile virtual method")
            src_lines.append("}")
            src_lines.append("")
        for p in reversed(ns_parts):
            src_lines.append(f"}} // namespace {p}")
        files[info["src_rel"]] = "\n".join(src_lines)
        cmake_targets[cmake_target_for_src(info["src_rel"])].append(info["src_rel"])

    # 2. Plan module chunks & compute fixed-point direct-C++20 promotion set
    symbol_index_rows: list[tuple[str, str, str, str]] = []  # (addr, sym_name, module, src_rel)
    used_mod_stems: set[str] = set()
    seen_fn_names_by_ns: dict[str, set[str]] = defaultdict(set)
    planned_shards: list[tuple[str, str, str, str, str, str, list[dict[str, Any]], dict[str, str]]] = []
    fn_candidates: list[tuple[str, str, str, str, str, str]] = []  # (addr, ns_name, fn_name, ret_t, params_decl, body_text)
    cleaned_body_by_addr: dict[str, str] = {}
    inferred_name_by_addr: dict[str, str] = {}
    rtti_classes_map: dict[str, dict[str, Any]] = {
        c["name"]: c for c in (rtti_data or {}).get("classes", []) if c.get("name")
    }

    for (bucket, mod_name, unit_name), mod_funcs in sorted(funcs_by_mod.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or "")):
        sub, ns_name = module_subdir_and_ns(bucket, mod_name)
        base_stem = unit_name if unit_name else mod_name
        if f"{sub}/{base_stem}".lower() in used_mod_stems:
            base_stem = f"{mod_name}_{base_stem}"
        used_mod_stems.add(f"{sub}/{base_stem}".lower())

        chunks = cluster_functions_by_callgraph(mod_funcs, inv_by_addr, max_funcs_per_file)
        multi_shard = len(chunks) > 1
        seen_fn_names = seen_fn_names_by_ns[ns_name]

        for shard_idx, chunk in enumerate(chunks, start=1):
            if multi_shard:
                hub = pick_shard_hub_label(chunk, recovered_symbols, inv_by_addr)
                file_stem = f"{base_stem}_{hub}_{shard_idx:03d}" if hub else f"{base_stem}_{shard_idx:03d}"
            else:
                file_stem = base_stem
            fn_ident_map: dict[str, str] = {}
            for fn in chunk:
                addr = fn["address"]
                inv_entry = inv_by_addr.get(addr, {})
                sym_rec = (recovered_symbols or {}).get(addr, {})
                raw_name = sym_rec.get("name") or inv_entry.get("name") or f"sub_{addr[2:]}"
                if raw_name.startswith((".", "FUN_", "sub_", "func_")):
                    base_fn_name = f"fn_{addr[2:].lower()}"
                else:
                    base_fn_name = sanitize_ident(raw_name, "fn_")
                fn_name = base_fn_name
                if fn_name in seen_fn_names:
                    fn_name = f"{base_fn_name}_{addr[2:].lower()}"
                seen_fn_names.add(fn_name)
                fn_ident_map[addr] = fn_name
                dec = (decompiled_by_addr or {}).get(addr)
                body_text = (dec.get("body") or dec.get("normalized_c")) if dec else None
                parsed_sig = parse_clean_ghidra_signature(dec.get("normalized_signature", "")) if dec else None
                if body_text:
                    cur_params = parsed_sig[1] if parsed_sig else ""
                    body_text, cur_params = abi_and_pointers.cleanup_ppc_abi_artifacts(body_text, cur_params)
                    body_text = rewrite_ghidra_cpp20_exprs(body_text, cur_params)
                    if rtti_classes_map:
                        body_text = elf_data_and_rtti.unify_shared_obj_with_rtti(body_text, rtti_classes_map)
                    cleaned_body_by_addr[addr.lower()] = body_text
                    if raw_name.startswith((".", "FUN_", "sub_", "func_")):
                        inf = naming_and_thunks.infer_function_name_from_body(body_text, fn_name)
                        if inf:
                            inferred_name_by_addr[addr.lower()] = inf
                    if parsed_sig:
                        parsed_sig = (parsed_sig[0], cur_params)
                if parsed_sig and body_text:
                    fn_candidates.append((addr, ns_name, fn_name, parsed_sig[0], parsed_sig[1], body_text))
            planned_shards.append((bucket, mod_name, sub, ns_name, file_stem, f"{sub}/{file_stem}", chunk, fn_ident_map))

    declared_sigs: dict[str, tuple[str, str, str, str, int]] = {}
    for addr, ns_name, fn_name, ret_t, params_decl, _body_text in fn_candidates:
        param_count = 0 if not params_decl else len(params_decl.split(","))
        declared_sigs[addr.lower()] = (ns_name, fn_name, ret_t, params_decl, param_count)

    promoted_sigs: dict[str, tuple[str, str, str, str, int]] = {}
    body_by_addr: dict[str, str] = {}
    for addr, ns_name, fn_name, ret_t, params_decl, body_text in fn_candidates:
        key = addr.lower()
        if is_direct_cpp20_body_safe(ret_t, body_text, params_decl, promoted_sigs=declared_sigs):
            promoted_sigs[key] = declared_sigs[key]
            body_by_addr[key] = body_text

    # Static struct synthesis:
    # 1) Vec3/Vec4 concrete structs (already typed by synthesize_struct_for_body with sorted_fields == [])
    # 2) Real RTTI classes (merge fields directly into class_info[rtti_cls])
    # 3) Deduplicated shared structs in lbpk::structs
    rtti_class_by_addr: dict[str, str] = {}
    for cls in (rtti_data or {}).get("classes", []):
        cname = cls.get("name", "")
        if cname:
            for c_va in cls.get("constructors", []):
                rtti_class_by_addr[c_va.lower()] = cname
    for vt in (rtti_data or {}).get("vtables", []):
        cname = vt.get("class_name", "")
        if cname:
            for sl in vt.get("slots", []):
                if sl.get("func_va"):
                    rtti_class_by_addr[sl["func_va"].lower()] = cname

    called_hexes: set[str] = set()
    for btxt in body_by_addr.values():
        called_hexes.update(h.lower() for h in re.findall(r"\blbpk::[a-z0-9_]+::[a-z0-9_]+::fn_([0-9a-fA-F]{8})\b", btxt))

    rtti_extra_fields: dict[str, dict[int, tuple[str, str]]] = defaultdict(dict)
    rtti_existing_fields: dict[str, dict[int, str]] = {}
    for cname, cinfo in class_info.items():
        ef: dict[int, str] = {}
        for fld in cinfo["cls"].get("fields", []):
            off_v = int(fld["offset"], 16)
            ef[off_v] = to_native_cpp_type(f"lbpk::{fld['type']}")
        rtti_existing_fields[cname] = ef

    all_rtti_ns_parts = {p for ci in class_info.values() for p in ci["ns_parts"]}
    all_rtti_leafs = {ci["leaf"] for ci in class_info.values()}
    layout_to_name: dict[tuple[tuple[int, str, str], ...], str] = {}
    layout_defs: list[tuple[str, tuple[tuple[int, str, str], ...]]] = []
    rtti_hdr_includes_by_addr: dict[str, str] = {}
    rtti_fwd_decls: list[tuple[list[str], str]] = []
    seen_rtti_fwd: set[str] = set()

    for addr, ns_name, fn_name, ret_t, params_decl, _raw_b in fn_candidates:
        key = addr.lower()
        if key not in promoted_sigs or addr[2:].lower() in called_hexes:
            continue
        synth = synthesize_struct_for_body(addr, params_decl, body_by_addr[key])
        if not synth:
            continue
        new_params, new_body, sorted_fields = synth

        # Case 1: Concrete lbpk::Vec3 / lbpk::Vec4
        if not sorted_fields:
            body_by_addr[key] = new_body
            old_t = declared_sigs[key]
            updated_t = (old_t[0], old_t[1], old_t[2], new_params, old_t[4])
            declared_sigs[key] = updated_t
            promoted_sigs[key] = updated_t
            continue

        # Case 2: Real RTTI class (skip if class leaf collides with an RTTI namespace)
        rtti_cls = rtti_class_by_addr.get(key)
        if rtti_cls and rtti_cls in class_info:
            cinfo = class_info[rtti_cls]
            if cinfo["leaf"] in all_rtti_ns_parts or any(p in all_rtti_leafs for p in cinfo["ns_parts"]):
                cinfo = None  # fall back to SharedObj_ to avoid struct/namespace collision
        else:
            cinfo = None
        if rtti_cls and cinfo is not None:
            ex_map = rtti_existing_fields[rtti_cls]
            ext_map = rtti_extra_fields[rtti_cls]
            conflict = False
            for off, ft, _fname in sorted_fields:
                if off in ex_map and ex_map[off] != ft:
                    conflict = True
                    break
                if off in ext_map and ext_map[off][0] != ft:
                    conflict = True
                    break
            if not conflict:
                for off, ft, fname in sorted_fields:
                    if off not in ex_map:
                        ext_map[off] = (ft, fname)
                qual_rtti = cinfo["qual_name"]
                new_params_rtti = re.sub(r"\bAutoObj_[0-9a-fA-F]+\b", qual_rtti, new_params)
                body_by_addr[key] = new_body
                old_t = declared_sigs[key]
                updated_t = (old_t[0], old_t[1], old_t[2], new_params_rtti, old_t[4])
                declared_sigs[key] = updated_t
                promoted_sigs[key] = updated_t
                rtti_hdr_includes_by_addr[key] = cinfo["hdr_inc"]
                if rtti_cls not in seen_rtti_fwd:
                    seen_rtti_fwd.add(rtti_cls)
                    rtti_fwd_decls.append((cinfo["ns_parts"], cinfo["leaf"]))
                continue

        # Case 3: Deduplicated shared struct in lbpk::structs
        layout_key = tuple(sorted_fields)
        sname = layout_to_name.get(layout_key)
        if sname is None:
            if layout_key == (
                (0, "std::uint32_t", "field_0"),
                (4, "std::uint32_t", "field_4"),
                (8, "std::uint32_t", "field_8"),
                (12, "std::uint32_t", "field_c"),
            ):
                sname = "QuadWord"
            else:
                sname = f"SharedObj_{len(layout_defs) + 1:03d}"
            layout_to_name[layout_key] = sname
            layout_defs.append((sname, layout_key))
        qual_s = f"lbpk::structs::{sname}"
        new_params_s = re.sub(r"\bAutoObj_[0-9a-fA-F]+\b", qual_s, new_params)
        body_by_addr[key] = new_body
        old_t = declared_sigs[key]
        updated_t = (old_t[0], old_t[1], old_t[2], new_params_s, old_t[4])
        declared_sigs[key] = updated_t
        promoted_sigs[key] = updated_t

    # Inject newly discovered fields directly into real RTTI class headers
    for rtti_cls, ext_map in rtti_extra_fields.items():
        if not ext_map:
            continue
        cinfo = class_info[rtti_cls]
        htext = files[cinfo["hdr_rel"]]
        insert_pos = htext.find("\n};")
        if insert_pos != -1:
            extra_lines = [f"    {ft} {fname}{{}}; // recovered from active method" for _off, (ft, fname) in sorted(ext_map.items())]
            files[cinfo["hdr_rel"]] = htext[:insert_pos] + "\n" + "\n".join(extra_lines) + htext[insert_pos:]

    fwd_by_ns: dict[str, list[str]] = defaultdict(list)
    for key, (ns_name, fn_name, ret_t, params_decl, _pc) in sorted(declared_sigs.items()):
        fwd_by_ns[ns_name].append(f"{ret_t} {fn_name}({params_decl});")
    fwd_lines = [
        "// Forward declarations for all C++20-typed functions and shared structs.",
        "#pragma once",
        '#include "lbpk/types.hpp"',
        "",
    ]
    if layout_defs:
        fwd_lines.append("namespace lbpk::structs {")
        for sname, layout_key in layout_defs:
            fwd_lines.append(f"struct {sname} {{")
            for _off, ft, fname in layout_key:
                fwd_lines.append(f"    {ft} {fname}{{}};")
            fwd_lines.append("};")
        fwd_lines.append("} // namespace lbpk::structs")
        fwd_lines.append("")
    for ns_parts, leaf in sorted(rtti_fwd_decls, key=lambda x: ("::".join(x[0]), x[1])):
        for p in ns_parts:
            fwd_lines.append(f"namespace {p} {{")
        fwd_lines.append(f"struct {leaf};")
        for p in reversed(ns_parts):
            fwd_lines.append(f"}} // namespace {p}")
        fwd_lines.append("")
    for ns_name, decls in sorted(fwd_by_ns.items()):
        fwd_lines.append(f"namespace {ns_name} {{")
        fwd_lines.extend(decls)
        fwd_lines.append(f"}} // namespace {ns_name}")
        fwd_lines.append("")
    files["include/lbpk/forward_decls.hpp"] = "\n".join(fwd_lines)

    for bucket, mod_name, sub, ns_name, file_stem, _stem_key, chunk, fn_ident_map in planned_shards:
        hdr_rel = f"include/{sub}/{file_stem}.hpp"
        hdr_inc = f"{sub}/{file_stem}.hpp"
        src_rel = f"src/{sub}/{file_stem}.cpp"

        hdr_lines = [
            f"// Module: {sub}/{file_stem} ({len(chunk)} functions)",
            "#pragma once",
            '#include "lbpk/types.hpp"',
            "",
            f"namespace {ns_name} {{",
        ]
        needs_fwd_decls = False
        for fn in chunk:
            addr = fn["address"]
            fn_name = fn_ident_map[addr]
            sym_rec = (recovered_symbols or {}).get(addr, {})
            if sym_rec.get("name"):
                symbol_index_rows.append((addr, fn_name, f"{bucket}/{mod_name}", src_rel))
            decl_sig = declared_sigs.get(addr.lower())
            if decl_sig:
                if "lbpk::structs::" in decl_sig[3] or addr.lower() in rtti_hdr_includes_by_addr:
                    needs_fwd_decls = True
                hdr_lines.append(f"{decl_sig[2]} {fn_name}({decl_sig[3]}); // {addr} ({fn.get('range_bytes', 0)} B)")
            else:
                hdr_lines.append(f"void {fn_name}(); // {addr} ({fn.get('range_bytes', 0)} B)")
        if needs_fwd_decls:
            hdr_lines.insert(3, '#include "lbpk/forward_decls.hpp"')
        hdr_lines.append(f"}} // namespace {ns_name}")
        hdr_lines.append("")
        files[hdr_rel] = "\n".join(hdr_lines)

        extra_rtti_incs = sorted({rtti_hdr_includes_by_addr[fn["address"].lower()] for fn in chunk if fn["address"].lower() in rtti_hdr_includes_by_addr})
        src_lines = [
            f'#include "{hdr_inc}"',
            '#include "lbpk/ghidra_bridge.hpp"',
            '#include "lbpk/globals.hpp"',
            '#include "lbpk/forward_decls.hpp"',
            *[f'#include "{inc}"' for inc in extra_rtti_incs],
            "",
            "using namespace lbpk::globals;",
            "",
            f"namespace {ns_name} {{",
            "",
        ]
        for fn in chunk:
            addr = fn["address"]
            fn_name = fn_ident_map[addr]
            inv_entry = inv_by_addr.get(addr, {})
            callers = inv_entry.get("callers") or []
            callees = inv_entry.get("callees") or []
            ev = "; ".join(fn.get("evidence") or [])
            src_lines.append(f"// address: {addr} | size: {fn.get('range_bytes', 0)} B | confidence: {fn.get('confidence')}")
            if ev:
                src_lines.append(f"// evidence: {ev}")
            if callers or callees:
                src_lines.append(f"// callers: {len(callers)} | callees: {len(callees)}")
            dec = (decompiled_by_addr or {}).get(addr)
            body_text = cleaned_body_by_addr.get(addr.lower()) or ((dec.get("body") or dec.get("normalized_c")) if dec else None)
            inf_name = inferred_name_by_addr.get(addr.lower())
            if inf_name:
                src_lines.append(f"// inferred_name: {inf_name}")
            promo = promoted_sigs.get(addr.lower())
            if promo and body_text:
                body_text = body_by_addr[addr.lower()]
                ptr_vars = re.findall(
                    r"\b(?:void|bool|char|short|int|long|float|double|std::u?int(?:8|16|32|64)_t|AutoObj_[0-9a-fA-F]+)\s*\*+\s*([A-Za-z_][A-Za-z0-9_]*)\b",
                    promo[3] + "\n" + body_text,
                )
                if ptr_vars:
                    p_alt = "|".join(re.escape(p) for p in sorted(set(ptr_vars)))
                    body_text = re.sub(rf"(?<![*\w.])\b({p_alt})\s*(==|!=)\s*0\b(?!\.)", r"\1 \2 nullptr", body_text)
                    body_text = re.sub(rf"(?<![\w.])0\s*(==|!=)\s*({p_alt})\b(?!->|\[)", r"nullptr \1 \2", body_text)
                active_cpp20_count += 1
                clean_params = []
                body_no_comments = re.sub(r"/\*.*?\*/", " ", body_text, flags=re.DOTALL)
                body_no_comments = re.sub(r"//[^\n]*", "", body_no_comments)
                for p_part in [x.strip() for x in promo[3].split(",") if x.strip()]:
                    p_ident_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", p_part)
                    if p_ident_m and re.search(rf"\b{re.escape(p_ident_m.group(1))}\b", body_no_comments):
                        clean_params.append(p_part.removeprefix("[[maybe_unused]] "))
                    else:
                        clean_params.append(p_part)
                src_lines.append(f"{promo[2]} {fn_name}({', '.join(clean_params)}) {{")
                for dl in body_text.splitlines():
                    src_lines.append(f"    {dl}" if dl else "")
                src_lines.append("}")
            else:
                decl_sig = declared_sigs.get(addr.lower())
                if decl_sig:
                    src_lines.append(f"{decl_sig[2]} {fn_name}({decl_sig[3]}) {{")
                else:
                    src_lines.append(f"void {fn_name}() {{")
                if body_text:
                    if dec.get("normalized_signature"):
                        src_lines.append(f"    // ghidra_sig: {dec['normalized_signature']}")
                    src_lines.append("#if defined(LBPK_ENABLE_GHIDRA_DRAFT)")
                    for dl in body_text.splitlines():
                        src_lines.append(f"    {dl}" if dl else "")
                    src_lines.append("#else")
                    src_lines.append("    // TODO: port Ghidra draft above to native C++20")
                    if decl_sig and decl_sig[2] != "void":
                        src_lines.append("    return {};")
                    src_lines.append("#endif")
                else:
                    synth_body = naming_and_thunks.synthesize_leaf_or_thunk_cpp20(inv_entry) if inv_entry else None
                    if synth_body:
                        for sl in synth_body.splitlines():
                            src_lines.append(f"    {sl}" if sl else "")
                    else:
                        src_lines.append("    // TODO: decompile function body")
                src_lines.append("}")
            src_lines.append("")
        src_lines.append(f"}} // namespace {ns_name}")
        src_lines.append("")
        files[src_rel] = "\n".join(src_lines)
        cmake_targets[cmake_target_for_src(src_rel)].append(src_rel)
        subdir_counts[sub]["functions"] += len(chunk)

    # 3. Emit SPU task stubs sharing include/spu/spu_task.hpp
    spu_programs = (inventory or {}).get("spu_programs", [])
    for idx_spu, spu in enumerate(spu_programs):
        kind = spu.get("kind", "raw_job")
        sub = f"spu/{'raw_jobs' if kind == 'raw_job' else 'elf_images'}"
        label = sanitize_ident(spu.get("label") or f"spu_{idx_spu}", "spu_")
        fp = spu.get("fingerprint", "unknown")
        hdr_rel = f"include/{sub}/{label}.hpp"
        hdr_inc = f"{sub}/{label}.hpp"
        src_rel = f"src/{sub}/{label}.cpp"
        ns_spu = f"lbpk::spu::{label.lower()}"
        files[hdr_rel] = "\n".join([
            f"// SPU {kind}: {label} (fingerprint: {fp}, size: {spu.get('size_bytes', 0)} B)",
            "#pragma once",
            '#include "spu/spu_task.hpp"',
            "",
            f"namespace {ns_spu} {{",
            "void run_task([[maybe_unused]] lbpk::spu::SpuTaskContext& ctx);",
            f"}} // namespace {ns_spu}",
            "",
        ])
        files[src_rel] = "\n".join([
            f'#include "{hdr_inc}"',
            "",
            f"namespace {ns_spu} {{",
            f"// fingerprint: {fp} | image_id: {spu.get('image_id')} | status: {spu.get('lift_status')}",
            "void run_task([[maybe_unused]] lbpk::spu::SpuTaskContext& ctx) {",
            "    // TODO: port SPU workload to native C++ task",
            "}",
            f"}} // namespace {ns_spu}",
            "",
        ])
        cmake_targets[cmake_target_for_src(src_rel)].append(src_rel)
        subdir_counts[sub]["functions"] += 1

    # 4. Modular per-layer C++20 CMakeLists.txt
    cmake_lines = [
        "cmake_minimum_required(VERSION 3.20)",
        "project(LBPKDecompiledScaffold LANGUAGES CXX)",
        "set(CMAKE_CXX_STANDARD 20)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "set(CMAKE_CXX_EXTENSIONS OFF)",
        "",
    ]
    target_names = sorted(cmake_targets)
    for tgt in target_names:
        cmake_lines.append(f"add_library({tgt} STATIC")
        for s in sorted(cmake_targets[tgt]):
            cmake_lines.append(f"    {s}")
        cmake_lines.extend([
            ")",
            f"target_compile_features({tgt} PUBLIC cxx_std_20)",
            f"target_compile_options({tgt} PRIVATE $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Werror -Wsuggest-override>)",
            f"target_include_directories({tgt} PUBLIC ${{CMAKE_CURRENT_SOURCE_DIR}}/include)",
            "",
        ])
    cmake_lines.extend([
        "add_library(lbpk_decompiled_scaffold INTERFACE)",
        "target_link_libraries(lbpk_decompiled_scaffold INTERFACE",
    ])
    for tgt in target_names:
        cmake_lines.append(f"    {tgt}")
    cmake_lines.append(")")
    cmake_lines.append("")
    files["CMakeLists.txt"] = "\n".join(cmake_lines)

    total_sources = sum(len(v) for v in cmake_targets.values())
    summary = {
        "schema": "lbpk.cpp-scaffold-summary.v3",
        "subfolder_count": len(subdir_counts),
        "header_count": sum(1 for k in files if k.endswith(".hpp")),
        "source_count": total_sources,
        "header_only_classes": header_only_classes,
        "decompiled_bodies_injected": len(decompiled_by_addr or {}),
        "active_cpp20_bodies": active_cpp20_count,
        "cmake_targets": {k: len(v) for k, v in sorted(cmake_targets.items())},
        "total_classes_emitted": len(class_info),
        "total_function_stubs_emitted": sum(v["functions"] for v in subdir_counts.values()),
        "subfolders": [
            {"path": k, "classes": v["classes"], "functions": v["functions"]}
            for k, v in sorted(subdir_counts.items())
        ],
    }

    arch_lines = [
        "# LBPK Decompiled C++ Scaffold Architecture",
        "",
        f"- Subfolders: **{summary['subfolder_count']}**",
        f"- Headers (`.hpp`): **{summary['header_count']}**",
        f"- Sources (`.cpp`): **{summary['source_count']}** (sharded at max {max_funcs_per_file} functions/file)",
        f"- RTTI Classes: **{summary['total_classes_emitted']}** ({header_only_classes} header-only)",
        f"- Function / Method Stubs: **{summary['total_function_stubs_emitted']}**",
        f"- CMake Targets: **{len(target_names)}** (`{', '.join(target_names)}`)",
        "",
        "## Subfolders",
        "",
        "| Path | Classes | Functions / Methods |",
        "|---|---:|---:|",
    ]
    for row in summary["subfolders"]:
        arch_lines.append(f"| `{row['path']}` | {row['classes']} | {row['functions']} |")
    arch_lines.extend([
        "",
        "## Workflow",
        "1. Decompile a target module with `python3 tools/decompile_ppu_ghidra.py --module <Module>`.",
        "2. Port cleaned C++ bodies into `src/<subfolder>/<File>.cpp`.",
        "3. Register overrides in `lbpk::native::register_ppu_override` (`src/native/ppu_override.hpp`) to test live.",
        "",
    ])
    files["ARCHITECTURE.md"] = "\n".join(arch_lines)

    files[".clang-format"] = "\n".join([
        "BasedOnStyle: LLVM",
        "IndentWidth: 4",
        "ColumnLimit: 100",
        "NamespaceIndentation: None",
        "BreakBeforeBraces: Attach",
        "SortIncludes: CaseInsensitive",
        "",
    ])

    idx_lines = [
        "# Recovered Symbol Index",
        "",
        f"Total named non-vtable symbols indexed: **{len(symbol_index_rows)}**",
        "",
        "| Address | Symbol | Module | Source File |",
        "|---|---|---|---|",
    ]
    for addr, sname, mod, srel in sorted(symbol_index_rows):
        idx_lines.append(f"| `{addr}` | `{sname}` | `{mod}` | `{srel}` |")
    idx_lines.append("")
    files["SYMBOLS_INDEX.md"] = "\n".join(idx_lines)

    map_lines = [
        "# Module Architecture Map",
        "",
        "```mermaid",
        "flowchart LR",
        "    GAME[game/*] --> MW[middleware/*]",
        "    GAME --> PLAT[platform/*]",
        "    GAME --> SPU[spu/*]",
        "    MW --> PLAT",
        "    PLAT --> SDK[sdk/HLE_Imports]",
        "    GAME --> CRT[crt/*]",
        "```",
        "",
        "| Layer / Folder | Classes | Functions |",
        "|---|---:|---:|",
    ]
    for row in summary["subfolders"]:
        map_lines.append(f"| `{row['path']}` | {row['classes']} | {row['functions']} |")
    map_lines.append("")
    files["MODULE_MAP.md"] = "\n".join(map_lines)

    return {"summary": summary, "files": files}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classification", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--rtti", type=Path, default=root / "build/private/rtti_vtables.json")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--decompiled-dir", type=Path, default=root / "build/private/decompiled_ghidra")
    parser.add_argument("--symbols", type=Path, default=root / "build/private/recovered_symbols.json")
    parser.add_argument("--out-dir", type=Path, default=root / "build/private/decompiled_scaffold")
    parser.add_argument("--summary-out", type=Path, default=root / "docs/cpp_scaffold_summary.json")
    parser.add_argument("--max-funcs-per-file", type=int, default=250)
    parser.add_argument("--include-unknown", action="store_true")
    parser.add_argument("--format", action="store_true", help="Format generated C++ files with clang-format if installed")
    args = parser.parse_args()

    classification = json.loads(args.classification.read_text(encoding="utf-8"))
    rtti_data = json.loads(args.rtti.read_text(encoding="utf-8"))
    inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory.is_file() else None

    decompiled_by_addr: dict[str, dict[str, Any]] = {}
    if args.decompiled_dir.is_dir():
        for jf in sorted(args.decompiled_dir.glob("*.decompiled.json")):
            data = json.loads(jf.read_text(encoding="utf-8"))
            for item in data.get("functions", []):
                if item.get("address"):
                    decompiled_by_addr[item["address"]] = item

    recovered_symbols: dict[str, dict[str, Any]] = {}
    if args.symbols.is_file():
        sym_data = json.loads(args.symbols.read_text(encoding="utf-8"))
        for item in sym_data.get("symbols", []):
            if item.get("address"):
                recovered_symbols[item["address"]] = item

    result = build_scaffold(
        classification,
        rtti_data,
        inventory,
        decompiled_by_addr=decompiled_by_addr,
        recovered_symbols=recovered_symbols,
        include_unknown=args.include_unknown,
        max_funcs_per_file=args.max_funcs_per_file,
    )

    for rel_path, content in result["files"].items():
        dest = args.out_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8")

    if args.format:
        import shutil
        import subprocess
        cf = shutil.which("clang-format")
        if cf:
            cpp_files = [
                str(args.out_dir / rel)
                for rel in result["files"]
                if rel.endswith((".hpp", ".cpp"))
            ]
            # Format in batches to stay well within ARG_MAX
            for i in range(0, len(cpp_files), 200):
                subprocess.run([cf, "-i", *cpp_files[i : i + 200]], check=True)

    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
