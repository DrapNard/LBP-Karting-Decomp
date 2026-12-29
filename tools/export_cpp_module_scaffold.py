#!/usr/bin/env python3
"""Export an organized, class-split, modular C++ project scaffold from PPU modules & RTTI.

Reads:
  - `build/private/ppu_module_classification.json`
  - `build/private/rtti_vtables.json`
  - `build/analysis/code_inventory.json` (optional, for callers/callees/names)

Writes under `build/private/decompiled_scaffold/`:
  - `include/lbpk/types.hpp`
  - One `.hpp` + `.cpp` per RTTI class, organized into clean subfolders:
      * `middleware/havok/{core,physics,animation,ai,scene,serialize}/<Class>.hpp|.cpp`
      * `game/classes/<Class>.hpp|.cpp`
  - Module-level files for non-vtable / classified functions:
      * `game/gamelibs/UFG_Kart2.{hpp,cpp}`, `game/gamelibs/UFG_Netcode.{hpp,cpp}`
      * `middleware/{bink,wwise,havok}/<Module>.{hpp,cpp}`
      * `sdk/{HLE_Imports,RSX_Callback,Sony_CellSDK}.{hpp,cpp}`
  - `CMakeLists.txt`

And writes a public-safe aggregate summary to `docs/cpp_scaffold_summary.json`.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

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
    """Convert a module label like 'UFG.Kart2' or 'HLE.cellGcmSys' to 'UFG_Kart2'."""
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


def class_subdir(bucket: str, mod_name: str, class_name: str) -> str:
    """Return the relative subfolder under include/ and src/ for a given RTTI class."""
    if bucket == "middleware" and mod_name.lower() == "havok":
        return f"middleware/havok/{havok_subsystem_for_class(class_name)}"
    if bucket == "middleware":
        return f"middleware/{mod_name.lower()}"
    if bucket == "game":
        return "game/classes"
    return f"{bucket}/classes"


def module_subdir(bucket: str, mod_name: str) -> str:
    """Return the relative subfolder under include/ and src/ for module-level functions."""
    if bucket == "middleware":
        return f"middleware/{mod_name.lower()}"
    if bucket == "game":
        if mod_name.startswith("UFG_"):
            return f"game/{mod_name[4:].lower()}"
        return "game/gamelibs"
    return bucket


def topo_sort_classes(classes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Topologically sort RTTI classes so bases appear before derived classes."""
    by_name: dict[str, dict[str, Any]] = {}
    for cls in classes:
        name = cls["name"]
        if "::" in name or name in by_name:
            continue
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


def build_scaffold(
    classification: dict[str, Any],
    rtti_data: dict[str, Any],
    inventory: dict[str, Any] | None = None,
    include_unknown: bool = False,
) -> dict[str, Any]:
    """Build in-memory file contents for the class-split modular C++ scaffold."""
    inv_by_addr: dict[str, dict[str, Any]] = {}
    if inventory:
        for fn in inventory.get("ppu_functions", []):
            inv_by_addr[fn["address"]] = fn

    # Map RTTI classes & primary vtables (offset_to_top == 0)
    sorted_classes = topo_sort_classes(rtti_data.get("classes", []))
    vt_by_class: dict[str, dict[str, Any]] = {}
    vslot_addrs: set[str] = set()
    for vt in rtti_data.get("vtables", []):
        if vt.get("offset_to_top") == 0 and vt["class_name"] not in vt_by_class:
            vt_by_class[vt["class_name"]] = vt
            for slot in vt.get("slots", []):
                if slot.get("func_va"):
                    vslot_addrs.add(slot["func_va"])

    # Determine header path for every known RTTI class
    class_info: dict[str, dict[str, Any]] = {}
    for cls in sorted_classes:
        dom = cls.get("domain", "unknown:unknown")
        bucket, mod = dom.split(":", 1) if ":" in dom else ("unknown", "unknown")
        if bucket == "unknown":
            bucket, mod = "game", "Recovered_RTTI"
        else:
            mod = sanitize_module_filename(mod)
        cname = sanitize_ident(cls["name"], "cls_")
        sub = class_subdir(bucket, mod, cname)
        class_info[cls["name"]] = {
            "cls": cls,
            "cname": cname,
            "bucket": bucket,
            "mod": mod,
            "subdir": sub,
            "hdr_rel": f"include/{sub}/{cname}.hpp",
            "hdr_inc": f"{sub}/{cname}.hpp",
            "src_rel": f"src/{sub}/{cname}.cpp",
        }

    # Group non-vslot, non-subblock module functions by (bucket, module_group)
    funcs_by_mod: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for fn in classification.get("functions", []):
        if fn["address"] in vslot_addrs or fn.get("is_subblock"):
            continue  # Virtual slots live in class .cpp; subblocks belong to enclosing Ghidra fn
        bucket = fn["bucket"]
        module = fn["module"]
        if bucket == "unknown" and not include_unknown:
            continue
        if bucket == "sdk" and module.startswith("HLE."):
            module_group = "HLE_Imports"
        else:
            module_group = sanitize_module_filename(module)
        funcs_by_mod[(bucket, module_group)].append(fn)

    files: dict[str, str] = {}
    files["include/lbpk/types.hpp"] = "\n".join([
        "// Common primitive types for the modular LBPK C++ decompilation scaffold.",
        "#pragma once",
        "#include <cstdint>",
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
        "using GuestAddr = std::uint32_t;",
        "} // namespace lbpk",
        "",
    ])

    cmake_sources: list[str] = []
    subdir_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"classes": 0, "functions": 0})

    # 1. Emit one .hpp + .cpp per RTTI class
    for raw_name, info in class_info.items():
        cls = info["cls"]
        cname = info["cname"]
        sub = info["subdir"]
        base_raw = cls.get("base_name")
        base_info = class_info.get(base_raw) if base_raw else None

        hdr_lines = [
            f"// RTTI Class: {cname} ({info['bucket']}/{info['mod']})",
            "#pragma once",
            '#include "lbpk/types.hpp"',
        ]
        if base_info:
            hdr_lines.append(f'#include "{base_info["hdr_inc"]}"')
        hdr_lines.append("")

        if base_raw and not base_info and "::" not in base_raw:
            bname = sanitize_ident(base_raw, "cls_")
            hdr_lines.append(f"struct {bname} {{ virtual ~{bname}() = default; }};")
            hdr_lines.append("")

        inherit = ""
        if base_info:
            inherit = f" : public {base_info['cname']}"
        elif base_raw and "::" not in base_raw:
            inherit = f" : public {sanitize_ident(base_raw, 'cls_')}"

        vt = vt_by_class.get(raw_name)
        slots = vt.get("slots", []) if vt else []
        fields = cls.get("fields", [])
        hdr_lines.append(f"struct {cname}{inherit} {{")
        if not base_info and not (base_raw and "::" not in base_raw):
            hdr_lines.append(f"    virtual ~{cname}() = default;")
        for fld in fields:
            fname = f"field_{fld['offset'][2:]}"
            hdr_lines.append(f"    lbpk::{fld['type']} {fname}{{}}; // offset {fld['offset']} ({fld['size']} B)")
        for slot in slots:
            fva = slot.get("func_va") or "pure_virtual"
            hdr_lines.append(f"    virtual void vslot_{slot['slot_index']}(); // {fva}")
        hdr_lines.append("};")
        hdr_lines.append("")
        files[info["hdr_rel"]] = "\n".join(hdr_lines)

        src_lines = [
            f'#include "{info["hdr_inc"]}"',
            "",
        ]
        for slot in slots:
            fva = slot.get("func_va")
            src_lines.append(f"// slot {slot['slot_index']} | guest_va: {fva or 'pure_virtual'}")
            src_lines.append(f"void {cname}::vslot_{slot['slot_index']}() {{")
            src_lines.append("    // TODO: decompile virtual method")
            src_lines.append("}")
            src_lines.append("")
        files[info["src_rel"]] = "\n".join(src_lines)
        cmake_sources.append(info["src_rel"])
        subdir_counts[sub]["classes"] += 1
        subdir_counts[sub]["functions"] += len(slots)

    # 2. Emit module-level .hpp + .cpp for remaining functions
    for (bucket, mod_name), mod_funcs in sorted(funcs_by_mod.items()):
        sub = module_subdir(bucket, mod_name)
        ns_name = f"lbpk::{sanitize_ident(bucket)}::{sanitize_ident(mod_name).lower()}"
        hdr_rel = f"include/{sub}/{mod_name}.hpp"
        hdr_inc = f"{sub}/{mod_name}.hpp"
        src_rel = f"src/{sub}/{mod_name}.cpp"

        hdr_lines = [
            f"// Module: {sub}/{mod_name} ({len(mod_funcs)} non-vtable functions)",
            "#pragma once",
            '#include "lbpk/types.hpp"',
            "",
            f"namespace {ns_name} {{",
        ]
        seen_fn_names: set[str] = set()
        fn_ident_map: dict[str, str] = {}
        for fn in mod_funcs:
            addr = fn["address"]
            inv_entry = inv_by_addr.get(addr, {})
            raw_name = inv_entry.get("name") or f"sub_{addr[2:]}"
            if raw_name.startswith(".") or raw_name.startswith("FUN_") or raw_name.startswith("sub_"):
                base_fn_name = f"fn_{addr[2:].lower()}"
            else:
                base_fn_name = sanitize_ident(raw_name, "fn_")
            fn_name = base_fn_name
            if fn_name in seen_fn_names:
                fn_name = f"{base_fn_name}_{addr[2:].lower()}"
            seen_fn_names.add(fn_name)
            fn_ident_map[addr] = fn_name
            hdr_lines.append(f"void {fn_name}(); // {addr} ({fn.get('range_bytes', 0)} B)")
        hdr_lines.append(f"}} // namespace {ns_name}")
        hdr_lines.append("")
        files[hdr_rel] = "\n".join(hdr_lines)

        src_lines = [
            f'#include "{hdr_inc}"',
            "",
            f"namespace {ns_name} {{",
            "",
        ]
        for fn in mod_funcs:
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
            src_lines.append(f"void {fn_name}() {{")
            src_lines.append("    // TODO: decompile function body")
            src_lines.append("}")
            src_lines.append("")
        src_lines.append(f"}} // namespace {ns_name}")
        src_lines.append("")
        files[src_rel] = "\n".join(src_lines)
        cmake_sources.append(src_rel)
        subdir_counts[sub]["functions"] += len(mod_funcs)

    # 3. Emit SPU task stubs (raw_jobs + elf_images) from code_inventory['spu_programs']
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
            '#include "lbpk/types.hpp"',
            "",
            f"namespace {ns_spu} {{",
            "struct SpuTaskContext { lbpk::u32 image_id; lbpk::u64 dma_ea; lbpk::u32 ls_size; };",
            "void run_task(SpuTaskContext& ctx);",
            f"}} // namespace {ns_spu}",
            "",
        ])
        files[src_rel] = "\n".join([
            f'#include "{hdr_inc}"',
            "",
            f"namespace {ns_spu} {{",
            f"// fingerprint: {fp} | image_id: {spu.get('image_id')} | status: {spu.get('lift_status')}",
            "void run_task(SpuTaskContext& ctx) {",
            "    (void)ctx;",
            "    // TODO: port SPU workload to native C++ task",
            "}",
            f"}} // namespace {ns_spu}",
            "",
        ])
        cmake_sources.append(src_rel)
        subdir_counts[sub]["functions"] += 1

    cmake_lines = [
        "cmake_minimum_required(VERSION 3.16)",
        "project(LBPKDecompiledScaffold LANGUAGES CXX)",
        "set(CMAKE_CXX_STANDARD 17)",
        "set(CMAKE_CXX_STANDARD_REQUIRED ON)",
        "",
        "add_library(lbpk_decompiled_scaffold STATIC",
    ]
    for s in sorted(cmake_sources):
        cmake_lines.append(f"    {s}")
    cmake_lines.extend([
        ")",
        "target_include_directories(lbpk_decompiled_scaffold PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)",
        "",
    ])
    files["CMakeLists.txt"] = "\n".join(cmake_lines)

    summary = {
        "schema": "lbpk.cpp-scaffold-summary.v2",
        "subfolder_count": len(subdir_counts),
        "header_count": sum(1 for k in files if k.endswith(".hpp")),
        "source_count": len(cmake_sources),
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
        f"- Sources (`.cpp`): **{summary['source_count']}**",
        f"- RTTI Classes: **{summary['total_classes_emitted']}**",
        f"- Function / Method Stubs: **{summary['total_function_stubs_emitted']}**",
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

    return {"summary": summary, "files": files}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classification", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--rtti", type=Path, default=root / "build/private/rtti_vtables.json")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--out-dir", type=Path, default=root / "build/private/decompiled_scaffold")
    parser.add_argument("--summary-out", type=Path, default=root / "docs/cpp_scaffold_summary.json")
    parser.add_argument("--include-unknown", action="store_true")
    args = parser.parse_args()

    classification = json.loads(args.classification.read_text(encoding="utf-8"))
    rtti_data = json.loads(args.rtti.read_text(encoding="utf-8"))
    inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory.is_file() else None

    result = build_scaffold(classification, rtti_data, inventory, include_unknown=args.include_unknown)

    for rel_path, content in result["files"].items():
        dest = args.out_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8")

    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
