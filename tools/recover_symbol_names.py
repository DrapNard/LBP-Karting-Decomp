#!/usr/bin/env python3
"""Deterministic PPU symbol name & source-unit recovery from HLE NIDs, registry, and strings.

Recovers human-readable function names and original `.cpp` translation-unit
groupings from:
  1. Verified HLE NID names (`hle_module_boundaries.json`) + direct 1-callee wrappers
  2. Consolidated semantic registry (`ppu_symbols.consolidated.json`)
  3. Direct `.cpp`/`.h` source paths, `Class::Method`, and assert strings in `EBOOT.elf`
  4. Conservative local translation-unit propagation (<= 4 KB within same module)

Detailed private output is written to `build/private/recovered_symbols.json`,
and a public-safe aggregate summary to `docs/recovered_symbols_summary.json`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.classify_ppu_modules import (
    extract_function_strings,
    index_rodata_strings,
    parse_elf32_opd_toc_and_sections,
)

CPP_PATH_RE = re.compile(r"([A-Za-z0-9_]+)\.(?:cpp|c|cc|cxx|h|hpp)(?:\((\d+)\))?", re.I)
CLASS_METHOD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})::([A-Za-z_~][A-Za-z0-9_]{1,})\b")
BRACKET_CLASS_RE = re.compile(r"^\[([A-Za-z_][A-Za-z0-9_]{2,32})\]")
IDENT_RE = re.compile(r"[^A-Za-z0-9_]")


def clean_symbol_part(text: str) -> str:
    """Normalize a string fragment into a valid C++ identifier part."""
    cleaned = IDENT_RE.sub("_", text).strip("_")
    cleaned = re.sub(r"_+", "_", cleaned)
    return cleaned


def infer_name_from_strings(addr: str, strings: list[str]) -> tuple[str | None, str | None, str | None]:
    """Infer (function_name, source_unit, evidence) from strings referenced by a function."""
    short_addr = addr[2:].lower()
    source_unit: str | None = None
    for s in strings:
        m_cpp = CPP_PATH_RE.search(s)
        if m_cpp:
            unit = clean_symbol_part(m_cpp.group(1))
            if unit and len(unit) >= 3:
                source_unit = unit
                line_no = m_cpp.group(2)
                if line_no:
                    return f"{unit}_L{line_no}_{short_addr}", unit, s[:120]
                return f"{unit}_{short_addr}", unit, s[:120]

    for s in strings:
        m_cm = CLASS_METHOD_RE.search(s)
        if m_cm:
            cls = clean_symbol_part(m_cm.group(1))
            meth = clean_symbol_part(m_cm.group(2))
            if cls and meth:
                return f"{cls}__{meth}_{short_addr}", cls, s[:120]

    for s in strings:
        m_br = BRACKET_CLASS_RE.search(s.strip())
        if m_br:
            tag = clean_symbol_part(m_br.group(1))
            if tag:
                return f"{tag}_{short_addr}", None, s[:120]

    for s in strings:
        # Match concise identifier-like strings (Component, Manager, Controller, etc.)
        s_strip = s.strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]{4,48}$", s_strip):
            part = clean_symbol_part(s_strip)
            return f"{part}_{short_addr}", None, s_strip

    return None, source_unit, None


def extract_dispatch_table_symbols(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    str_by_va: dict[int, str],
    known_vas: set[int],
) -> dict[str, str]:
    """Extract {func_addr: symbol_name} from [string_ptr, opd_ptr] tables in ELF."""
    import struct
    toc_base = elf_info.get("toc_base", 0)
    if not toc_base:
        return {}
    opd_to_fn: dict[int, int] = {}
    for sv, so, ss in elf_info["loads"]:
        if (sv, so, ss) in elf_info["text_ranges"]:
            continue
        ch = elf_bytes[so : so + ss]
        for i in range(0, len(ch) - 8, 4):
            fn, tc = struct.unpack_from(">II", ch, i)
            if tc == toc_base and fn in known_vas:
                opd_to_fn[sv + i] = fn

    found: dict[str, str] = {}
    for sv, so, ss in elf_info["loads"]:
        if (sv, so, ss) in elf_info["text_ranges"]:
            continue
        ch = elf_bytes[so : so + ss]
        for i in range(0, len(ch) - 8, 4):
            w0, w1 = struct.unpack_from(">II", ch, i)
            if w0 in str_by_va and w1 in opd_to_fn:
                s = str_by_va[w0]
                if re.match(r"^[A-Za-z_][A-Za-z0-9_:]{2,50}$", s):
                    fn_va = opd_to_fn[w1]
                    addr_str = f"0x{fn_va:08X}"
                    if addr_str not in found:
                        found[addr_str] = f"tbl_{clean_symbol_part(s.replace('::', '__'))}_{fn_va:08x}"
    return found


def extract_trivial_leaf_names(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    funcs_sorted: list[tuple[int, int, dict[str, Any]]],
) -> dict[str, tuple[str, str]]:
    """Detect trivial PPC getters, setters, and constant-return leaf functions."""
    import struct
    va_to_off = elf_info["va_to_off"]
    max_off = len(elf_bytes)
    leaves: dict[str, tuple[str, str]] = {}

    for va_start, size_hint, fn in funcs_sorted:
        if not fn.get("ghidra_analyzed") or size_hint > 16 or size_hint < 8:
            continue
        off = va_to_off(va_start)
        if off is None or off + 8 > max_off:
            continue
        w0, w1 = struct.unpack_from(">II", elf_bytes, off)
        short = f"{va_start:08x}"
        if w1 == 0x4E800020:  # 2-insn leaf ending in blr
            op0 = (w0 >> 26) & 0x3F
            rd0 = (w0 >> 21) & 0x1F
            ra0 = (w0 >> 16) & 0x1F
            imm0 = w0 & 0xFFFF
            simm0 = imm0 - 0x10000 if (imm0 & 0x8000) else imm0
            if op0 == 32 and rd0 == 3 and ra0 == 3 and 0 <= simm0 < 0x1000:  # lwz r3, d(r3)
                leaves[fn["address"]] = (f"get_field_{simm0:x}_{short}", f"lwz r3, 0x{simm0:x}(r3); blr")
            elif op0 == 48 and rd0 == 1 and ra0 == 3 and 0 <= simm0 < 0x1000:  # lfs f1, d(r3)
                leaves[fn["address"]] = (f"get_f32_field_{simm0:x}_{short}", f"lfs f1, 0x{simm0:x}(r3); blr")
            elif op0 == 36 and rd0 == 4 and ra0 == 3 and 0 <= simm0 < 0x1000:  # stw r4, d(r3)
                leaves[fn["address"]] = (f"set_field_{simm0:x}_{short}", f"stw r4, 0x{simm0:x}(r3); blr")
            elif op0 == 14 and rd0 == 3 and ra0 == 0:  # li r3, simm
                tag = f"neg{-simm0}" if simm0 < 0 else str(simm0)
                leaves[fn["address"]] = (f"const_ret_{tag}_{short}", f"li r3, {simm0}; blr")
    return leaves


def recover_symbols(
    ppu_functions: list[dict[str, Any]],
    classification: dict[str, Any],
    hle_imports: dict[str, str],
    registry_symbols: dict[str, str],
    strings_by_addr: dict[str, list[str]],
    dispatch_symbols: dict[str, str] | None = None,
    leaf_symbols: dict[str, tuple[str, str]] | None = None,
    unit_window_bytes: int = 4096,
) -> dict[str, Any]:
    """Recover symbol names and translation-unit groupings for PPU functions."""
    clf_by_addr = {fn["address"]: fn for fn in classification.get("functions", [])}
    records: list[dict[str, Any]] = []
    by_addr: dict[str, dict[str, Any]] = {}

    # Pass 1: Direct sources (registry, HLE NID, dispatch tables, strings, trivial leaves)
    for fn in ppu_functions:
        addr = fn["address"]
        va = int(addr, 16)
        clf_entry = clf_by_addr.get(addr, {})
        name: str | None = None
        source_unit: str | None = None
        kind = "unnamed"
        evidence: str | None = None

        if addr in hle_imports and hle_imports[addr]:
            name = clean_symbol_part(hle_imports[addr])
            kind = "hle_nid"
            evidence = f"NID:{hle_imports[addr]}"
        elif addr in registry_symbols and registry_symbols[addr]:
            name = clean_symbol_part(registry_symbols[addr].replace("::", "__"))
            kind = "semantic_registry"
            evidence = f"registry:{registry_symbols[addr]}"
        elif dispatch_symbols and addr in dispatch_symbols:
            name = dispatch_symbols[addr]
            kind = "dispatch_table"
            evidence = f"table:{name}"
        elif addr in strings_by_addr:
            inferred_name, unit, ev = infer_name_from_strings(addr, strings_by_addr[addr])
            if inferred_name:
                name = inferred_name
                source_unit = unit
                kind = "string_assert" if unit else "string_ident"
                evidence = ev
        elif leaf_symbols and addr in leaf_symbols:
            name, evidence = leaf_symbols[addr]
            kind = "trivial_leaf"

        rec = {
            "address": addr,
            "va": va,
            "bucket": clf_entry.get("bucket", "unknown"),
            "module": clf_entry.get("module", "unknown"),
            "name": name,
            "source_unit": source_unit,
            "kind": kind,
            "evidence": evidence,
            "callees": fn.get("callees") or [],
        }
        records.append(rec)
        by_addr[addr] = rec

    # Pass 2: Iterative multi-hop callee/caller & middleware wrapper naming (up to 3 hops)
    mw_prefix = {"Havok": "Physics", "Wwise": "Audio", "Scaleform": "UI", "Bink": "Video"}
    callers_by_addr: dict[str, list[str]] = {}
    for rec in records:
        for c in rec["callees"]:
            callers_by_addr.setdefault(c, []).append(rec["address"])

    for hop in range(8):
        updates: list[tuple[dict[str, Any], str, str, str]] = []
        for rec in records:
            if rec["name"] is not None:
                continue
            callees = rec["callees"]
            short = rec["address"][2:].lower()
            if hop == 0 and len(callees) == 1 and callees[0] in hle_imports:
                hle_name = clean_symbol_part(hle_imports[callees[0]])
                if hle_name:
                    updates.append((rec, f"wrap_{hle_name}_{short}", "hle_wrapper", f"calls {hle_name}"))
                    continue
            if callees:
                named_callees = [by_addr[c]["name"] for c in callees if c in by_addr and by_addr[c]["name"]]
                if len(named_callees) == 1:
                    base_n = re.sub(r"_[0-9a-f]{8}$", "", named_callees[0])[:36]
                    updates.append((rec, f"helper_{base_n}_{short}", "callee_helper", f"calls {named_callees[0]}"))
                    continue
                if rec["bucket"] == "game":
                    mw_hits = {
                        mw_prefix[by_addr[c]["module"]]
                        for c in callees
                        if c in by_addr and by_addr[c]["module"] in mw_prefix
                    }
                    if len(mw_hits) == 1:
                        pfx = next(iter(mw_hits))
                        updates.append((rec, f"{pfx}_bridge_{short}", "middleware_wrapper", f"bridges {pfx}"))
                        continue
            # Caller-based naming for unnamed leaf helpers with a unique named caller
            callers = callers_by_addr.get(rec["address"], [])
            named_callers = [by_addr[c]["name"] for c in callers if c in by_addr and by_addr[c]["name"]]
            if len(named_callers) == 1:
                base_n = re.sub(r"_[0-9a-f]{8}$", "", named_callers[0])[:36]
                updates.append((rec, f"sub_{base_n}_{short}", "caller_helper", f"called by {named_callers[0]}"))

        if not updates:
            break
        for rec, new_name, new_kind, new_ev in updates:
            rec["name"] = new_name
            rec["kind"] = new_kind
            rec["evidence"] = new_ev

    # Pass 3: Propagate source_unit between bounded neighbors in the same (bucket, module)
    records.sort(key=lambda r: r["va"])
    unit_indices = [i for i, r in enumerate(records) if r["source_unit"] is not None]
    for pos in range(len(unit_indices) - 1):
        i_l = unit_indices[pos]
        i_r = unit_indices[pos + 1]
        if i_r - i_l <= 1:
            continue
        left, right = records[i_l], records[i_r]
        if (
            left["source_unit"] == right["source_unit"]
            and left["bucket"] == right["bucket"]
            and left["module"] == right["module"]
            and (right["va"] - left["va"]) <= unit_window_bytes
        ):
            for k in range(i_l + 1, i_r):
                if records[k]["source_unit"] is None and records[k]["module"] == left["module"]:
                    records[k]["source_unit"] = left["source_unit"]
                    if records[k]["name"] is None:
                        records[k]["name"] = f"{left['source_unit']}_{records[k]['address'][2:].lower()}"
                        records[k]["kind"] = "unit_locality"
                        records[k]["evidence"] = f"bounded unit {left['source_unit']}"

    kind_counts = Counter(r["kind"] for r in records)
    named_count = sum(1 for r in records if r["name"] is not None)
    unit_count = sum(1 for r in records if r["source_unit"] is not None)
    unique_units = len({r["source_unit"] for r in records if r["source_unit"]})

    summary = {
        "schema": "lbpk.recovered-symbols-summary.v1",
        "total_functions": len(records),
        "named_functions": named_count,
        "functions_with_source_unit": unit_count,
        "unique_source_units": unique_units,
        "kind_counts": dict(kind_counts.most_common()),
    }
    return {
        "summary": summary,
        "symbols": [
            {
                "address": r["address"],
                "name": r["name"],
                "source_unit": r["source_unit"],
                "kind": r["kind"],
                "evidence": r["evidence"],
            }
            for r in records
            if r["name"] is not None or r["source_unit"] is not None
        ],
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--classification", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--hle", type=Path, default=root / "build/analysis/hle_module_boundaries.json")
    parser.add_argument("--registry", type=Path, default=root / "registry/ppu_symbols.consolidated.json")
    parser.add_argument("--decompiled-dir", type=Path, default=root / "build/private/decompiled_ghidra")
    parser.add_argument("--private-out", type=Path, default=root / "build/private/recovered_symbols.json")
    parser.add_argument("--summary-out", type=Path, default=root / "docs/recovered_symbols_summary.json")
    args = parser.parse_args()

    inv = json.loads(args.inventory.read_text(encoding="utf-8"))
    clf = json.loads(args.classification.read_text(encoding="utf-8"))
    hle = json.loads(args.hle.read_text(encoding="utf-8"))
    hle_imports = {
        item["address"]: item["name"]
        for item in hle.get("import_functions", [])
        if item.get("address") and item.get("name")
    }
    reg_symbols: dict[str, str] = {}
    if args.registry.is_file():
        reg = json.loads(args.registry.read_text(encoding="utf-8"))
        for item in reg.get("symbols", []):
            if item.get("address") and item.get("name"):
                reg_symbols[item["address"]] = item["name"]

    elf_bytes = args.elf.read_bytes()
    elf_info = parse_elf32_opd_toc_and_sections(elf_bytes)
    str_ranges = list(elf_info["rodata_ranges"]) + [
        (v, o, s) for v, o, s in elf_info["loads"] if (v, o, s) not in elf_info["text_ranges"]
    ]
    str_by_va = index_rodata_strings(elf_bytes, str_ranges)
    funcs_sorted = sorted(
        ((int(fn["address"], 16), int(fn.get("range_bytes") or 4), fn) for fn in inv["ppu_functions"]),
        key=lambda x: x[0],
    )
    strings_by_addr = extract_function_strings(elf_bytes, elf_info, str_by_va, funcs_sorted)
    if args.decompiled_dir.is_dir():
        for jf in sorted(args.decompiled_dir.glob("*.decompiled.json")):
            ddata = json.loads(jf.read_text(encoding="utf-8"))
            for item in ddata.get("functions", []):
                addr = item.get("address")
                txt = item.get("normalized_c") or ""
                if addr and txt:
                    found_strs = re.findall(r'"([^"\\]{4,140})"', txt)
                    if found_strs:
                        strings_by_addr.setdefault(addr, []).extend(found_strs)
    known_vas = {int(fn["address"], 16) for fn in inv["ppu_functions"]}
    dispatch_symbols = extract_dispatch_table_symbols(elf_bytes, elf_info, str_by_va, known_vas)
    leaf_symbols = extract_trivial_leaf_names(elf_bytes, elf_info, funcs_sorted)

    res = recover_symbols(
        inv["ppu_functions"],
        clf,
        hle_imports,
        reg_symbols,
        strings_by_addr,
        dispatch_symbols=dispatch_symbols,
        leaf_symbols=leaf_symbols,
    )
    args.private_out.parent.mkdir(parents=True, exist_ok=True)
    args.private_out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(res["summary"], indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
