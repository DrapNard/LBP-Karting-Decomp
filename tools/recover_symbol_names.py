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
        # Match concise identifier-like strings (Component, Manager, Controller, etc.)
        s_strip = s.strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]{4,48}$", s_strip):
            part = clean_symbol_part(s_strip)
            return f"{part}_{short_addr}", None, s_strip

    return None, source_unit, None


def recover_symbols(
    ppu_functions: list[dict[str, Any]],
    classification: dict[str, Any],
    hle_imports: dict[str, str],
    registry_symbols: dict[str, str],
    strings_by_addr: dict[str, list[str]],
    unit_window_bytes: int = 4096,
) -> dict[str, Any]:
    """Recover symbol names and translation-unit groupings for PPU functions."""
    clf_by_addr = {fn["address"]: fn for fn in classification.get("functions", [])}
    inv_by_addr = {fn["address"]: fn for fn in ppu_functions}
    records: list[dict[str, Any]] = []
    by_addr: dict[str, dict[str, Any]] = {}

    # Pass 1: Direct sources (registry, HLE NID, strings)
    for fn in ppu_functions:
        addr = fn["address"]
        va = int(addr, 16)
        short_addr = addr[2:].lower()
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
        elif addr in strings_by_addr:
            inferred_name, unit, ev = infer_name_from_strings(addr, strings_by_addr[addr])
            if inferred_name:
                name = inferred_name
                source_unit = unit
                kind = "string_assert" if unit else "string_ident"
                evidence = ev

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

    # Pass 2: Direct HLE wrapper naming (functions whose only callee is a named HLE import)
    for rec in records:
        if rec["name"] is not None:
            continue
        callees = rec["callees"]
        if len(callees) == 1 and callees[0] in hle_imports:
            hle_name = clean_symbol_part(hle_imports[callees[0]])
            if hle_name:
                rec["name"] = f"wrap_{hle_name}_{rec['address'][2:].lower()}"
                rec["kind"] = "hle_wrapper"
                rec["evidence"] = f"calls {hle_name}"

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

    res = recover_symbols(inv["ppu_functions"], clf, hle_imports, reg_symbols, strings_by_addr)
    args.private_out.parent.mkdir(parents=True, exist_ok=True)
    args.private_out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(res["summary"], indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
