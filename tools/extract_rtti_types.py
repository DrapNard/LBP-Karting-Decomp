#!/usr/bin/env python3
"""Deterministic Itanium C++ RTTI, inheritance, and vtable extractor for EBOOT.elf.

Recovers:
  1. Mangled RTTI type_info name strings (<len><Ident> and N<len><Ident>...E)
  2. type_info structs and single-inheritance edges (__si_class_type_info)
  3. Vtables and virtual function slots (resolving .opd descriptors -> .text VAs)
  4. Domain/provenance breakdown (Havok, Wwise, Scaleform, Game/UFG, etc.)

Detailed per-class addresses and slots are written to `build/private/rtti_vtables.json`
and a C++ header scaffold to `build/private/recovered_types.hpp`. A public-safe
aggregate summary (counts only) is written to `docs/rtti_types_summary.json`.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from tools.classify_ppu_modules import classify_strings, parse_elf32_opd_toc_and_sections

TOP_LEVEL_RTTI_RE = re.compile(rb"^([1-9][0-9]*)([A-Za-z_][A-Za-z0-9_]*)$")


def demangle_itanium_type_name(mangled: str) -> str | None:
    """Demangle basic Itanium C++ type_info names (<len><Name> or N...E)."""
    if not mangled:
        return None
    if not mangled.startswith("N"):
        m = re.match(r"^([1-9][0-9]*)([A-Za-z_][A-Za-z0-9_]*)$", mangled)
        if not m or int(m.group(1)) != len(m.group(2)):
            return None
        return m.group(2)

    if not mangled.endswith("E"):
        return None
    pos = 1
    parts: list[str] = []
    end = len(mangled) - 1
    while pos < end:
        # Skip optional CV qualifiers at start of nested name (K, V, r)
        while pos < end and mangled[pos] in ("K", "V", "r") and not parts:
            pos += 1
        m_len = re.match(r"([1-9][0-9]*)", mangled[pos:end])
        if not m_len:
            return None
        length = int(m_len.group(1))
        pos += len(m_len.group(1))
        if pos + length > end:
            return None
        parts.append(mangled[pos : pos + length])
        pos += length
    if not parts:
        return None
    return "::".join(parts)


def extract_rtti_and_vtables(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    known_func_addrs: set[int] | None = None,
) -> dict[str, Any]:
    """Extract RTTI type_info, inheritance, and vtables from EBOOT.elf."""
    va_to_off = elf_info["va_to_off"]
    rodata_ranges = elf_info["rodata_ranges"]
    text_ranges = elf_info["text_ranges"]
    loads = elf_info["loads"]

    def is_text_va(va: int) -> bool:
        if known_func_addrs and va in known_func_addrs:
            return True
        return any(v <= va < v + s for v, _o, s in text_ranges)

    def resolve_code_ptr(va: int) -> int | None:
        """Resolve either a direct .text VA or a 32-bit OPD [fn_va, toc_va] descriptor."""
        if va == 0:
            return 0  # pure virtual / null slot
        if known_func_addrs and va in known_func_addrs:
            return va
        if is_text_va(va):
            return va
        # Try 32-bit OPD descriptor
        off = va_to_off(va)
        if off is not None and off + 8 <= len(elf_bytes):
            fn_va, toc_va = struct.unpack_from(">II", elf_bytes, off)
            if toc_va and is_text_va(fn_va):
                return fn_va
        return None

    # 1. Scan .rodata for valid Itanium RTTI name strings
    rtti_names_by_va: dict[int, tuple[str, str]] = {}  # va -> (mangled, demangled)
    str_pat = re.compile(rb"[\x21-\x7e]{3,200}\x00")
    for va, foff, fsz in rodata_ranges:
        chunk = elf_bytes[foff : foff + fsz]
        for m in str_pat.finditer(chunk):
            raw = m.group()[:-1].decode("ascii", "ignore")
            demangled = demangle_itanium_type_name(raw)
            if demangled:
                rtti_names_by_va[va + m.start()] = (raw, demangled)

    # 2. Locate type_info structs: [ti_vtable, name_ptr, (optional base_ti_ptr)]
    type_infos: dict[int, dict[str, Any]] = {}
    for va, foff, fsz in rodata_ranges:
        chunk = elf_bytes[foff : foff + fsz]
        for i in range(4, len(chunk) - 4, 4):
            name_ptr = struct.unpack_from(">I", chunk, i)[0]
            if name_ptr in rtti_names_by_va:
                ti_va = va + i - 4
                mangled, demangled = rtti_names_by_va[name_ptr]
                type_infos[ti_va] = {
                    "ti_va": f"0x{ti_va:08x}",
                    "ti_va_int": ti_va,
                    "mangled": mangled,
                    "name": demangled,
                    "base_ti_va": None,
                    "base_name": None,
                    "vtables": [],
                }

    # 3. Recover single-inheritance edges (__si_class_type_info: [vtable, name_ptr, base_ti_ptr])
    inheritance_edges = 0
    for ti_va, ti in type_infos.items():
        off = va_to_off(ti_va + 8)
        if off is not None and off + 4 <= len(elf_bytes):
            maybe_base = struct.unpack_from(">I", elf_bytes, off)[0]
            if maybe_base in type_infos and maybe_base != ti_va:
                ti["base_ti_va"] = f"0x{maybe_base:08x}"
                ti["base_name"] = type_infos[maybe_base]["name"]
                inheritance_edges += 1

    # 4. Locate vtables: [offset_to_top (signed int32), ti_ptr, slot_0, slot_1, ...]
    vtables: list[dict[str, Any]] = []
    for seg_va, seg_off, seg_sz in loads:
        chunk = elf_bytes[seg_off : seg_off + seg_sz]
        for i in range(4, len(chunk) - 8, 4):
            ti_ptr = struct.unpack_from(">I", chunk, i)[0]
            if ti_ptr not in type_infos:
                continue
            # Filter out type_info-to-base_type_info pointers:
            # A real vtable has offset_to_top (usually <= 0 and small, e.g. -4096..0)
            # followed by at least 1 valid code pointer (.text or .opd) at i+4.
            offset_to_top = struct.unpack_from(">i", chunk, i - 4)[0]
            if not (-65536 <= offset_to_top <= 0):
                continue

            slots: list[dict[str, Any]] = []
            j = i + 4
            non_null_slots = 0
            while j + 4 <= len(chunk) and len(slots) < 256:
                raw_ptr = struct.unpack_from(">I", chunk, j)[0]
                if raw_ptr in type_infos:
                    break
                resolved = resolve_code_ptr(raw_ptr)
                if resolved is None:
                    break
                if resolved != 0:
                    non_null_slots += 1
                slots.append({
                    "slot_index": len(slots),
                    "raw_ptr": f"0x{raw_ptr:08x}",
                    "func_va": f"0x{resolved:08x}" if resolved else None,
                })
                j += 4

            if non_null_slots >= 1:
                vt_va = seg_va + i + 4
                ti = type_infos[ti_ptr]
                vt_entry = {
                    "vtable_va": f"0x{vt_va:08x}",
                    "offset_to_top": offset_to_top,
                    "class_name": ti["name"],
                    "base_name": ti["base_name"],
                    "slot_count": len(slots),
                    "non_null_slots": non_null_slots,
                    "slots": slots,
                }
                vtables.append(vt_entry)
                ti["vtables"].append(vt_entry["vtable_va"])

    # Classify recovered classes by domain (Havok, Wwise, Scaleform, Game, etc.)
    domain_counts: Counter[str] = Counter()
    for ti in type_infos.values():
        matched = classify_strings([ti["name"]])
        domain = f"{matched[0]}:{matched[1]}" if matched else "unknown:unknown"
        ti["domain"] = domain
        domain_counts[domain] += 1

    unique_virtual_funcs = {
        slot["func_va"]
        for vt in vtables
        for slot in vt["slots"]
        if slot["func_va"] is not None
    }

    summary = {
        "schema": "lbpk.rtti-types-summary.v1",
        "rtti_name_strings": len(rtti_names_by_va),
        "type_info_count": len(type_infos),
        "inheritance_edges": inheritance_edges,
        "vtable_count": len(vtables),
        "total_vtable_slots": sum(vt["slot_count"] for vt in vtables),
        "unique_virtual_functions": len(unique_virtual_funcs),
        "domain_counts": dict(domain_counts.most_common()),
    }

    # 5. Recover member fields (this + offset) from virtual methods of each class
    classes_list = [
        {k: v for k, v in ti.items() if k != "ti_va_int"}
        for ti in sorted(type_infos.values(), key=lambda x: x["ti_va_int"])
    ]
    recover_class_fields(elf_bytes, elf_info, classes_list, vtables)
    # 6. Recover constructors/destructors referencing each class's primary vtable VA
    recover_vtable_constructors(elf_bytes, elf_info, classes_list, vtables, known_func_addrs or set())
    total_fields = sum(len(c.get("fields", [])) for c in classes_list)
    total_ctors = sum(len(c.get("constructors", [])) for c in classes_list)
    summary["total_recovered_fields"] = total_fields
    summary["total_recovered_constructors"] = total_ctors

    return {
        "summary": summary,
        "classes": classes_list,
        "vtables": vtables,
    }


def recover_vtable_constructors(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    classes: list[dict[str, Any]],
    vtables: list[dict[str, Any]],
    known_func_addrs: set[int],
) -> None:
    """Find functions that reference a class's vtable VA (constructors/destructors)."""
    if not known_func_addrs:
        return
    va_to_off = elf_info["va_to_off"]
    toc_base = elf_info.get("toc_base", 0)
    max_off = len(elf_bytes)

    vt_va_to_class: dict[int, str] = {}
    for vt in vtables:
        if vt.get("offset_to_top") == 0:
            vt_va_to_class[int(vt["vtable_va"], 16)] = vt["class_name"]
    if not vt_va_to_class:
        return

    ctors_by_class: dict[str, list[str]] = {}
    funcs_sorted = sorted(known_func_addrs)
    for idx, va_start in enumerate(funcs_sorted):
        gap = (funcs_sorted[idx + 1] - va_start) if idx + 1 < len(funcs_sorted) else 256
        scan_bytes = max(4, min(gap, 1024))
        off = va_to_off(va_start)
        if off is None or off + scan_bytes > max_off:
            continue
        words = struct.unpack_from(f">{scan_bytes // 4}I", elf_bytes, off)
        reg_hi: dict[int, int] = {}
        matched_classes: set[str] = set()
        for w in words:
            op = (w >> 26) & 0x3F
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            imm = w & 0xFFFF
            simm = imm - 0x10000 if (imm & 0x8000) else imm
            if op == 15 and ra == 0:
                reg_hi[rd] = (simm << 16) & 0xFFFFFFFF
            elif op == 15 and ra == 2 and toc_base:
                reg_hi[rd] = (toc_base + (simm << 16)) & 0xFFFFFFFF
            elif op == 14 and ra in reg_hi:
                target = (reg_hi[ra] + simm) & 0xFFFFFFFF
                if target in vt_va_to_class:
                    matched_classes.add(vt_va_to_class[target])
                reg_hi[rd] = target
            elif op == 24 and rd in reg_hi:
                target = (reg_hi[rd] | imm) & 0xFFFFFFFF
                if target in vt_va_to_class:
                    matched_classes.add(vt_va_to_class[target])
                reg_hi[ra] = target
            elif op == 32 and ra == 2 and toc_base:
                toc_off = va_to_off((toc_base + simm) & 0xFFFFFFFF)
                if toc_off is not None and toc_off + 4 <= max_off:
                    target = struct.unpack_from(">I", elf_bytes, toc_off)[0]
                    if target in vt_va_to_class:
                        matched_classes.add(vt_va_to_class[target])
        for cname in matched_classes:
            ctors_by_class.setdefault(cname, []).append(f"0x{va_start:08x}")

    for cls in classes:
        cls["constructors"] = ctors_by_class.get(cls["name"], [])


PPC_MEM_OPS: dict[int, tuple[str, int]] = {
    32: ("u32", 4),   # lwz
    34: ("u8", 1),    # lbz
    36: ("u32", 4),   # stw
    38: ("u8", 1),    # stb
    40: ("u16", 2),   # lhz
    42: ("s16", 2),   # lha
    44: ("u16", 2),   # sth
    48: ("f32", 4),   # lfs
    50: ("f64", 8),   # lfd
    52: ("f32", 4),   # stfs
    54: ("f64", 8),   # stfd
    58: ("u64", 8),   # ld
    62: ("u64", 8),   # std
}


def recover_class_fields(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    classes: list[dict[str, Any]],
    vtables: list[dict[str, Any]],
    max_scan_words: int = 80,
) -> None:
    """Infer member field offsets & types from `this` (r3) accesses in vtable methods."""
    va_to_off = elf_info["va_to_off"]
    max_off = len(elf_bytes)
    vt_by_class: dict[str, list[dict[str, Any]]] = {}
    for vt in vtables:
        if vt.get("offset_to_top") == 0:
            vt_by_class.setdefault(vt["class_name"], []).append(vt)

    for cls in classes:
        fields_by_off: dict[int, tuple[str, int]] = {}
        for vt in vt_by_class.get(cls["name"], []):
            for slot in vt.get("slots", []):
                fva_str = slot.get("func_va")
                if not fva_str:
                    continue
                off = va_to_off(int(fva_str, 16))
                if off is None or off + 4 > max_off:
                    continue
                avail = min(max_scan_words, (max_off - off) // 4)
                words = struct.unpack_from(f">{avail}I", elf_bytes, off)
                this_regs: set[int] = {3}
                for w in words:
                    op = (w >> 26) & 0x3F
                    rd = (w >> 21) & 0x1F
                    ra = (w >> 16) & 0x1F
                    if op == 18:  # b / bl: stop tracking volatile r3 across calls
                        if w & 1:
                            this_regs.discard(3)
                        continue
                    if w == 0x4E800020:  # blr
                        break
                    # mr rA, rS (or rA, rS, rS -> op=31, xo=444)
                    if op == 31 and ((w >> 1) & 0x3FF) == 444:
                        rb = (w >> 11) & 0x1F
                        if rd == rb and rd in this_regs:
                            this_regs.add(ra)
                        else:
                            this_regs.discard(ra)
                        continue
                    if op in PPC_MEM_OPS and ra in this_regs:
                        disp = w & 0xFFFF
                        if disp & 0x8000:
                            continue  # negative offset
                        if op in (58, 62):
                            disp &= ~3
                        if 4 <= disp < 0x4000:
                            ftype, fsz = PPC_MEM_OPS[op]
                            if disp not in fields_by_off or fsz > fields_by_off[disp][1]:
                                fields_by_off[disp] = (ftype, fsz)
                    # If rd is overwritten by a load/addi, drop from this_regs (unless ra==rd)
                    if op in (14, 15, 32, 34, 40, 42, 58) and rd in this_regs:
                        this_regs.discard(rd)

        # Merge 3 or 4 contiguous f32 fields into Vec3 / Vec4
        sorted_offs = sorted(fields_by_off)
        merged_fields: list[dict[str, Any]] = []
        idx_o = 0
        while idx_o < len(sorted_offs):
            o = sorted_offs[idx_o]
            t, s = fields_by_off[o]
            if t == "f32" and idx_o + 2 < len(sorted_offs):
                if (
                    fields_by_off.get(o + 4) == ("f32", 4)
                    and fields_by_off.get(o + 8) == ("f32", 4)
                ):
                    if fields_by_off.get(o + 12) == ("f32", 4):
                        merged_fields.append({"offset": f"0x{o:x}", "offset_int": o, "type": "Vec4", "size": 16})
                        idx_o += 4
                        continue
                    merged_fields.append({"offset": f"0x{o:x}", "offset_int": o, "type": "Vec3", "size": 12})
                    idx_o += 3
                    continue
            merged_fields.append({"offset": f"0x{o:x}", "offset_int": o, "type": t, "size": s})
            idx_o += 1

        cls["fields"] = merged_fields
        cls["estimated_size"] = max((f["offset_int"] + f["size"] for f in merged_fields), default=4)


def render_cpp_header(rtti_data: dict[str, Any]) -> str:
    """Render a clean C++ header scaffold from recovered RTTI classes & vtables."""
    lines = [
        "// Auto-generated RTTI & vtable scaffold from EBOOT.elf (for analysis/decompilation).",
        "#pragma once",
        "#include <cstdint>",
        "",
    ]
    vt_by_class: dict[str, list[dict[str, Any]]] = {}
    for vt in rtti_data["vtables"]:
        if vt["offset_to_top"] == 0:
            vt_by_class.setdefault(vt["class_name"], []).append(vt)

    seen_names: set[str] = set()
    for cls in rtti_data["classes"]:
        name = cls["name"]
        if "::" in name or name in seen_names:
            continue
        seen_names.add(name)
        base = cls["base_name"]
        inherit = f" : public {base}" if base and "::" not in base else ""
        vts = vt_by_class.get(name, [])
        lines.append(f"struct {name}{inherit} {{")
        if vts:
            for slot in vts[0]["slots"]:
                fn = slot["func_va"] or "pure_virtual"
                lines.append(f"    virtual void vslot_{slot['slot_index']}(); // {fn}")
        lines.append("};")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--private-out", type=Path, default=root / "build/private/rtti_vtables.json")
    parser.add_argument("--header-out", type=Path, default=root / "build/private/recovered_types.hpp")
    parser.add_argument("--summary-out", type=Path, default=root / "docs/rtti_types_summary.json")
    args = parser.parse_args()

    elf_bytes = args.elf.read_bytes()
    elf_info = parse_elf32_opd_toc_and_sections(elf_bytes)

    known_funcs: set[int] | None = None
    if args.inventory.is_file():
        inv = json.loads(args.inventory.read_text(encoding="utf-8"))
        known_funcs = {int(fn["address"], 16) for fn in inv.get("ppu_functions", [])}

    result = extract_rtti_and_vtables(elf_bytes, elf_info, known_funcs)

    args.private_out.parent.mkdir(parents=True, exist_ok=True)
    args.private_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    args.header_out.parent.mkdir(parents=True, exist_ok=True)
    args.header_out.write_text(render_cpp_header(result), encoding="utf-8")

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8")

    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
