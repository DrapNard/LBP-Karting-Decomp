#!/usr/bin/env python3
"""Deterministic PPU module & provenance classifier (Game vs Middleware vs Sony SDK).

Separates the 58k+ PPU functions into provenance buckets (Sony/CellSDK HLE,
middleware such as Havok/Wwise/Scaleform/Bink/DemonWare, CRT/stdlib, and
UFG/LBPK game/engine code) using:
  1. HLE import boundaries (`hle_module_boundaries.json`)
  2. Consolidated semantic registry (`ppu_symbols.consolidated.json`)
  3. Direct .rodata string references extracted from `EBOOT.elf`
  4. Conservative call-graph & address-locality propagation

Detailed per-function output (containing guest addresses and strings) is written
to `build/private/ppu_module_classification.json`. A public-safe aggregate
summary (counts and byte totals only) can be written separately.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Ordered from most specific middleware/SDK to general game/CRT buckets.
STRING_CLASS_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("middleware", "Havok", re.compile(r"(?:\bHavok\b|\bhk[A-Z][A-Za-z0-9_]*|\bhk(?:ai|[pvaxm])[A-Z][A-Za-z0-9_]*|/HavokNav)", 0)),
    ("middleware", "Scaleform", re.compile(r"(?:\bScaleform\b|\bGFx[A-Za-z0-9_]*|\bGMemoryHeap|\bGFile\b|\b_level0\b|\bonSockXML\b|\bonMouseMove\b|\bonEnterFrame\b|\bASSetPropFlags\b|\b__proto__\b)", 0)),
    ("middleware", "Wwise", re.compile(r"(?:\bAK::|\bWwise\b|\bAk[A-Z][A-Za-z0-9_]*|N2AK\d+|AKPK|BKHD)", 0)),
    ("middleware", "Bink", re.compile(r"(?:\bBink[ _A-Z][A-Za-z0-9_]*|RAD Game Tools)", 0)),
    ("middleware", "DemonWare", re.compile(r"(?:\bDemonWare\b|\bbombd[A-Z][A-Za-z0-9_]*|\bbd[A-Z][A-Za-z0-9_]+)", 0)),
    ("game", "UFG.Net", re.compile(r"(?:package\\netcode\\|\\netcodesl\\|\bNetcode[A-Z]|\bLobby|\bMatchmaking|\bSession)", re.I)),
    ("game", "UFG.AI", re.compile(r"(?:\bAvoidance|\bAI[A-Z]|\bPathfind|\bNavMesh|\bBot[A-Z])", 0)),
    ("game", "UFG.Kart", re.compile(r"(?:\bKart[A-Z]|\bPod[A-Z]|ITEMCOLLISION_|\bDrift|\bBoost|\bWeapon|\bPowerup|\bVehicle)", 0)),
    ("game", "UFG.Track", re.compile(r"(?:Track$|Monster Islands|\bCheckpoint|\bLap[A-Z]|\bRace[A-Z])", 0)),
    ("game", "UFG.UI", re.compile(r"(?:\bScoring|\bHUD\b|\bMenu[A-Z]|ColourLayer|\bFrontend|\bPopup|\bDialog)", 0)),
    ("game", "UFG.Render", re.compile(r"(?:LightManager|ParticleEmitter|\bShader|\bMesh|\bCamera|\bShadow|\bViewport|DeltaStop)", 0)),
    ("game", "UFG.Animation", re.compile(r"(?:FacialAnim|\bAnim[A-Z]|\bSkeleton|\bBlendTree|\bPose)", 0)),
    ("game", "UFG.Lua", re.compile(r"(?:\bLua\b|CppToLua|\bScript[A-Z])", 0)),
    ("game", "UFG.Core", re.compile(r"(?:madscience\\project\\kart2|\bq[A-Z][A-Za-z0-9_]{2,}|\bUFG\b|Component$|Controller$|Manager$)", 0)),
    ("sdk", "Sony.CellSDK", re.compile(r"(?:\bcell[A-Z][A-Za-z0-9_]*|\bsce[A-Z][A-Za-z0-9_]*|\bsys_[a-z0-9_]+|\bSPURS\b)", 0)),
    ("crt", "CRT.Stdlib", re.compile(r"(?:\blibc\b|\bpthread|\bzlib\b|inflate |deflate |\bPNG\b|\bJPEG\b|__cxa_|std::)", 0)),
]

CONSERVATIVE_DOMAIN_MAP = {
    "Wwise": ("middleware", "Wwise"),
    "Bink": ("middleware", "Bink"),
    "Havok": ("middleware", "Havok"),
    "Scaleform": ("middleware", "Scaleform"),
    "DemonWare": ("middleware", "DemonWare"),
}


def parse_elf32_opd_toc_and_sections(elf_bytes: bytes) -> dict[str, Any]:
    """Parse ELF64 big-endian headers to locate .text, .rodata, .toc, and TOC base."""
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Not a valid ELF binary")

    e_entry = struct.unpack_from(">Q", elf_bytes, 24)[0]
    e_phoff, e_shoff = struct.unpack_from(">QQ", elf_bytes, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(">HHHHH", elf_bytes, 54)

    # Map PT_LOAD segments for VA <-> file offset conversion
    loads: list[tuple[int, int, int]] = []  # (vaddr, offset, filesz)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(">IIQQQQQQ", elf_bytes, off)
        if p_type == 1 and p_filesz > 0:
            loads.append((p_vaddr, p_offset, p_filesz))

    def va_to_off(va: int) -> int | None:
        for vaddr, foff, fsz in loads:
            if vaddr <= va < vaddr + fsz:
                return foff + (va - vaddr)
        return None

    sections: dict[str, tuple[int, int, int]] = {}
    if e_shoff and e_shnum and e_shstrndx < e_shnum:
        shstr_off, shstr_sz = struct.unpack_from(">QQ", elf_bytes, e_shoff + e_shstrndx * e_shentsize + 24)
        shstr = elf_bytes[shstr_off : shstr_off + shstr_sz]
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, _sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(">IIQQQQ", elf_bytes, off)
            name = shstr[sh_name:].split(b"\0", 1)[0].decode("ascii", "ignore")
            if sh_size > 0 and sh_addr > 0:
                sections[name] = (sh_addr, sh_offset, sh_size)

    # Determine TOC base from entry OPD (PS3 uses 32-bit [fn_va, toc_va] pairs)
    toc_base = 0
    entry_off = va_to_off(e_entry)
    if entry_off is not None and entry_off + 8 <= len(elf_bytes):
        w0, w1 = struct.unpack_from(">II", elf_bytes, entry_off)
        if w1 > 0x00010000:
            toc_base = w1

    # Locate read-only data ranges for string indexing.
    # On PS3 ELFs, .rodata is often packed inside a PF_R|PF_X PT_LOAD segment,
    # so prefer explicit .rodata section headers if present, else scan all PF_R PT_LOADs.
    text_ranges: list[tuple[int, int, int]] = []
    rodata_ranges: list[tuple[int, int, int]] = []
    if ".rodata" in sections:
        rodata_ranges.append(sections[".rodata"])
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(">IIQQQQQQ", elf_bytes, off)
        if p_type == 1 and p_filesz > 0:
            if p_flags & 0x1:  # PF_X
                text_ranges.append((p_vaddr, p_offset, p_filesz))
            if not rodata_ranges and (p_flags & 0x4):  # PF_R fallback
                rodata_ranges.append((p_vaddr, p_offset, p_filesz))
    if not rodata_ranges and sections:
        for name, rng in sections.items():
            if "rodata" in name or "rdata" in name:
                rodata_ranges.append(rng)
    # If section headers were stripped of names, scan all PF_R PT_LOAD segments
    if not rodata_ranges:
        rodata_ranges = list(loads)

    return {
        "toc_base": toc_base,
        "loads": loads,
        "text_ranges": text_ranges,
        "rodata_ranges": rodata_ranges,
        "va_to_off": va_to_off,
    }


def index_rodata_strings(elf_bytes: bytes, rodata_ranges: list[tuple[int, int, int]]) -> dict[int, str]:
    """Extract null-terminated ASCII strings from read-only and data ELF segments."""
    str_by_va: dict[int, str] = {}
    pattern = re.compile(rb"[\x20-\x7e]{5,240}\x00")
    for va, foff, fsz in rodata_ranges:
        chunk = elf_bytes[foff : foff + fsz]
        for m in pattern.finditer(chunk):
            str_by_va[va + m.start()] = m.group()[:-1].decode("ascii", "ignore")
    return str_by_va


def extract_compiler_helpers(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    funcs_sorted: list[tuple[int, int, dict[str, Any]]],
) -> set[str]:
    """Detect compiler-generated prologue/epilogue helpers (savegpr/restgpr/stack frames)."""
    va_to_off = elf_info["va_to_off"]
    max_off = len(elf_bytes)
    helpers: set[str] = set()
    for va_start, _sz, fn in funcs_sorted:
        off = va_to_off(va_start)
        if off is None or off + 8 > max_off:
            continue
        w0 = struct.unpack_from(">I", elf_bytes, off)[0]
        # std/stw/ld/lwz rN, -off(r1) at entry (negative stack displacement)
        op0 = (w0 >> 26) & 0x3F
        ra0 = (w0 >> 16) & 0x1F
        if op0 in (32, 36, 58, 62) and ra0 == 1 and (w0 & 0x8000):
            helpers.add(fn["address"])
    return helpers


def extract_function_strings(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    str_by_va: dict[int, str],
    funcs_sorted: list[tuple[int, int, dict[str, Any]]],
) -> dict[str, list[str]]:
    """Scan PPU instructions per function to resolve direct .rodata string references."""
    va_to_off = elf_info["va_to_off"]
    toc_base = elf_info["toc_base"]
    max_file_off = len(elf_bytes)
    refs_by_addr: dict[str, list[str]] = {}

    for idx, (va_start, size_hint, fn) in enumerate(funcs_sorted):
        # For functions without Ghidra range_bytes, bound scan by gap to next function (max 4096 B)
        if fn.get("range_bytes"):
            scan_bytes = int(fn["range_bytes"])
        elif idx + 1 < len(funcs_sorted):
            gap = funcs_sorted[idx + 1][0] - va_start
            scan_bytes = max(4, min(gap, 4096))
        else:
            scan_bytes = 64

        scan_words = scan_bytes // 4
        off = va_to_off(va_start)
        if off is None or scan_words <= 0 or off + scan_words * 4 > max_file_off:
            continue

        words = struct.unpack_from(f">{scan_words}I", elf_bytes, off)
        reg_hi: dict[int, int] = {}
        seen: list[str] = []
        seen_set: set[str] = set()

        def record(target_va: int) -> None:
            s = str_by_va.get(target_va)
            if s and s not in seen_set:
                seen_set.add(s)
                seen.append(s)

        for w in words:
            op = (w >> 26) & 0x3F
            rd = (w >> 21) & 0x1F
            ra = (w >> 16) & 0x1F
            imm = w & 0xFFFF
            simm = imm - 0x10000 if (imm & 0x8000) else imm

            if op == 15 and ra == 0:  # lis rD, simm
                reg_hi[rd] = (simm << 16) & 0xFFFFFFFF
            elif op == 15 and ra == 2 and toc_base:  # addis rD, r2, simm
                reg_hi[rd] = (toc_base + (simm << 16)) & 0xFFFFFFFF
            elif op == 14 and ra in reg_hi:  # addi rD, rA, simm
                target = (reg_hi[ra] + simm) & 0xFFFFFFFF
                record(target)
                reg_hi[rd] = target
            elif op == 24 and rd in reg_hi:  # ori rA, rS, uimm (rs in rd slot)
                target = (reg_hi[rd] | imm) & 0xFFFFFFFF
                record(target)
                reg_hi[ra] = target
            elif op == 32 and ra == 2 and toc_base:  # lwz rD, d(r2)
                toc_off = va_to_off((toc_base + simm) & 0xFFFFFFFF)
                if toc_off is not None and toc_off + 4 <= max_file_off:
                    record(struct.unpack_from(">I", elf_bytes, toc_off)[0])
            elif op == 32 and ra in reg_hi:  # lwz rD, d(rA) via TOC hi
                toc_va = (reg_hi[ra] + simm) & 0xFFFFFFFF
                if toc_base and abs(toc_va - toc_base) < 0x40000:
                    toc_off = va_to_off(toc_va)
                    if toc_off is not None and toc_off + 4 <= max_file_off:
                        record(struct.unpack_from(">I", elf_bytes, toc_off)[0])

        if seen:
            refs_by_addr[fn["address"]] = seen

    return refs_by_addr


def classify_strings(strings: list[str]) -> tuple[str, str, list[str]] | None:
    """Match a function's referenced strings against deterministic module rules."""
    votes: Counter[tuple[str, str]] = Counter()
    evidence: list[str] = []
    for s in strings:
        for bucket, module, pat in STRING_CLASS_RULES:
            if pat.search(s):
                votes[(bucket, module)] += 1
                if len(evidence) < 5:
                    evidence.append(s[:120])
                break
    if not votes:
        return None
    (bucket, module), _ = votes.most_common(1)[0]
    return bucket, module, evidence


def extract_non_rtti_vtable_clusters(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    known_func_addrs: set[int],
) -> list[list[str]]:
    """Find contiguous >=3-slot .opd/.text function pointer clusters in .rodata."""
    va_to_off = elf_info["va_to_off"]
    text_ranges = elf_info["text_ranges"]

    def is_text_va(va: int) -> bool:
        if va in known_func_addrs:
            return True
        return any(v <= va < v + s for v, _o, s in text_ranges)

    def resolve_opd_or_text(va: int) -> int | None:
        if va == 0:
            return None
        if va in known_func_addrs:
            return va
        off = va_to_off(va)
        if off is not None and off + 8 <= len(elf_bytes):
            fn_va, toc_va = struct.unpack_from(">II", elf_bytes, off)
            if toc_va and is_text_va(fn_va):
                return fn_va
        return None

    clusters: list[list[str]] = []
    # Scan both .rodata and writable .data/.toc segments for >=3-slot .opd/.text clusters
    scan_ranges = list(elf_info["rodata_ranges"]) + [
        (v, o, s) for v, o, s in elf_info["loads"] if (v, o, s) not in elf_info["text_ranges"]
    ]
    seen_ranges: set[tuple[int, int, int]] = set()
    for _va, foff, fsz in scan_ranges:
        if (_va, foff, fsz) in seen_ranges:
            continue
        seen_ranges.add((_va, foff, fsz))
        chunk = elf_bytes[foff : foff + fsz]
        cur: list[str] = []
        for i in range(0, len(chunk) - 4, 4):
            ptr = struct.unpack_from(">I", chunk, i)[0]
            fn_va = resolve_opd_or_text(ptr)
            if fn_va is not None:
                cur.append(f"0x{fn_va:08x}")
            else:
                if len(cur) >= 3:
                    clusters.append(cur)
                cur = []
        if len(cur) >= 3:
            clusters.append(cur)
    return clusters


def extract_elf_bl_edges(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    funcs_sorted: list[tuple[int, int, dict[str, Any]]],
) -> dict[str, list[str]]:
    """Extract direct PPC `bl` (LK=1) and tail-call `b` (LK=0) edges from EBOOT.elf."""
    va_to_off = elf_info["va_to_off"]
    max_off = len(elf_bytes)
    known_vas = {va for va, _sz, _fn in funcs_sorted}
    callees_by_addr: dict[str, list[str]] = defaultdict(list)

    for idx, (va_start, _sz, fn) in enumerate(funcs_sorted):
        if fn.get("range_bytes"):
            scan_bytes = int(fn["range_bytes"])
        elif idx + 1 < len(funcs_sorted):
            scan_bytes = max(4, min(funcs_sorted[idx + 1][0] - va_start, 4096))
        else:
            scan_bytes = 64

        scan_words = scan_bytes // 4
        off = va_to_off(va_start)
        if off is None or scan_words <= 0 or off + scan_words * 4 > max_off:
            continue

        words = struct.unpack_from(f">{scan_words}I", elf_bytes, off)
        seen: set[int] = set()
        for w_idx, w in enumerate(words):
            if ((w >> 26) & 0x3F) == 18:  # b / bl (both call and tail-call)
                aa = (w >> 1) & 1
                li = w & 0x03FFFFFC
                if li & 0x02000000:
                    li -= 0x04000000
                pc = va_start + w_idx * 4
                target = (li if aa else pc + li) & 0xFFFFFFFF
                # Ignore intra-function branches; keep calls/tail-calls to other known functions
                if target in known_vas and not (va_start <= target < va_start + scan_bytes) and target not in seen:
                    seen.add(target)
                    callees_by_addr[fn["address"]].append(f"0x{target:08x}")
    return dict(callees_by_addr)


def extract_elf_opd_refs(
    elf_bytes: bytes,
    elf_info: dict[str, Any],
    funcs_sorted: list[tuple[int, int, dict[str, Any]]],
) -> dict[str, list[str]]:
    """Extract indirect function/callback edges via .opd descriptors loaded in PPU code."""
    va_to_off = elf_info["va_to_off"]
    toc_base = elf_info["toc_base"]
    max_off = len(elf_bytes)
    known_vas = {va for va, _sz, _fn in funcs_sorted}
    text_ranges = elf_info["text_ranges"]

    def is_text_va(va: int) -> bool:
        if va in known_vas:
            return True
        return any(v <= va < v + s for v, _o, s in text_ranges)

    # Pre-index valid 32-bit OPD entries [fn_va, toc_va] in non-exec segments
    opd_to_fn: dict[int, int] = {}
    for seg_va, seg_off, seg_sz in elf_info["loads"]:
        if (seg_va, seg_off, seg_sz) in text_ranges:
            continue
        chunk = elf_bytes[seg_off : seg_off + seg_sz]
        for i in range(0, len(chunk) - 8, 4):
            fn_va, toc_va = struct.unpack_from(">II", chunk, i)
            if toc_va == toc_base and toc_base != 0 and fn_va in known_vas and is_text_va(fn_va):
                opd_to_fn[seg_va + i] = fn_va

    refs_by_addr: dict[str, list[str]] = defaultdict(list)
    for idx, (va_start, _sz, fn) in enumerate(funcs_sorted):
        if fn.get("range_bytes"):
            scan_bytes = int(fn["range_bytes"])
        elif idx + 1 < len(funcs_sorted):
            scan_bytes = max(4, min(funcs_sorted[idx + 1][0] - va_start, 4096))
        else:
            scan_bytes = 64
        scan_words = scan_bytes // 4
        off = va_to_off(va_start)
        if off is None or scan_words <= 0 or off + scan_words * 4 > max_off:
            continue

        words = struct.unpack_from(f">{scan_words}I", elf_bytes, off)
        reg_hi: dict[int, int] = {}
        seen: set[int] = set()

        def record_ptr(ptr_va: int) -> None:
            fn_va = opd_to_fn.get(ptr_va)
            if fn_va is None and ptr_va in known_vas:
                fn_va = ptr_va
            if fn_va and fn_va != va_start and fn_va not in seen:
                seen.add(fn_va)
                refs_by_addr[fn["address"]].append(f"0x{fn_va:08x}")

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
                record_ptr(target)
                reg_hi[rd] = target
            elif op == 24 and rd in reg_hi:
                target = (reg_hi[rd] | imm) & 0xFFFFFFFF
                record_ptr(target)
                reg_hi[ra] = target
            elif op == 32 and ra == 2 and toc_base:
                toc_off = va_to_off((toc_base + simm) & 0xFFFFFFFF)
                if toc_off is not None and toc_off + 4 <= max_off:
                    record_ptr(struct.unpack_from(">I", elf_bytes, toc_off)[0])
    return dict(refs_by_addr)


def classify_functions(
    ppu_functions: list[dict[str, Any]],
    hle_imports: dict[str, str],
    strings_by_addr: dict[str, list[str]],
    rtti_func_domains: dict[str, tuple[str, str, str]] | None = None,
    vtable_clusters: list[list[str]] | None = None,
    extra_bl_callees: dict[str, list[str]] | None = None,
    compiler_helpers: set[str] | None = None,
    locality_window_bytes: int = 16384,
    complete_fallback: bool = True,
) -> dict[str, Any]:
    """Classify all PPU functions into provenance buckets and modules."""
    records: list[dict[str, Any]] = []
    by_addr: dict[str, dict[str, Any]] = {}
    extra_callers: dict[str, list[str]] = defaultdict(list)
    if extra_bl_callees:
        for caller, c_list in extra_bl_callees.items():
            for callee in c_list:
                extra_callers[callee].append(caller)

    # Pass 1: Direct high-confidence evidence (HLE imports, registry, strings)
    for fn in ppu_functions:
        addr = fn["address"]
        va = int(addr, 16)
        size = int(fn.get("range_bytes") or 0)
        bucket = "unknown"
        module = "unknown"
        confidence = "unclassified"
        evidence: list[str] = []

        if addr in hle_imports:
            bucket = "sdk"
            module = f"HLE.{hle_imports[addr]}"
            confidence = "verified_hle"
            evidence = [f"ELF import stub for {hle_imports[addr]}"]
        elif fn.get("library_evidence") and fn["library_evidence"] in CONSERVATIVE_DOMAIN_MAP:
            bucket, module = CONSERVATIVE_DOMAIN_MAP[fn["library_evidence"]]
            confidence = "registry"
            evidence = [f"semantic_registry:{fn['library_evidence']}"]
        elif fn.get("category", "unknown").startswith("graphics.rsx"):
            bucket, module = "sdk", "RSX.Callback"
            confidence = "registry"
            evidence = [f"category:{fn['category']}"]
        elif fn.get("category", "unknown").startswith("media.bink"):
            bucket, module = "middleware", "Bink"
            confidence = "registry"
            evidence = [f"category:{fn['category']}"]
        elif rtti_func_domains and addr in rtti_func_domains:
            bucket, module, cls_name = rtti_func_domains[addr]
            confidence = "rtti_vtable"
            evidence = [f"vtable_slot:{cls_name}"]
        elif addr in strings_by_addr:
            matched = classify_strings(strings_by_addr[addr])
            if matched:
                bucket, module, evidence = matched
                confidence = "direct_string"

        merged_callees = list(dict.fromkeys((fn.get("callees") or []) + (extra_bl_callees.get(addr, []) if extra_bl_callees else [])))
        merged_callers = list(dict.fromkeys((fn.get("callers") or []) + extra_callers.get(addr, [])))
        rec = {
            "address": addr,
            "va": va,
            "range_bytes": size,
            "ghidra_analyzed": bool(fn.get("ghidra_analyzed", False)),
            "is_subblock": False,
            "bucket": bucket,
            "module": module,
            "confidence": confidence,
            "evidence": evidence,
            "callees": merged_callees,
            "callers": merged_callers,
        }
        records.append(rec)
        by_addr[addr] = rec

    records.sort(key=lambda r: r["va"])

    # Pass 0.5: Mark generated_only entries strictly inside an enclosing Ghidra function body
    cur_owner: dict[str, Any] | None = None
    cur_end = 0
    for rec in records:
        va = rec["va"]
        if not rec["ghidra_analyzed"] and cur_owner is not None and va < cur_end:
            rec["is_subblock"] = True
            if rec["bucket"] == "unknown":
                rec["confidence"] = "enclosing_subblock"
                rec["evidence"] = [f"inside Ghidra body {cur_owner['address']}"]
                rec["_enclosing"] = cur_owner
        if rec["ghidra_analyzed"] and rec["range_bytes"] > 0:
            if va + rec["range_bytes"] > cur_end:
                cur_end = va + rec["range_bytes"]
                cur_owner = rec

    # Pass 1.5: Non-RTTI vtable cluster propagation (all slots of a C++ vtable share the class/module)
    if vtable_clusters:
        for cluster in vtable_clusters:
            cluster_domains: Counter[tuple[str, str]] = Counter()
            for faddr in cluster:
                nb = by_addr.get(faddr)
                if nb and nb["bucket"] != "unknown" and nb["confidence"] != "verified_hle":
                    cluster_domains[(nb["bucket"], nb["module"])] += 1
            if len(cluster_domains) == 1:
                (b, m), cnt = cluster_domains.most_common(1)[0]
                if cnt >= 1:
                    for faddr in cluster:
                        nb = by_addr.get(faddr)
                        if nb and nb["bucket"] == "unknown":
                            nb["bucket"] = b
                            nb["module"] = m
                            nb["confidence"] = "inferred_vtable_cluster"
                            nb["evidence"] = [f"non-RTTI vtable cluster ({len(cluster)} slots, {cnt} seeded) -> {m}"]

    # Pass 2: Iterative multi-hop call-graph propagation (up to 6 hops, unanimous neighbors)
    for hop in range(6):
        min_neighbors = 2 if hop == 0 else 1
        changed = False
        updates: list[tuple[dict[str, Any], str, str, str, str]] = []
        for rec in records:
            if rec["bucket"] != "unknown":
                continue
            neighbor_domains: Counter[tuple[str, str]] = Counter()
            for nb_addr in rec["callees"] + rec["callers"]:
                nb = by_addr.get(nb_addr)
                if nb and nb["bucket"] != "unknown" and nb["confidence"] != "verified_hle":
                    neighbor_domains[(nb["bucket"], nb["module"])] += 1
            if len(neighbor_domains) == 1:
                (b, m), cnt = neighbor_domains.most_common(1)[0]
                if cnt >= min_neighbors:
                    updates.append((rec, b, m, "inferred_callgraph", f"unanimous callgraph hop {hop+1} ({cnt} neighbors) -> {m}"))
            elif len(neighbor_domains) >= 2:
                # Bridge rule: code connecting game+middleware or >=2 distinct middlewares is game orchestration
                buckets = {b for b, _m in neighbor_domains}
                mws = {m for b, m in neighbor_domains if b == "middleware"}
                if ("game" in buckets and "middleware" in buckets) or len(mws) >= 2:
                    updates.append((rec, "game", "UFG.Core", "inferred_callgraph_bridge", f"bridge across {sorted(m for _, m in neighbor_domains)}"))
        for rec, b, m, conf, ev in updates:
            rec["bucket"] = b
            rec["module"] = m
            rec["confidence"] = conf
            rec["evidence"] = [ev]
            changed = True
        if not changed:
            break

    # Pass 3: Translation-unit (.text address locality) smoothing (16KB, 32KB, then unbounded homogeneous)
    for window in (locality_window_bytes, locality_window_bytes * 2, None):
        classified_indices = [
            i for i, r in enumerate(records)
            if r["bucket"] != "unknown" and r["confidence"] != "inferred_locality"
        ] if window == locality_window_bytes else [
            i for i, r in enumerate(records) if r["bucket"] != "unknown"
        ]
        for pos in range(len(classified_indices) - 1):
            i_left = classified_indices[pos]
            i_right = classified_indices[pos + 1]
            if i_right - i_left <= 1:
                continue
            left = records[i_left]
            right = records[i_right]
            if left["bucket"] == right["bucket"] and left["module"] == right["module"]:
                if window is None or (right["va"] - left["va"] <= window):
                    for k in range(i_left + 1, i_right):
                        if records[k]["bucket"] == "unknown":
                            records[k]["bucket"] = left["bucket"]
                            records[k]["module"] = left["module"]
                            records[k]["confidence"] = "inferred_locality"
                            records[k]["evidence"] = [
                                f"bounded between {left['address']} and {right['address']} ({left['module']})"
                            ]

    # Pass 4: Tag remaining compiler stack/register helpers as crt:CRT.Stdlib
    if compiler_helpers:
        for rec in records:
            if rec["bucket"] == "unknown" and rec["address"] in compiler_helpers:
                rec["bucket"] = "crt"
                rec["module"] = "CRT.Stdlib"
                rec["confidence"] = "compiler_helper"
                rec["evidence"] = ["PPC negative stack-frame prologue/epilogue"]

    # Propagate enclosing Ghidra owner's final classification to its subblocks
    for rec in records:
        owner = rec.pop("_enclosing", None)
        if owner is not None and rec["bucket"] == "unknown" and owner["bucket"] != "unknown":
            rec["bucket"] = owner["bucket"]
            rec["module"] = owner["module"]
            rec["evidence"] = [f"subblock of {owner['address']} ({owner['module']})"]

    # Pass 5-7: Complete fallback to eliminate remaining unknowns with explicit confidence
    if complete_fallback:
        # Pass 5: Trivial micro-functions (<= 32 B) -> linker ICF / shared leaf helpers
        for rec in records:
            if rec["bucket"] == "unknown" and 0 < rec["range_bytes"] <= 32:
                rec["bucket"] = "crt"
                rec["module"] = "CRT.SharedLeaf"
                rec["confidence"] = "linker_icf_leaf"
                rec["evidence"] = [f"micro-function ({rec['range_bytes']} B) without direct edges"]

        # Pass 6: Nearest classified neighbor in .text within 4 KB
        classified_pos = [i for i, r in enumerate(records) if r["bucket"] != "unknown"]
        if classified_pos:
            import bisect
            for i, rec in enumerate(records):
                if rec["bucket"] != "unknown":
                    continue
                pos = bisect.bisect_left(classified_pos, i)
                best_nb = None
                best_dist = 4097
                for cand_idx in (pos - 1, pos):
                    if 0 <= cand_idx < len(classified_pos):
                        nb = records[classified_pos[cand_idx]]
                        dist = abs(rec["va"] - nb["va"])
                        if dist < best_dist:
                            best_dist = dist
                            best_nb = nb
                if best_nb is not None:
                    rec["bucket"] = best_nb["bucket"]
                    rec["module"] = best_nb["module"]
                    rec["confidence"] = "inferred_nearest_neighbor"
                    rec["evidence"] = [f"nearest neighbor {best_nb['address']} (+-{best_dist} B) -> {best_nb['module']}"]

        # Pass 7: Any remaining unlinked generated_only or isolated >32B islands
        for rec in records:
            if rec["bucket"] == "unknown":
                if not rec["ghidra_analyzed"]:
                    rec["bucket"] = "game"
                    rec["module"] = "UFG.GeneratedEntry"
                    rec["confidence"] = "generated_only_unlinked"
                    rec["evidence"] = ["generated_only entry without Ghidra boundary or direct edges"]
                else:
                    rec["bucket"] = "game"
                    rec["module"] = "UFG.Core"
                    rec["confidence"] = "isolated_game_candidate"
                    rec["evidence"] = [f"isolated Ghidra function ({rec['range_bytes']} B)"]

    # Build aggregate summary (public-safe: counts & bytes only, no addresses/strings)
    bucket_counts: Counter[str] = Counter()
    bucket_bytes: Counter[str] = Counter()
    module_counts: Counter[str] = Counter()
    module_bytes: Counter[str] = Counter()
    confidence_counts: Counter[str] = Counter()

    for r in records:
        bucket_counts[r["bucket"]] += 1
        bucket_bytes[r["bucket"]] += r["range_bytes"]
        module_counts[f"{r['bucket']}:{r['module']}"] += 1
        module_bytes[f"{r['bucket']}:{r['module']}"] += r["range_bytes"]
        confidence_counts[r["confidence"]] += 1

    summary = {
        "schema": "lbpk.ppu-module-classification-summary.v1",
        "total_ppu_functions": len(records),
        "total_known_range_bytes": sum(r["range_bytes"] for r in records),
        "bucket_function_counts": dict(bucket_counts.most_common()),
        "bucket_range_bytes": dict(bucket_bytes.most_common()),
        "module_function_counts": dict(module_counts.most_common()),
        "module_range_bytes": dict(module_bytes.most_common()),
        "confidence_counts": dict(confidence_counts.most_common()),
    }

    return {
        "summary": summary,
        "functions": [
            {
                "address": r["address"],
                "range_bytes": r["range_bytes"],
                "is_subblock": r["is_subblock"],
                "bucket": r["bucket"],
                "module": r["module"],
                "confidence": r["confidence"],
                "evidence": r["evidence"],
            }
            for r in records
        ],
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--hle", type=Path, default=root / "build/analysis/hle_module_boundaries.json")
    parser.add_argument("--rtti", type=Path, default=root / "build/private/rtti_vtables.json")
    parser.add_argument("--private-out", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--summary-out", type=Path, default=root / "docs/ppu_module_classification_summary.json")
    args = parser.parse_args()

    inv = json.loads(args.inventory.read_text(encoding="utf-8"))
    hle = json.loads(args.hle.read_text(encoding="utf-8"))
    hle_imports = {
        item["address"]: item.get("module", "unknown")
        for item in hle.get("import_functions", [])
        if "address" in item
    }

    elf_bytes = args.elf.read_bytes()
    elf_info = parse_elf32_opd_toc_and_sections(elf_bytes)
    # Index strings in both .rodata and non-exec .data segments
    str_ranges = list(elf_info["rodata_ranges"]) + [
        (v, o, s) for v, o, s in elf_info["loads"] if (v, o, s) not in elf_info["text_ranges"]
    ]
    str_by_va = index_rodata_strings(elf_bytes, str_ranges)

    funcs_sorted = sorted(
        ((int(fn["address"], 16), int(fn.get("range_bytes") or 4), fn) for fn in inv["ppu_functions"]),
        key=lambda x: x[0],
    )
    strings_by_addr = extract_function_strings(elf_bytes, elf_info, str_by_va, funcs_sorted)

    rtti_func_domains: dict[str, tuple[str, str, str]] = {}
    if args.rtti.is_file():
        rtti_data = json.loads(args.rtti.read_text(encoding="utf-8"))
        cls_domain = {c["name"]: c.get("domain", "unknown:unknown") for c in rtti_data.get("classes", [])}
        for vt in rtti_data.get("vtables", []):
            cname = vt.get("class_name", "")
            dom = cls_domain.get(cname, "unknown:unknown")
            if dom != "unknown:unknown":
                bucket, module = dom.split(":", 1)
                for slot in vt.get("slots", []):
                    fva = slot.get("func_va")
                    if fva and fva not in rtti_func_domains:
                        rtti_func_domains[fva] = (bucket, module, cname)

    known_func_addrs = {int(fn["address"], 16) for fn in inv["ppu_functions"]}
    vtable_clusters = extract_non_rtti_vtable_clusters(elf_bytes, elf_info, known_func_addrs)
    extra_bl_callees = extract_elf_bl_edges(elf_bytes, elf_info, funcs_sorted)
    opd_refs = extract_elf_opd_refs(elf_bytes, elf_info, funcs_sorted)
    for k, v in opd_refs.items():
        extra_bl_callees.setdefault(k, []).extend(v)
    compiler_helpers = extract_compiler_helpers(elf_bytes, elf_info, funcs_sorted)

    result = classify_functions(
        inv["ppu_functions"],
        hle_imports,
        strings_by_addr,
        rtti_func_domains=rtti_func_domains,
        vtable_clusters=vtable_clusters,
        extra_bl_callees=extra_bl_callees,
        compiler_helpers=compiler_helpers,
    )

    args.private_out.parent.mkdir(parents=True, exist_ok=True)
    args.private_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(json.dumps(result["summary"], indent=2) + "\n", encoding="utf-8")

    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
