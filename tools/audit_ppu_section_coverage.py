#!/usr/bin/env python3
"""Compare PPU ELF executable sections, PF_X load bytes, and exact Ghidra ranges.

All game-derived intervals and section records are written only under
build/private. This distinguishes ELF loader permissions from SHF_EXECINSTR
section declarations and from Ghidra's actual mapped/instruction/function sets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))
from elf_parser import ELFFile, PT_LOAD, SHT_NOBITS  # noqa: E402

PF_X = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


def merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge half-open address ranges, including adjacent ranges."""
    out: list[list[int]] = []
    for start, end in sorted(ranges):
        if start < 0 or end < start:
            raise ValueError("invalid half-open interval")
        if end == start:
            continue
        if not out or start > out[-1][1]:
            out.append([start, end])
        else:
            out[-1][1] = max(out[-1][1], end)
    return [(start, end) for start, end in out]


def measure(ranges: list[tuple[int, int]]) -> int:
    return sum(end - start for start, end in merge(ranges))


def intersect(left: list[tuple[int, int]], right: list[tuple[int, int]]) -> list[tuple[int, int]]:
    a, b = merge(left), merge(right)
    i = j = 0
    out: list[tuple[int, int]] = []
    while i < len(a) and j < len(b):
        start, end = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if start < end:
            out.append((start, end))
        if a[i][1] <= b[j][1]:
            i += 1
        else:
            j += 1
    return merge(out)


def subtract(source: list[tuple[int, int]], remove: list[tuple[int, int]]) -> list[tuple[int, int]]:
    src, cuts = merge(source), merge(remove)
    out: list[tuple[int, int]] = []
    j = 0
    for start, end in src:
        cursor = start
        while j < len(cuts) and cuts[j][1] <= cursor:
            j += 1
        k = j
        while k < len(cuts) and cuts[k][0] < end:
            cut_start, cut_end = cuts[k]
            if cut_start > cursor:
                out.append((cursor, min(cut_start, end)))
            cursor = max(cursor, cut_end)
            if cursor >= end:
                break
            k += 1
        if cursor < end:
            out.append((cursor, end))
    return merge(out)


def as_half_open(rows: Any, label: str) -> list[tuple[int, int]]:
    if not isinstance(rows, list):
        raise ValueError(f"missing Ghidra range list: {label}")
    result = []
    previous_end = None
    for row in rows:
        if not isinstance(row, dict) or "start" not in row or "end" not in row:
            raise ValueError(f"malformed Ghidra range in {label}")
        start, inclusive_end = int(str(row["start"]), 0), int(str(row["end"]), 0)
        if inclusive_end < start or (previous_end is not None and start <= previous_end):
            raise ValueError(f"Ghidra ranges must be ordered and nonoverlapping: {label}")
        result.append((start, inclusive_end + 1))
        previous_end = inclusive_end
    return result


def summarize_intervals(pf_x: list[tuple[int, int]], exec_sections: list[tuple[int, int]],
                        allocated_nonexec_sections: list[tuple[int, int]],
                        ghidra_ranges: dict[str, list[tuple[int, int]]]) -> dict[str, Any]:
    pf_x, exec_sections = merge(pf_x), merge(exec_sections)
    allocated_nonexec_sections = merge(allocated_nonexec_sections)
    memory_exec = merge(ghidra_ranges["memory_executable"])
    instructions = merge(ghidra_ranges["instructions"])
    function_bodies = merge(ghidra_ranges["function_bodies"])
    pf_x_uncovered = subtract(pf_x, memory_exec)
    uncovered_in_sections = intersect(pf_x_uncovered, exec_sections)
    uncovered_in_allocated_nonexec = intersect(pf_x_uncovered, allocated_nonexec_sections)
    uncovered_unsectioned = subtract(pf_x_uncovered, merge(exec_sections + allocated_nonexec_sections))
    if measure(pf_x_uncovered) != (measure(uncovered_in_allocated_nonexec)
                                   + measure(uncovered_in_sections)
                                   + measure(uncovered_unsectioned)):
        raise ValueError("PF_X outside Ghidra ranges did not partition by ELF section flags")
    return {
        "bytes": {
            "pt_load_pf_x_file_backed_union": measure(pf_x),
            "shf_execinstr_file_backed_union": measure(exec_sections),
            "shf_execinstr_inside_pt_load_pf_x": measure(intersect(exec_sections, pf_x)),
            "shf_execinstr_outside_pt_load_pf_x": measure(subtract(exec_sections, pf_x)),
            "pt_load_pf_x_outside_shf_execinstr": measure(subtract(pf_x, exec_sections)),
            "ghidra_executable_memory": measure(memory_exec),
            "ghidra_instruction_bytes": measure(instructions),
            "ghidra_function_body_union": measure(function_bodies),
            "pt_load_pf_x_outside_ghidra_executable_memory": measure(pf_x_uncovered),
            "pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr": measure(uncovered_in_sections),
            "pt_load_pf_x_outside_ghidra_memory_outside_shf_execinstr": measure(subtract(pf_x_uncovered, exec_sections)),
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections": measure(uncovered_in_allocated_nonexec),
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections": measure(uncovered_unsectioned),
            "shf_execinstr_covered_by_ghidra_executable_memory": measure(intersect(exec_sections, memory_exec)),
            "shf_execinstr_covered_by_ghidra_instructions": measure(intersect(exec_sections, instructions)),
            "shf_execinstr_covered_by_ghidra_function_bodies": measure(intersect(exec_sections, function_bodies)),
            "shf_execinstr_outside_ghidra_executable_memory": measure(subtract(exec_sections, memory_exec)),
        },
        "ranges": {
            "pt_load_pf_x_outside_ghidra_executable_memory": [
                {"start": hex(start), "end": hex(end - 1)} for start, end in pf_x_uncovered
            ],
            "pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr": [
                {"start": hex(start), "end": hex(end - 1)} for start, end in uncovered_in_sections
            ],
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections": [
                {"start": hex(start), "end": hex(end - 1)} for start, end in uncovered_in_allocated_nonexec
            ],
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections": [
                {"start": hex(start), "end": hex(end - 1)} for start, end in uncovered_unsectioned
            ],
        },
    }


def load_elf_ranges(path: Path) -> tuple[list[tuple[int, int]], list[tuple[int, int]],
                                          list[tuple[int, int]], dict[str, Any]]:
    elf = ELFFile(str(path))
    elf.load()
    raw_size = len(elf.raw_data)
    pfx = []
    for ph in elf.program_headers:
        if ph.p_type == PT_LOAD and ph.p_flags & PF_X and ph.p_filesz:
            if ph.p_offset + ph.p_filesz > raw_size:
                raise ValueError("PF_X PT_LOAD exceeds ELF file bytes")
            pfx.append((int(ph.p_vaddr), int(ph.p_vaddr + ph.p_filesz)))

    code_sections = []
    allocated_nonexec_sections = []
    section_rows = []
    nonexec_section_rows = []
    exact_mapped = 0
    mismatched_map = 0
    no_pf_x_map = 0
    nobits_count = 0
    for index, sh in enumerate(elf.section_headers):
        if (sh.sh_flags & SHF_ALLOC and not sh.sh_flags & SHF_EXECINSTR
                and sh.sh_size > 0 and sh.sh_type != SHT_NOBITS):
            if sh.sh_offset + sh.sh_size > raw_size:
                raise ValueError(f"allocated non-executable section {index} exceeds ELF file bytes")
            section_range = (int(sh.sh_addr), int(sh.sh_addr + sh.sh_size))
            allocated_nonexec_sections.append(section_range)
            nonexec_section_rows.append({
                "index": index,
                "name": sh.name_str,
                "type": int(sh.sh_type),
                "flags": hex(int(sh.sh_flags)),
                "address": hex(int(sh.sh_addr)),
                "size_bytes": int(sh.sh_size),
                "file_offset": hex(int(sh.sh_offset)),
                "file_backed": True,
                "nobits": False,
            })
        if not (sh.sh_flags & SHF_EXECINSTR) or sh.sh_size <= 0:
            continue
        nobits = sh.sh_type == SHT_NOBITS
        if nobits:
            nobits_count += 1
        file_backed = not nobits and sh.sh_offset + sh.sh_size <= raw_size
        if not nobits and not file_backed:
            raise ValueError(f"SHF_EXECINSTR section {index} exceeds ELF file bytes")
        in_pf_x = False
        exact_offset_map = False
        if file_backed:
            code_sections.append((int(sh.sh_addr), int(sh.sh_addr + sh.sh_size)))
            for ph in elf.program_headers:
                if ph.p_type != PT_LOAD or not ph.p_filesz or not (ph.p_flags & PF_X):
                    continue
                if ph.p_vaddr <= sh.sh_addr and sh.sh_addr + sh.sh_size <= ph.p_vaddr + ph.p_filesz:
                    in_pf_x = True
                    exact_offset_map = (ph.p_offset + sh.sh_addr - ph.p_vaddr) == sh.sh_offset
                    break
            if exact_offset_map:
                exact_mapped += 1
            elif in_pf_x:
                mismatched_map += 1
            else:
                no_pf_x_map += 1
        section_rows.append({
            "index": index,
            "name": sh.name_str,
            "type": int(sh.sh_type),
            "flags": hex(int(sh.sh_flags)),
            "address": hex(int(sh.sh_addr)),
            "size_bytes": int(sh.sh_size),
            "file_offset": hex(int(sh.sh_offset)),
            "file_backed": file_backed,
            "nobits": nobits,
            "fully_inside_pf_x_pt_load": in_pf_x,
            "file_offset_matches_pt_load_mapping": exact_offset_map,
        })
    detail = {
        "elf_file_bytes": raw_size,
        "section_count": len(elf.section_headers),
        "shf_execinstr_section_count": len(section_rows),
        "file_backed_shf_execinstr_section_count": sum(r["file_backed"] for r in section_rows),
        "shf_execinstr_nobits_section_count": nobits_count,
        "shf_execinstr_sections_exactly_mapped_in_pf_x": exact_mapped,
        "shf_execinstr_sections_inside_pf_x_with_offset_mismatch": mismatched_map,
        "file_backed_shf_execinstr_sections_not_fully_inside_pf_x": no_pf_x_map,
        "sections": section_rows,
        "shf_alloc_nonexec_file_backed_section_count": len(nonexec_section_rows),
        "allocated_nonexec_file_backed_sections": nonexec_section_rows,
    }
    return merge(pfx), merge(code_sections), merge(allocated_nonexec_sections), detail


def build_report(elf_path: Path, ranges_path: Path) -> dict[str, Any]:
    ranges_doc = json.loads(ranges_path.read_text(encoding="utf-8"))
    digest = hashlib.sha256(elf_path.read_bytes()).hexdigest()
    if ranges_doc.get("schema") != 1 or ranges_doc.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("unsupported or non-read-only Ghidra range report")
    if ranges_doc.get("elf_sha256") != digest:
        raise ValueError("ELF and Ghidra ranges have different SHA-256")
    pfx, exec_sections, allocated_nonexec_sections, section_detail = load_elf_ranges(elf_path)
    gh = {name: as_half_open(rows, name) for name, rows in ranges_doc["ranges"].items()
          if name in {"memory_executable", "instructions", "unclassified", "function_bodies"}}
    result = summarize_intervals(pfx, exec_sections, allocated_nonexec_sections, gh)
    return {
        "schema": "lbpk.ppu-section-coverage.v1",
        "source": {"elf_path": str(elf_path.resolve()), "elf_sha256": digest,
                   "ghidra_ranges_path": str(ranges_path.resolve()),
                   "ghidra_ranges_sha256": hashlib.sha256(ranges_path.read_bytes()).hexdigest()},
        "section_inventory": section_detail,
        "coverage": result,
        "limitations": [
            "SHF_EXECINSTR is an ELF section flag, not proof every marked byte is an instruction.",
            "PF_X is a loader permission and can include non-code data or padding.",
            "Allocated sections without SHF_EXECINSTR are reported as ELF metadata categories, not asserted to be semantic data.",
            "Ghidra memory-executable coverage, decoded instruction bytes, and function-body union are reported separately.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--ghidra-ranges", type=Path, default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ppu_section_coverage.json")
    args = parser.parse_args(argv)
    private = (ROOT / "build/private").resolve()
    if private not in args.output.resolve().parents:
        parser.error("ELF/Ghidra interval report must remain under build/private")
    try:
        report = build_report(args.elf.resolve(), args.ghidra_ranges.resolve())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output.resolve()),
                      **report["coverage"]["bytes"],
                      "sections": report["section_inventory"]["shf_execinstr_section_count"],
                      "mapped_exec_sections": report["section_inventory"]["shf_execinstr_sections_exactly_mapped_in_pf_x"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
