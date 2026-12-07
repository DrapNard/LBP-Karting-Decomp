#!/usr/bin/env python3
"""Find CFG-reachable PPU code hidden by Cell-only VMX decode gaps.

This audit deliberately reports candidates separately from Ghidra instruction
and function-body coverage. A Cell opcode at the end of a Ghidra body is not
enough to extend a function: the walk must start at an exact Ghidra function
entry, remain in executable ELF bytes, decode every reachable word with the
project PPU decoder, and terminate at returns or other known function entries.
The detailed report is private because it contains game addresses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ps3recomp" / "tools"))
from elf_parser import ELFFile, PT_LOAD  # noqa: E402
from ppu_disasm import decode  # noqa: E402

CELL_VMX_MEMORY_OPS = {
    "lvlx", "lvlxl", "lvrx", "lvrxl",
    "stvlx", "stvlxl", "stvrx", "stvrxl",
}


def ranges(data: dict[str, Any], key: str) -> list[tuple[int, int]]:
    """Convert Ghidra's inclusive ranges to sorted half-open intervals."""
    result = sorted(
        (int(item["start"], 16), int(item["end"], 16) + 1)
        for item in data["ranges"][key]
    )
    merged: list[tuple[int, int]] = []
    for start, end in result:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def contains(intervals: list[tuple[int, int]], address: int) -> bool:
    i = bisect_right(intervals, (address, 1 << 64)) - 1
    return i >= 0 and intervals[i][0] <= address < intervals[i][1]


def contains_range(intervals: list[tuple[int, int]], start: int, end: int) -> bool:
    i = bisect_right(intervals, (start, 1 << 64)) - 1
    return i >= 0 and intervals[i][0] <= start and end <= intervals[i][1]


def branch_info(word: int, pc: int) -> tuple[str, list[int], int | None]:
    """Return (kind, intraprocedural successors, direct call target)."""
    opcode = word >> 26
    link = word & 1
    if opcode == 18:  # b / bl
        displacement = (word >> 2) & 0xFFFFFF
        if displacement & 0x800000:
            displacement -= 1 << 24
        displacement <<= 2
        target = (displacement if (word >> 1) & 1 else pc + displacement) & 0xFFFFFFFF
        return ("call", [pc + 4], target) if link else ("branch", [target], None)
    if opcode == 16:  # bc / bcl
        bo = (word >> 21) & 0x1F
        displacement = (word >> 2) & 0x3FFF
        if displacement & 0x2000:
            displacement -= 1 << 14
        displacement <<= 2
        target = (displacement if (word >> 1) & 1 else pc + displacement) & 0xFFFFFFFF
        if link:
            return "call", [pc + 4], target
        successors = [target]
        if (bo & 0x14) != 0x14:
            successors.append(pc + 4)
        return "conditional_branch", successors, None
    if opcode == 19 and ((word >> 1) & 0x3FF) in (16, 528):  # bclr / bcctr
        return ("indirect_call", [pc + 4], None) if link else ("indirect_exit", [], None)
    if opcode == 17:  # sc
        return "syscall", [], None
    return "ordinary", [pc + 4], None


class Image:
    def __init__(self, path: Path):
        self.path = path
        self.elf = ELFFile(str(path))
        self.elf.load()
        self.segments = [
            (ph.p_vaddr, ph.p_vaddr + ph.p_filesz, ph.p_offset)
            for ph in self.elf.program_headers
            if ph.p_type == PT_LOAD and (ph.p_flags & 1) and ph.p_filesz
        ]
        self.raw = self.elf.raw_data

    def read_word(self, address: int) -> int | None:
        if address & 3:
            return None
        for start, end, offset in self.segments:
            if start <= address and address + 4 <= end:
                pos = offset + address - start
                return int.from_bytes(self.raw[pos:pos + 4], "big")
        return None

    def executable(self, address: int) -> bool:
        return any(start <= address and address + 4 <= end for start, end, _ in self.segments)


def trace_function(
    image: Image,
    entry: int,
    next_entry: int | None,
    known_entries: set[int],
    defined_data: list[tuple[int, int]],
    max_instructions: int,
) -> dict[str, Any]:
    work = [entry]
    visited: set[int] = set()
    call_targets: set[int] = set()
    stops: Counter[str] = Counter()
    undecoded: list[int] = []
    out_of_range: list[int] = []

    while work and len(visited) < max_instructions:
        pc = work.pop()
        if pc in visited:
            continue
        if pc != entry and pc in known_entries:
            stops["known_function_entry"] += 1
            continue
        if pc < entry or (next_entry is not None and pc >= next_entry):
            stops["outside_candidate_interval"] += 1
            out_of_range.append(pc)
            continue
        if contains(defined_data, pc):
            stops["ghidra_defined_data_conflict"] += 1
            out_of_range.append(pc)
            continue
        word = image.read_word(pc)
        if word is None or not image.executable(pc):
            stops["non_executable_or_unaligned"] += 1
            out_of_range.append(pc)
            continue
        insn = decode(word, pc)
        if insn.mnemonic in ("???", ".word"):
            stops["decoder_unknown"] += 1
            undecoded.append(pc)
            continue
        visited.add(pc)
        kind, successors, call_target = branch_info(word, pc)
        if call_target is not None:
            call_targets.add(call_target)
        if kind in ("indirect_exit", "syscall"):
            stops[kind] += 1
        elif not successors:
            stops["exit"] += 1
        else:
            for successor in successors:
                if next_entry is not None and successor == next_entry:
                    if kind == "ordinary" and successor == pc + 4:
                        stops["fallthrough_to_next_entry"] += 1
                    else:
                        stops["direct_control_to_next_entry"] += 1
                else:
                    work.append(successor)

    if work:
        stops["instruction_cap"] += len(work)
    return {
        "entry": f"0x{entry:08X}",
        "next_ghidra_entry": f"0x{next_entry:08X}" if next_entry is not None else None,
        "visited_instruction_count": len(visited),
        "visited_bytes": 4 * len(visited),
        "ghidra_instruction_bytes": None,
        "call_target_count": len(call_targets),
        "call_targets": [f"0x{a:08X}" for a in sorted(call_targets)],
        "stop_reasons": dict(sorted(stops.items())),
        "decoder_unknown_addresses": [f"0x{a:08X}" for a in sorted(undecoded)],
        "out_of_range_addresses": [f"0x{a:08X}" for a in sorted(out_of_range)],
        "visited_addresses": visited,
    }


def build_report(
    elf_path: Path,
    inventory_path: Path,
    ranges_path: Path,
    max_instructions: int = 200_000,
) -> dict[str, Any]:
    image = Image(elf_path)
    ghidra = json.loads(ranges_path.read_text())
    inventory = json.loads(inventory_path.read_text())
    digest = hashlib.sha256(image.raw).hexdigest()
    if ghidra.get("elf_sha256") != digest:
        raise ValueError("Ghidra range export ELF SHA-256 does not match the input ELF")

    bodies = ranges(ghidra, "function_bodies")
    unclassified = ranges(ghidra, "unclassified")
    instructions = ranges(ghidra, "instructions")
    defined_data = ranges(ghidra, "defined_data")
    functions = {int(f["addr"], 16): f for f in inventory["functions"]}
    entries = sorted(functions)
    entry_set = set(entries)
    candidates: list[dict[str, Any]] = []

    for index, entry in enumerate(entries):
        size = int(functions[entry].get("size_bytes", 0))
        body_end = entry + size
        # Candidate gaps must begin immediately after a single contiguous
        # Ghidra body rooted at this function entry.
        if size < 4 or size & 3 or not contains_range(bodies, entry, body_end):
            continue
        if not contains(unclassified, body_end):
            continue
        word = image.read_word(body_end)
        if word is None or decode(word, body_end).mnemonic not in CELL_VMX_MEMORY_OPS:
            continue
        next_entry = entries[index + 1] if index + 1 < len(entries) else None
        record = trace_function(image, entry, next_entry, entry_set, defined_data, max_instructions)
        visited = record.pop("visited_addresses")
        recovered = sorted(a for a in visited if not contains(instructions, a))
        record["ghidra_instruction_bytes"] = 4 * (len(visited) - len(recovered))
        record["reachable_outside_ghidra_instruction_bytes"] = 4 * len(recovered)
        record["reachable_outside_ghidra_instruction_addresses"] = [
            f"0x{a:08X}" for a in recovered
        ]
        record["cell_extension_gap_start"] = f"0x{body_end:08X}"
        record["cell_extension_opcode"] = decode(word, body_end).mnemonic
        allowed_stops = {
            "indirect_exit", "syscall", "known_function_entry", "direct_control_to_next_entry",
        }
        record["classification"] = (
            "reachable_candidate"
            if not record["decoder_unknown_addresses"] and not record["out_of_range_addresses"]
            and not (set(record["stop_reasons"]) - allowed_stops)
            else "incomplete_candidate"
        )
        candidates.append(record)

    all_new = {
        int(addr, 16)
        for candidate in candidates
        for addr in candidate["reachable_outside_ghidra_instruction_addresses"]
    }
    complete = [c for c in candidates if c["classification"] == "reachable_candidate"]
    complete_new = {
        int(addr, 16)
        for candidate in complete
        for addr in candidate["reachable_outside_ghidra_instruction_addresses"]
    }
    ghidra_instruction_bytes = sum(end - start for start, end in instructions)
    ghidra_exec_bytes = sum(end - start for start, end in ranges(ghidra, "memory_executable"))
    return {
        "schema": "lbpk.ppu-cell-vmx-reachability.v1",
        "elf_sha256": digest,
        "unit": "distinct reachable instruction address; candidate bytes are not promoted to confirmed function bodies",
        "summary": {
            "cell_opcode_gap_candidates": len(candidates),
            "complete_cfg_candidates": len(complete),
            "incomplete_cfg_candidates": len(candidates) - len(complete),
            "reachable_outside_ghidra_instruction_bytes_union": 4 * len(all_new),
            "complete_cfg_outside_ghidra_instruction_bytes_union": 4 * len(complete_new),
            "ghidra_instruction_bytes": ghidra_instruction_bytes,
            "ghidra_executable_bytes": ghidra_exec_bytes,
            "instruction_bytes_plus_complete_cfg_candidates": ghidra_instruction_bytes + 4 * len(complete_new),
            "instruction_percent_plus_complete_cfg_candidates": round(
                100 * (ghidra_instruction_bytes + 4 * len(complete_new)) / ghidra_exec_bytes, 6
            ) if ghidra_exec_bytes else 0.0,
            "known_ghidra_function_entries_used_as_roots": len(entries),
            "instruction_decoder": "ps3recomp/tools/ppu_disasm.py",
        },
        "semantic_reference": {
            "cell_vmx_instruction": "IBM PowerPC Vector/SIMD Multimedia Extension Technology Programming Environments Manual, Cell edition, LVLX/LVRX family",
            "reference_url": "https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/vector_simd_pem_v_2.07c_26Oct2006_cell.pdf#page=123",
        },
        "candidates": candidates,
        "limitations": [
            "Static CFG reachability is not dynamic execution evidence.",
            "The local decoder is not independent of the project lifter; no function boundary is promoted by this report.",
            "Bytes reachable through both sides of conditional branches may include infeasible paths.",
            "Cell-only VMX memory instructions are decoded but their full architectural semantics are not validated here.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--ranges", type=Path, default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ppu_cell_vmx_reachability.json")
    parser.add_argument("--max-instructions", type=int, default=200_000)
    args = parser.parse_args()
    report = build_report(args.elf, args.inventory, args.ranges, args.max_instructions)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["summary"], sort_keys=True))
    print(f"Detailed private report: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
