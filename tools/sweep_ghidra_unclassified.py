#!/usr/bin/env python3
"""Sweep only executable bytes unclassified by the saved Ghidra Listing.

Capstone outputs here are candidate decodes, never confirmed instructions.
Only direct flow targets exported from saved Ghidra instructions receive an
extra evidence tag. Reports and candidate addresses are game-derived/private.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
import hashlib
import json
import re
import shutil
import subprocess
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from ghidra_coverage_ranges import validate_ranges  # noqa: E402


def address(value: Any) -> int:
    return int(str(value), 0)


def parse_load_segments(elf: bytes) -> list[dict[str, int]]:
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] not in (1, 2):
        raise ValueError("expected a complete ELF64 image")
    endian = ">" if elf[5] == 2 else "<"
    phoff = struct.unpack_from(endian + "Q", elf, 32)[0]
    phentsize, phnum = struct.unpack_from(endian + "HH", elf, 54)
    if phentsize < 56 or phoff + phentsize * phnum > len(elf):
        raise ValueError("malformed ELF64 program header table")
    result = []
    for i in range(phnum):
        offset = phoff + i * phentsize
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _p_memsz, _align = \
            struct.unpack_from(endian + "IIQQQQQQ", elf, offset)
        if p_type == 1 and p_filesz:
            if p_offset + p_filesz > len(elf):
                raise ValueError(f"PT_LOAD[{i}] exceeds ELF file")
            result.append({"flags": p_flags, "vaddr": p_vaddr, "offset": p_offset,
                           "filesz": p_filesz})
    return result


def parse_exec_sections(elf: bytes) -> dict:
    """Return SHF_EXECINSTR intervals when section headers are present."""
    if len(elf) < 64 or elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] not in (1, 2):
        raise ValueError("expected a complete ELF64 image")
    endian = ">" if elf[5] == 2 else "<"
    shoff = struct.unpack_from(endian + "Q", elf, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", elf, 58)
    if not shoff or shentsize < 64 or shoff + shentsize > len(elf):
        return {"status": "section_header_table_unavailable", "ranges": []}
    section0 = struct.unpack_from(endian + "IIQQQQIIQQ", elf, shoff)
    if shnum == 0:
        shnum = int(section0[5])
    if shnum <= 0 or shoff + shentsize * shnum > len(elf):
        raise ValueError("malformed ELF64 section header table")
    if shstrndx == 0xFFFF:
        shstrndx = int(section0[6])
    names = b""
    if 0 < shstrndx < shnum:
        shstr = struct.unpack_from(endian + "IIQQQQIIQQ", elf, shoff + shstrndx * shentsize)
        name_offset, name_size = int(shstr[4]), int(shstr[5])
        if name_offset + name_size <= len(elf):
            names = elf[name_offset:name_offset + name_size]
    ranges = []
    rows = []
    for index in range(shnum):
        fields = struct.unpack_from(endian + "IIQQQQIIQQ", elf, shoff + index * shentsize)
        name_offset, _type, flags, addr, file_offset, section_size = fields[:6]
        if not (flags & 0x4) or section_size == 0:
            continue
        name = ""
        if names and name_offset < len(names):
            stop = names.find(b"\0", name_offset)
            if stop < 0:
                stop = len(names)
            name = names[name_offset:stop].decode("utf-8", "replace")
        start, end = int(addr), int(addr + section_size)
        ranges.append((start, end))
        rows.append({"name": name, "start": f"0x{start:08X}",
                     "end_exclusive": f"0x{end:08X}", "size": int(section_size)})
    return {"status": "present", "ranges": merge_ranges(ranges), "sections": rows}


def rizin_decode_targets(elf_path: Path, candidate_doc: dict) -> dict:
    targets = candidate_doc.get("targets", [])
    if not targets:
        return {"tool": "Rizin", "status": "no_flow_targets", "checked": 0,
                "decoded": 0, "invalid": 0, "unknown": 0}
    binary = shutil.which("rizin")
    if not binary:
        return {"tool": "Rizin", "status": "unavailable", "checked": 0,
                "decoded": 0, "invalid": 0, "unknown": len(targets)}
    commands = ";".join(f"pd 1 @ {row['address']}" for row in targets)
    result = subprocess.run([binary, "-q", "-a", "ppc", "-b", "64", "-e",
                             "cfg.bigendian=true", "-c", commands, str(elf_path)],
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=120)
    status_by_address = {}
    line_pattern = re.compile(r"^\s*(0x[0-9a-fA-F]+)\s+([^\s]+)")
    for line in result.stdout.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        match = line_pattern.match(line)
        if not match:
            continue
        addr = int(match.group(1), 0)
        mnemonic = match.group(2).lower()
        status_by_address[addr] = "invalid" if mnemonic == "invalid" else "decoded_candidate"
    rows = [{"address": row["address"],
             "status": status_by_address.get(address(row["address"]), "unknown")}
            for row in targets]
    decoded = sum(row["status"] == "decoded_candidate" for row in rows)
    invalid = sum(row["status"] == "invalid" for row in rows)
    unknown = len(rows) - decoded - invalid
    return {"tool": "Rizin", "status": "completed" if result.returncode == 0 else "error",
            "checked": len(rows), "decoded": decoded, "invalid": invalid, "unknown": unknown,
            "return_code": result.returncode, "targets": rows,
            "scope": "single-word check at direct Ghidra flow targets; decoded means candidate only"}


def to_half_open(ranges: list[dict]) -> list[tuple[int, int]]:
    return merge_ranges([(address(row["start"]), address(row["end"]) + 1) for row in ranges])


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for start, end in sorted((a, b) for a, b in ranges if b > a):
        if not out or start > out[-1][1]:
            out.append([start, end])
        else:
            out[-1][1] = max(out[-1][1], end)
    return [(start, end) for start, end in out]


def subtract_ranges(source: list[tuple[int, int]], removed: list[tuple[int, int]]) -> list[tuple[int, int]]:
    removed = merge_ranges(removed)
    result: list[tuple[int, int]] = []
    for start, end in merge_ranges(source):
        cursor = start
        for r_start, r_end in removed:
            if r_end <= cursor:
                continue
            if r_start >= end:
                break
            if r_start > cursor:
                result.append((cursor, min(r_start, end)))
            cursor = max(cursor, r_end)
            if cursor >= end:
                break
        if cursor < end:
            result.append((cursor, end))
    return result


def intersect_ranges(left: list[tuple[int, int]], right: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out = []
    left = merge_ranges(left)
    right = merge_ranges(right)
    i = j = 0
    while i < len(left) and j < len(right):
        start = max(left[i][0], right[j][0])
        end = min(left[i][1], right[j][1])
        if end > start:
            out.append((start, end))
        if left[i][1] < right[j][1]:
            i += 1
        else:
            j += 1
    return merge_ranges(out)


def size(ranges: list[tuple[int, int]]) -> int:
    return sum(end - start for start, end in merge_ranges(ranges))


def addresses_in_ranges(address_set: set[int], ranges: list[tuple[int, int]]) -> set[int]:
    ranges = merge_ranges(ranges)
    starts = [start for start, _ in ranges]
    result = set()
    for value in address_set:
        index = bisect_right(starts, value) - 1
        if index >= 0 and value < ranges[index][1]:
            result.add(value)
    return result


def aligned_ranges(ranges: list[tuple[int, int]]):
    for start, end in merge_ranges(ranges):
        aligned_start = (start + 3) & ~3
        aligned_end = end & ~3
        if aligned_end > aligned_start:
            yield aligned_start, aligned_end


def map_address(segments: list[dict[str, int]], addr: int) -> int | None:
    matches = [seg for seg in segments if seg["flags"] & 1
               and seg["vaddr"] <= addr < seg["vaddr"] + seg["filesz"]]
    if len(matches) != 1:
        return None
    seg = matches[0]
    return seg["offset"] + addr - seg["vaddr"]


def build_regions(doc: dict, segments: list[dict[str, int]]) -> dict[str, list[tuple[int, int]]]:
    elf_exec = merge_ranges([(s["vaddr"], s["vaddr"] + s["filesz"])
                             for s in segments if s["flags"] & 1])
    ghidra_mem = intersect_ranges(to_half_open(doc["ranges"]["memory_executable"]), elf_exec)
    ghidra_unclassified = intersect_ranges(to_half_open(doc["ranges"]["unclassified"]), elf_exec)
    outside_ghidra = subtract_ranges(elf_exec, to_half_open(doc["ranges"]["memory_executable"]))
    return {"ghidra_unclassified": ghidra_unclassified,
            "outside_ghidra_memory": outside_ghidra,
            "elf_executable": elf_exec,
            "ghidra_executable_memory": ghidra_mem}


def sweep(elf: bytes, segments: list[dict[str, int]], ghidra_doc: dict,
          expected_sha256: str) -> tuple[dict, dict]:
    validate_ranges(ghidra_doc, expected_sha256)
    if ghidra_doc.get("elf_sha256") != expected_sha256:
        raise ValueError("Ghidra range export and ELF hash differ")
    if ghidra_doc.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("Ghidra ranges were not exported from the saved read-only Listing")
    regions = build_regions(ghidra_doc, segments)
    targets_by_kind = {
        kind: {address(value) for value in ghidra_doc["direct_targets"][kind]}
        for kind in ("calls", "branches")
    }
    all_targets = set().union(*targets_by_kind.values())
    candidate_rows: dict[int, set[str]] = {}
    candidate_regions: dict[int, str] = {}
    candidate_decoded_targets: set[int] = set()
    counts = {}
    mnemonics = Counter()
    try:
        from capstone import Cs, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
    except ImportError as exc:
        raise RuntimeError("Capstone is required for the PPC64 BE candidate sweep") from exc
    cs = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)

    for region_name in ("ghidra_unclassified", "outside_ghidra_memory"):
        region_ranges = regions[region_name]
        decoded = zero = invalid = words = 0
        region_targets = addresses_in_ranges(all_targets, region_ranges)
        decoded_targets: set[int] = set()
        for addr in region_targets:
            sources = {kind for kind, values in targets_by_kind.items() if addr in values}
            candidate_rows.setdefault(addr, set()).update(sources)
            candidate_regions[addr] = region_name
        target_addrs = region_targets

        for start, end in aligned_ranges(region_ranges):
            cursor = start
            while cursor < end:
                seg = next((s for s in segments if s["flags"] & 1
                            and s["vaddr"] <= cursor < s["vaddr"] + s["filesz"]), None)
                if seg is None:
                    break
                chunk_end = min(end, cursor + 64 * 1024,
                                (seg["vaddr"] + seg["filesz"]) & ~3)
                if chunk_end <= cursor:
                    break
                file_offset = seg["offset"] + cursor - seg["vaddr"]
                code = elf[file_offset:file_offset + (chunk_end - cursor)]
                words += len(code) // 4
                position = 0
                while position + 4 <= len(code):
                    decoded_end = position
                    for insn_addr, insn_size, mnemonic, _operands in cs.disasm_lite(
                            code[position:], cursor + position):
                        if insn_size != 4:
                            break
                        decoded += 1
                        mnemonics[mnemonic] += 1
                        if insn_addr in target_addrs:
                            decoded_targets.add(insn_addr)
                        decoded_end = insn_addr + insn_size - cursor
                    if decoded_end > position:
                        position = decoded_end
                        continue
                    word = code[position:position + 4]
                    if word == bytes(4):
                        zero += 1
                    else:
                        invalid += 1
                    position += 4
                cursor = chunk_end
        counts[region_name] = {
            "bytes": size(region_ranges),
            "aligned_word_slots": words,
            "capstone_candidate_decodes": decoded,
            "capstone_candidate_decode_bytes": decoded * 4,
            "zero_words": zero,
            "zero_word_bytes": zero * 4,
            "nonzero_undecoded_words": invalid,
            "nonzero_undecoded_bytes": invalid * 4,
            "direct_ghidra_flow_targets_in_region": len(region_targets),
            "flow_targets_with_capstone_candidate_decode": len(decoded_targets),
        }
        candidate_decoded_targets.update(decoded_targets)

    serialized_candidates = [
        {"address": f"0x{addr:08X}", "sources": sorted(sources),
         "region": candidate_regions[addr],
         "capstone_candidate_decode": addr in candidate_decoded_targets}
        for addr, sources in sorted(candidate_rows.items())
    ]
    report = {
        "schema": "lbpk.ghidra-unclassified-sweep.v1",
        "elf_sha256": expected_sha256,
        "ghidra_mode": ghidra_doc["mode"],
        "regions": counts,
        "candidate_decode_totals": {
            "capstone_decodable_words": sum(v["capstone_candidate_decodes"] for v in counts.values()),
            "capstone_decodable_bytes": 4 * sum(v["capstone_candidate_decodes"] for v in counts.values()),
            "zero_words": sum(v["zero_words"] for v in counts.values()),
            "zero_word_bytes": 4 * sum(v["zero_words"] for v in counts.values()),
            "nonzero_undecoded_words": sum(v["nonzero_undecoded_words"] for v in counts.values()),
            "nonzero_undecoded_bytes": 4 * sum(v["nonzero_undecoded_words"] for v in counts.values()),
            "mnemonics_top_20": mnemonics.most_common(20),
        },
        "limitations": [
            "Every Capstone decode in unclassified bytes is only a candidate, not a confirmed instruction.",
            "PPC words embedded in tables or other data can decode as plausible instructions.",
            "Direct calls/branches from saved Ghidra instructions raise candidate priority but do not establish a function boundary.",
            "Bytes outside Ghidra memory may be omitted by import mapping and require explicit address-space review.",
            "No names, semantics, or replacement claims are inferred from this sweep.",
        ],
    }
    candidate_doc = {
        "schema": "lbpk.ghidra-flow-target-candidates.v1",
        "elf_sha256": expected_sha256,
        "ghidra_mode": ghidra_doc["mode"],
        "target_count": len(serialized_candidates),
        "targets": serialized_candidates,
        "instruction_status": "capstone_candidate_only; requires independent Ghidra copy validation",
    }
    return report, candidate_doc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--ghidra-ranges", type=Path, default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ghidra_unclassified_sweep.json")
    parser.add_argument("--targets-output", type=Path, default=ROOT / "build/private/ghidra_flow_target_candidates.json")
    args = parser.parse_args()
    private = (ROOT / "build/private").resolve()
    for path in (args.output.resolve(), args.targets_output.resolve()):
        if private not in path.parents:
            parser.error("sweep reports and candidate addresses must be under build/private")
    for path in (args.elf, args.ghidra_ranges):
        if not path.is_file():
            parser.error(f"required input missing: {path}")
    elf = args.elf.read_bytes()
    digest = hashlib.sha256(elf).hexdigest()
    ghidra_doc = json.loads(args.ghidra_ranges.read_text(encoding="utf-8"))
    segments = parse_load_segments(elf)
    try:
        report, candidates = sweep(elf, segments, ghidra_doc, digest)
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    section_info = parse_exec_sections(elf)
    if section_info["status"] == "present":
        ghidra_mem = to_half_open(ghidra_doc["ranges"]["memory_executable"])
        unclassified = to_half_open(ghidra_doc["ranges"]["unclassified"])
        section_info["summary"] = {
            "shf_execinstr_section_count": len(section_info["sections"]),
            "shf_execinstr_bytes_union": size(section_info["ranges"]),
            "shf_execinstr_bytes_overlapping_ghidra_executable_memory": size(
                intersect_ranges(section_info["ranges"], ghidra_mem)),
            "shf_execinstr_bytes_outside_ghidra_executable_memory": size(
                subtract_ranges(section_info["ranges"], ghidra_mem)),
            "shf_execinstr_bytes_unclassified_by_ghidra": size(
                intersect_ranges(section_info["ranges"], unclassified)),
        }
        report["elf_shf_execinstr"] = {key: value for key, value in section_info.items()
                                       if key != "ranges"}
        report["elf_shf_execinstr"]["sections"] = section_info["sections"]
    else:
        report["elf_shf_execinstr"] = {"status": section_info["status"],
                                       "limitations": ["No section table was available; PF_X is the only ELF executable-range source."]}
    report["rizin_flow_target_crosscheck"] = rizin_decode_targets(args.elf, candidates)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.targets_output.write_text(json.dumps(candidates, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "candidate_targets": str(args.targets_output),
                      "regions": report["regions"],
                      "candidate_decode_totals": report["candidate_decode_totals"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
