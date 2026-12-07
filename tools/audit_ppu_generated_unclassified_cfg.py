#!/usr/bin/env python3
"""Trace PPU code candidates from exact generated entries in Ghidra gaps.

Roots come from the hash-joined three-decoder entry-word audit. The walk stays
inside saved Ghidra-unclassified executable ranges, follows direct control
flow, treats calls as fallthrough plus a recorded target, and stops at known
instruction/data ranges or unresolved exits. It reports reachable bytes as
supplementary code evidence, never as new function boundaries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "ps3recomp/tools"))
from audit_ppu_cell_vmx_reachability import Image, contains  # noqa: E402
from audit_ppu_structural_gaps import scan_generated_sources  # noqa: E402
from ppu_disasm import decode  # noqa: E402
from sweep_ghidra_unclassified import parse_load_segments  # noqa: E402


def half_open_ranges(listing: dict[str, Any], key: str) -> list[tuple[int, int]]:
    result = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                    for row in listing.get("ranges", {}).get(key, []))
    if any(start >= end for start, end in result):
        raise ValueError(f"invalid Ghidra {key} range")
    if any(result[i - 1][1] > result[i][0] for i in range(1, len(result))):
        raise ValueError(f"overlapping Ghidra {key} ranges")
    return result


def branch_successors(word: int, pc: int) -> tuple[str, list[int], int | None]:
    """Resolve PPU direct flow; preserve fallthrough for calls/conditional flow."""
    opcode, link = word >> 26, word & 1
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
    if opcode == 19:
        xo = (word >> 1) & 0x3FF
        if xo in (16, 528, 560):  # bclr / bcctr / bctar
            if link:
                return "indirect_call", [pc + 4], None
            bo = (word >> 21) & 0x1F
            return ("indirect_exit", [], None) if (bo & 0x14) == 0x14 else (
                "conditional_indirect_exit", [pc + 4], None)
        if xo in (50, 18):  # rfi / rfci
            return "privileged_exit", [], None
    if opcode == 17:  # sc
        return "syscall", [], None
    return "ordinary", [pc + 4], None


def trace_unclassified(image: Any, roots: list[int], unclassified: list[tuple[int, int]],
                       instructions: list[tuple[int, int]], defined_data: list[tuple[int, int]],
                       max_instructions: int = 1_000_000) -> dict[str, Any]:
    work = deque(sorted(set(roots)))
    visited: set[int] = set()
    call_targets: set[int] = set()
    stops: Counter[str] = Counter()
    undecoded: set[int] = set()
    outside: set[int] = set()
    while work and len(visited) < max_instructions:
        pc = work.popleft()
        if pc in visited:
            continue
        if contains(instructions, pc):
            stops["already_ghidra_instruction"] += 1
            continue
        if contains(defined_data, pc):
            stops["ghidra_defined_data"] += 1
            continue
        if not contains(unclassified, pc):
            stops["outside_unclassified"] += 1
            outside.add(pc)
            continue
        word = image.read_word(pc)
        if word is None or not image.executable(pc):
            stops["not_file_backed_executable"] += 1
            outside.add(pc)
            continue
        instruction = decode(word, pc)
        if instruction.mnemonic in ("???", ".word"):
            stops["project_decoder_unknown"] += 1
            undecoded.add(pc)
            continue
        visited.add(pc)
        kind, successors, call_target = branch_successors(word, pc)
        if call_target is not None:
            call_targets.add(call_target)
        if kind in ("indirect_exit", "syscall", "privileged_exit"):
            stops[kind] += 1
        elif not successors:
            stops["exit"] += 1
        else:
            for successor in successors:
                work.append(successor)
    if work:
        stops["instruction_cap"] += len(work)
    return {"roots": len(set(roots)), "reachable_project_decoded_instructions": len(visited),
            "reachable_project_decoded_bytes": 4 * len(visited),
            "reachable_addresses": sorted(visited),
            "call_target_count": len(call_targets),
            "call_targets": [f"0x{value:08X}" for value in sorted(call_targets)],
            "stop_reasons": dict(sorted(stops.items())),
            "project_decoder_unknown_addresses": [f"0x{value:08X}" for value in sorted(undecoded)],
            "out_of_scope_addresses": [f"0x{value:08X}" for value in sorted(outside)]}


def contiguous_runs(addresses: list[int]) -> list[tuple[int, int]]:
    ordered = sorted(set(addresses))
    runs: list[tuple[int, int]] = []
    for address in ordered:
        if runs and address == runs[-1][1]:
            runs[-1] = (runs[-1][0], address + 4)
        else:
            runs.append((address, address + 4))
    return runs


def rizin_crosscheck(elf_path: Path, elf: bytes, segments: list[dict[str, int]],
                     addresses: list[int], executable: str) -> dict[str, Any]:
    binary = shutil.which(executable)
    if binary is None:
        raise ValueError(f"Rizin executable not found: {executable}")
    runs = contiguous_runs(addresses)
    script_text = "e asm.arch=ppc\ne asm.bits=64\n" + "\n".join(
        f"pDj {end - start} @ 0x{start:X}" for start, end in runs) + "\n"
    with tempfile.NamedTemporaryFile("w", encoding="ascii", suffix=".rz", delete=False) as stream:
        stream.write(script_text)
        script_path = Path(stream.name)
    try:
        proc = subprocess.run([binary, "-q", "-N", "-i", str(script_path), str(elf_path)],
                              capture_output=True, text=True, timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Rizin CFG crosscheck failed: {exc}") from exc
    finally:
        script_path.unlink(missing_ok=True)
    if proc.returncode:
        raise ValueError(f"Rizin CFG crosscheck failed ({proc.returncode}): {proc.stderr[-1200:]}")
    lines = proc.stdout.splitlines()
    if len(lines) != len(runs):
        raise ValueError(f"Rizin returned {len(lines)} rows for {len(runs)} contiguous CFG runs")
    by_address: dict[int, dict[str, Any]] = {}
    for (start, end), line in zip(runs, lines):
        rows = json.loads(line)
        expected = (end - start) // 4
        if not isinstance(rows, list) or len(rows) != expected:
            raise ValueError(f"Rizin decode count mismatch in 0x{start:X}..0x{end:X}")
        for index, row in enumerate(rows):
            if not isinstance(row, dict) or row.get("size") != 4:
                continue
            by_address[start + index * 4] = row
    decoded = byte_matches = recognized = 0
    verified_addresses: list[int] = []
    for address in addresses:
        row = by_address.get(address)
        if row is None:
            continue
        decoded += 1
        offset = None
        for segment in segments:
            if segment["flags"] & 1 and segment["vaddr"] <= address < segment["vaddr"] + segment["filesz"]:
                offset = segment["offset"] + address - segment["vaddr"]
                break
        if offset is None or offset + 4 > len(elf):
            raise ValueError(f"CFG candidate lacks executable ELF bytes at 0x{address:X}")
        byte_match = row.get("bytes", "").lower() == elf[offset:offset + 4].hex()
        if byte_match:
            byte_matches += 1
        opcode = str(row.get("opcode", "")).split(maxsplit=1)[0].lower()
        is_recognized = row.get("type") != "invalid" and opcode not in {"", "invalid", ".word", ".byte"}
        if is_recognized:
            recognized += 1
        if byte_match and is_recognized:
            verified_addresses.append(address)
    version_rows = subprocess.run([binary, "-v"], capture_output=True, text=True,
                                  timeout=15, check=False).stdout.strip().splitlines()
    return {"version": version_rows[0] if version_rows else "unknown",
            "executable_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
            "contiguous_runs": len(runs), "candidate_instructions": len(addresses),
            "rizin_decoded_instructions": decoded, "elf_byte_matches": byte_matches,
            "recognized_decodes": recognized,
            "verified_addresses": verified_addresses,
            "verified_bytes": 4 * len(verified_addresses),
            "interpretation": "Rizin decode and raw ELF match for CFG-reachable candidate instructions; not function-boundary proof."}


def build_report(elf_path: Path, inventory_path: Path, ghidra_functions_path: Path,
                 ghidra_listing_path: Path, gap_report_path: Path, generated_dir: Path,
                 rizin: str | None = None) -> dict[str, Any]:
    elf = elf_path.read_bytes()
    inventory_bytes = inventory_path.read_bytes()
    function_bytes = ghidra_functions_path.read_bytes()
    listing_bytes = ghidra_listing_path.read_bytes()
    gap_bytes = gap_report_path.read_bytes()
    inventory = json.loads(inventory_bytes)
    functions = json.loads(function_bytes)
    listing = json.loads(listing_bytes)
    gaps = json.loads(gap_bytes)
    digest = hashlib.sha256(elf).hexdigest()
    if gaps.get("schema") != "lbpk.ppu-structural-gap-audit.v1":
        raise ValueError("unsupported PPU structural-gap report")
    input_hashes = gaps.get("input_hashes", {})
    if (input_hashes.get("ppu_inventory_sha256") != hashlib.sha256(inventory_bytes).hexdigest()
            or input_hashes.get("ghidra_functions_sha256") != hashlib.sha256(function_bytes).hexdigest()
            or input_hashes.get("ghidra_listing_sha256") != hashlib.sha256(listing_bytes).hexdigest()
            or input_hashes.get("elf_sha256") != digest
            or input_hashes.get("project_ppu_decoder_sha256") != hashlib.sha256(
                (ROOT / "ps3recomp/tools/ppu_disasm.py").read_bytes()).hexdigest()):
        raise ValueError("PPU CFG inputs do not match the hash-pinned entry audit")
    if (listing.get("mode") != "existing_project_read_only_no_analysis"
            or listing.get("elf_sha256") != digest):
        raise ValueError("stale or unsupported Ghidra Listing report")
    code = gaps.get("generated_start_unclassified_decode_crosscheck", {})
    rizin_root_check = code.get("rizin_crosscheck", {})
    addresses = [int(value, 16) for value in code.get("candidate_addresses", [])]
    if (len(set(addresses)) != len(addresses)
            or len(addresses) != code.get("starts_recognized_by_both_decoders")
            or rizin_root_check.get("candidate_count") != len(addresses)
            or rizin_root_check.get("rows_decoded") != len(addresses)
            or rizin_root_check.get("elf_byte_matches") != len(addresses)
            or rizin_root_check.get("recognized_decodes") != len(addresses)
            or rizin_root_check.get("validated_bytes") != 4 * len(addresses)):
        raise ValueError("generated PPU roots lack complete three-decoder verification")
    unclassified = half_open_ranges(listing, "unclassified")
    instructions = half_open_ranges(listing, "instructions")
    defined_data = half_open_ranges(listing, "defined_data")
    if any(not contains(unclassified, address) for address in addresses):
        raise ValueError("generated CFG root lies outside Ghidra-unclassified memory")
    generated_rows = {int(row["address"], 0): row for row in inventory.get("ppu_functions", [])
                      if row.get("generated_definition") is True}
    if any(address not in generated_rows for address in addresses):
        raise ValueError("CFG root is not an exact generated PPU definition")
    source_scan = scan_generated_sources(generated_dir, set(addresses))
    if (source_scan["source_set_sha256"] != gaps.get("generated_source_scan", {}).get("source_set_sha256")
            or any(source_scan["definitions_by_address"].get(address, 0) != 1 for address in addresses)):
        raise ValueError("generated PPU sources changed or a CFG root lacks one exact definition")
    if gaps.get("ghidra_listing_crosscheck", {}).get("elf_sha256") != digest:
        raise ValueError("Ghidra listing crosscheck ELF hash mismatch")
    elf_image = Image(elf_path)
    segments = parse_load_segments(elf)
    trace = trace_unclassified(elf_image, addresses, unclassified, instructions, defined_data)
    capstone_addresses: set[int] = set()
    try:
        from capstone import Cs, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
        decoder = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
        for address in trace["reachable_addresses"]:
            word = elf_image.read_word(address)
            if word is not None and next(decoder.disasm(word.to_bytes(4, "big"), address, count=1), None):
                capstone_addresses.add(address)
    except ImportError:
        decoder = None
    trace["reachable_capstone_recognized_instructions"] = len(capstone_addresses)
    trace["reachable_both_decoder_instructions"] = len(capstone_addresses)
    trace["reachable_both_decoder_bytes"] = len(capstone_addresses) * 4
    if rizin and trace["reachable_addresses"]:
        rz = rizin_crosscheck(elf_path, elf, segments, trace["reachable_addresses"], rizin)
        rizin_addresses = set(rz.pop("verified_addresses"))
        all_three = sorted(capstone_addresses & rizin_addresses)
        rz["all_three_decoder_instructions"] = len(all_three)
        rz["all_three_decoder_verified_bytes"] = 4 * len(all_three)
        trace["all_three_decoder_addresses"] = all_three
        trace["reachable_all_three_decoder_bytes"] = 4 * len(all_three)
        trace["rizin_crosscheck"] = rz
    trace["candidate_addresses"] = [f"0x{value:08X}" for value in trace.pop("reachable_addresses")]
    return {"schema": "lbpk.ppu-generated-unclassified-cfg.v1",
            "inputs": {"elf_sha256": digest,
                       "inventory_sha256": hashlib.sha256(inventory_bytes).hexdigest(),
                       "ghidra_functions_sha256": hashlib.sha256(function_bytes).hexdigest(),
                       "ghidra_listing_sha256": hashlib.sha256(listing_bytes).hexdigest(),
                       "gap_report_sha256": hashlib.sha256(gap_bytes).hexdigest(),
                       "generated_source_set_sha256": source_scan["source_set_sha256"],
                       "project_decoder_sha256": input_hashes["project_ppu_decoder_sha256"]},
            "summary": trace,
            "limitations": [
                "Generated starts may be basic-block or dispatch entries, not function boundaries.",
                "Only direct PPC branch targets are followed; indirect exits are reported as stop points.",
                "Reachable words remain supplementary code evidence and do not extend canonical Ghidra bodies.",
            ]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=ROOT / "build/private/ghidra-cell-vmx-full-20261207/code_inventory.json")
    parser.add_argument("--ghidra-functions", type=Path, default=ROOT / "build/private/ghidra-cell-vmx-full-20261207/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--ghidra-listing", type=Path, default=ROOT / "build/private/ghidra-cell-vmx-full-20261207/ghidra_listing_coverage.json")
    parser.add_argument("--gap-report", type=Path, default=ROOT / "build/private/ppu_structural_gaps_current.json")
    parser.add_argument("--generated-dir", type=Path, default=ROOT / "generated/ppu")
    parser.add_argument("--rizin", help="optional Rizin executable for independent CFG-byte verification")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ppu_generated_unclassified_cfg.json")
    args = parser.parse_args()
    if not args.output.resolve().is_relative_to(ROOT / "build/private"):
        parser.error("game-derived CFG reports must be written under ROOT/build/private")
    try:
        report = build_report(args.elf, args.inventory, args.ghidra_functions,
                              args.ghidra_listing, args.gap_report, args.generated_dir,
                              args.rizin)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = report["summary"]
    print(json.dumps({"output": str(args.output), "roots": summary["roots"],
                      "reachable_project_decoded_bytes": summary["reachable_project_decoded_bytes"],
                      "reachable_both_decoder_bytes": summary["reachable_both_decoder_bytes"],
                      "reachable_all_three_decoder_bytes": summary.get("reachable_all_three_decoder_bytes"),
                      "rizin_verified_bytes": summary.get("rizin_crosscheck", {}).get("verified_bytes")},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
