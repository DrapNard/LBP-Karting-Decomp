#!/usr/bin/env python3
"""Seed an independent CFG engine at OPD-called generated-only PPU targets.

This is a private evidence report. Angr is seeded at each target independently;
its ability to decode a returning path is not by itself proof of a guest function
boundary. In particular, seeded CFGs can describe mid-function entries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import struct
import sys
import time
from bisect import bisect_right
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def address(value: Any) -> int:
    return int(str(value), 0)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ranges_index(rows: list[dict]) -> tuple[list[tuple[int, int]], list[int]]:
    ranges = sorted((address(row["start"]), address(row["end"]) + 1) for row in rows)
    starts = [start for start, _ in ranges]
    return ranges, starts


def contains(ranges: list[tuple[int, int]], starts: list[int], addr: int) -> bool:
    i = bisect_right(starts, addr) - 1
    return i >= 0 and ranges[i][0] <= addr < ranges[i][1]


def parse_load_segments(data: bytes) -> list[dict[str, int]]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] not in (1, 2):
        raise ValueError("expected a complete ELF64 image")
    endian = ">" if data[5] == 2 else "<"
    phoff = struct.unpack_from(endian + "Q", data, 32)[0]
    entsize, count = struct.unpack_from(endian + "HH", data, 54)
    if entsize < 56 or phoff + entsize * count > len(data):
        raise ValueError("malformed ELF program-header table")
    segments = []
    for i in range(count):
        pos = phoff + i * entsize
        ptype, flags, offset, vaddr, _, filesz, _, _ = struct.unpack_from(endian + "IIQQQQQQ", data, pos)
        if ptype == 1 and filesz and flags & 1:
            if offset + filesz > len(data):
                raise ValueError("executable PT_LOAD extends beyond ELF file")
            segments.append({"vaddr": vaddr, "end": vaddr + filesz,
                             "offset": offset, "filesz": filesz})
    return segments


def map_exec(segments: list[dict[str, int]], addr: int) -> int | None:
    matches = [s for s in segments if s["vaddr"] <= addr < s["end"]]
    if len(matches) != 1:
        return None
    segment = matches[0]
    return segment["offset"] + addr - segment["vaddr"]


def candidate_rows(crosscheck: dict, listing: dict, ghidra_functions: dict,
                   elf_sha256: str, detector: dict | None) -> tuple[list[dict], dict]:
    if crosscheck.get("schema") != "lbpk.ppu-generated-opd-call-crosscheck.v1":
        raise ValueError("unsupported generated-call crosscheck report")
    if listing.get("schema") != 1 or listing.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("unsupported exact Ghidra listing report")
    if listing.get("elf_sha256") != elf_sha256:
        raise ValueError("Ghidra listing ranges ELF hash mismatch")
    function_rows = ghidra_functions.get("functions")
    if not isinstance(function_rows, list):
        raise ValueError("exact Ghidra function inventory is missing")
    ghidra_starts = {address(row["addr"]) for row in function_rows}
    scan = crosscheck.get("generated_source_scan", {})
    calls = scan.get("verified_generated_only_calls")
    if not isinstance(calls, list):
        raise ValueError("generated call report does not contain private callsite details")
    targets = sorted({address(row["target"]) for row in calls})
    instruction_ranges, instruction_starts = ranges_index(listing["ranges"]["instructions"])
    body_ranges, body_starts = ranges_index(listing["ranges"]["function_bodies"])
    call_destinations = {address(x) for x in listing["direct_targets"].get("calls", [])}
    branch_destinations = {address(x) for x in listing["direct_targets"].get("branches", [])}

    detector_by_start: dict[int, dict] = {}
    if detector is not None:
        for row in detector.get("functions", []):
            detector_by_start[address(row["start"])] = row

    edges_by_target: dict[int, list[dict]] = {target: [] for target in targets}
    for row in calls:
        edges_by_target[address(row["target"])].append(row)
    rows = []
    for target in targets:
        drow = detector_by_start.get(target)
        rows.append({
            "target": target,
            "verified_call_sites": sorted(edges_by_target[target],
                                           key=lambda x: address(x["source_pc"])),
            "ghidra_exact_function_start": target in ghidra_starts,
            "ghidra_in_function_body": contains(body_ranges, body_starts, target),
            "ghidra_in_instruction_bytes": contains(instruction_ranges, instruction_starts, target),
            "ghidra_direct_call_destination": target in call_destinations,
            "ghidra_direct_branch_destination": target in branch_destinations,
            "detector_candidate_at_exact_start": drow is not None,
            "detector_candidate_end": address(drow["end"]) if drow and drow.get("end") is not None else None,
            "detector_candidate_prologue": drow.get("has_prologue") if drow else None,
            "detector_candidate_epilogue": drow.get("has_epilogue") if drow else None,
            "detector_candidate_incoming_callers": drow.get("num_callers") if drow else None,
            "boundary_decision": "unconfirmed",
            "boundary_limit": "No exact Ghidra instruction start/body exists at target; a seeded CFG or detector range can also describe a mid-function entry.",
        })
    meta = {
        "verified_call_site_count": len(calls),
        "unique_target_count": len(targets),
        "ghidra_function_body_union_contains_targets": sum(r["ghidra_in_function_body"] for r in rows),
        "ghidra_exact_function_start_contains_targets": sum(r["ghidra_exact_function_start"] for r in rows),
        "ghidra_instruction_byte_union_contains_targets": sum(r["ghidra_in_instruction_bytes"] for r in rows),
        "ghidra_direct_call_destinations_contains_targets": sum(r["ghidra_direct_call_destination"] for r in rows),
        "ghidra_direct_branch_destinations_contains_targets": sum(r["ghidra_direct_branch_destination"] for r in rows),
        "independent_detector_exact_start_candidates": sum(r["detector_candidate_at_exact_start"] for r in rows),
        "independent_detector_prologue_and_epilogue_candidates": sum(
            r["detector_candidate_prologue"] is True and r["detector_candidate_epilogue"] is True
            for r in rows),
    }
    return rows, meta


def analyze_angr(elf_path: Path, targets: list[int], segments: list[dict[str, int]],
                 region_size: int = 0x2000) -> tuple[list[dict], dict]:
    try:
        logging.getLogger("angr").setLevel(logging.ERROR)
        logging.getLogger("cle").setLevel(logging.ERROR)
        import angr
        from capstone import Cs, CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
    except ImportError as error:
        raise RuntimeError("Angr and Capstone are required; run with their configured Python environment") from error

    elf = elf_path.read_bytes()
    decoder = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
    project = angr.Project(str(elf_path), auto_load_libs=False)
    started = time.monotonic()
    results = []
    for target in targets:
        offset = map_exec(segments, target)
        decoded = list(decoder.disasm(elf[offset:offset + 64], target, count=12)) if offset is not None else []
        try:
            cfg = project.analyses.CFGFast(
                function_starts=[target], start_at_entry=False,
                function_prologues=False, force_complete_scan=False,
                data_references=False, cross_references=False,
                indirect_jump_target_limit=64, regions=[(target, target + region_size)],
                resolve_indirect_jumps=False, normalize=True,
                skip_specific_regions=True, retedges=True,
            )
            function = cfg.kb.functions.get(target)
            if function is None:
                facts = {"seeded_function_recovered": False, "has_return": False,
                         "returning": False, "cfg_size_bytes": 0,
                         "cfg_block_count": 0, "explicit_return_endpoint_count": 0,
                         "outgoing_call_count": 0}
            else:
                facts = {
                    "seeded_function_recovered": True,
                    "has_return": bool(function.has_return),
                    "returning": bool(function.returning),
                    "cfg_size_bytes": int(function.size),
                    "cfg_block_count": len(function.block_addrs_set),
                    "explicit_return_endpoint_count": len(function.endpoints_with_type.get("return", set())),
                    "outgoing_call_count": len(function.get_call_sites()),
                }
            project.kb = angr.KnowledgeBase(project)
        except Exception as error:  # retain per-target failure instead of dropping a row
            facts = {"seeded_function_recovered": False, "analysis_error": type(error).__name__,
                     "has_return": False, "returning": False,
                     "cfg_size_bytes": 0, "cfg_block_count": 0,
                     "explicit_return_endpoint_count": 0, "outgoing_call_count": 0}
        texts = [f"{ins.mnemonic} {ins.op_str}".rstrip() for ins in decoded]
        first8 = decoded[:8]
        first12 = decoded[:12]
        facts.update({
            "file_backed_executable": offset is not None,
            "capstone_instruction_count_first64_bytes": len(decoded),
            "first_instructions": texts,
            "stack_allocation_in_first8": any(
                ins.mnemonic.lower() in ("stdu", "stwu") and "(r1)" in ins.op_str.replace(" ", "")
                for ins in first8),
            "mflr_in_first8": any(ins.mnemonic.lower() == "mflr" for ins in first8),
            "lr_store_in_first12": any(
                ins.mnemonic.lower() in ("std", "stw") and "r0," in ins.op_str
                and "(r1)" in ins.op_str.replace(" ", "") for ins in first12),
            "analysis_scope": f"Angr CFGFast seeded at this candidate; region=[target,target+0x{region_size:X})",
        })
        results.append({"target": target, **facts})
    return results, {"engine": "Angr CFGFast", "version": angr.__version__,
                     "seeded_per_target": True, "region_size_bytes": region_size,
                     "elapsed_seconds": round(time.monotonic() - started, 3),
                     "warning": "Seeded function recovery/return edges are CFG hypotheses; they do not prove the target is an original function boundary."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--call-report", type=Path, default=ROOT / "build/private/ppu_generated_opd_call_crosscheck.json")
    parser.add_argument("--ghidra-ranges", type=Path, default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--ghidra-functions", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--detector", type=Path, help="optional independent candidate JSON from find_functions.py")
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ppu_generated_only_target_cfg.json")
    parser.add_argument("--region-size", type=lambda v: int(v, 0), default=0x2000)
    args = parser.parse_args()
    output = args.output.resolve()
    if (ROOT / "build/private").resolve() not in output.parents:
        parser.error("address-bearing results must be written under build/private")
    elf_hash = sha256_file(args.elf)
    call_report = json.loads(args.call_report.read_text())
    listing = json.loads(args.ghidra_ranges.read_text())
    ghidra_functions = json.loads(args.ghidra_functions.read_text())
    detector = json.loads(args.detector.read_text()) if args.detector else None
    rows, listing_summary = candidate_rows(call_report, listing, ghidra_functions, elf_hash, detector)
    segments = parse_load_segments(args.elf.read_bytes())
    angr_results, engine_info = analyze_angr(args.elf, [r["target"] for r in rows], segments,
                                             args.region_size)
    by_target = {row["target"]: row for row in angr_results}
    for row in rows:
        row["angr_cfg"] = by_target[row["target"]]
    body = {
        "schema": "lbpk.ppu-generated-only-target-boundary-audit.v1",
        "elf_sha256": elf_hash,
        "inputs": {
            "generated_call_report_sha256": sha256_file(args.call_report),
            "ghidra_ranges_sha256": sha256_file(args.ghidra_ranges),
            "ghidra_functions_sha256": sha256_file(args.ghidra_functions),
            "detector": ({
                "path": str(args.detector.resolve()),
                "sha256": sha256_file(args.detector),
                "method": "ps3recomp/tools/find_functions.py --json --call-graph",
            } if args.detector else None),
        },
        "summary": {
            **listing_summary,
            "angr_seeded_targets": len(angr_results),
            "angr_targets_recovered_as_functions": sum(x["seeded_function_recovered"] for x in angr_results),
            "angr_targets_with_explicit_return_path": sum(x["has_return"] for x in angr_results),
            "angr_targets_with_returning_true": sum(x["returning"] for x in angr_results),
            "angr_targets_with_stack_allocation_in_first8": sum(x["stack_allocation_in_first8"] for x in angr_results),
            "angr_targets_with_mflr_in_first8": sum(x["mflr_in_first8"] for x in angr_results),
            "angr_targets_with_lr_store_in_first12": sum(x["lr_store_in_first12"] for x in angr_results),
            "promoted_function_boundaries": 0,
        },
        "angr": engine_info,
        "boundary_criteria": [
            "A generated direct-call destination plus an OPD-confirmed caller proves a call destination only.",
            "Target must be a saved Ghidra instruction start and a function body start, or have independent boundary evidence before promotion.",
            "The saved Ghidra instruction byte union is only used to reject targets outside listed instructions; range inclusion alone would not prove an instruction start.",
            "Angr starts each CFG at the candidate by instruction. Its return paths and prologue heuristics are evidence about plausible callable code, but can include mid-function entries and are not promoted.",
        ],
        "targets": rows,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"output": str(output), **body["summary"], "angr": engine_info}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
