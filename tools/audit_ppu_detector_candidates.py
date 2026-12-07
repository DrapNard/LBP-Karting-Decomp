#!/usr/bin/env python3
"""Cross-check independent PPU function-finder candidates against exact Ghidra ranges.

This tool reports candidate evidence only. A detector range is never promoted to
a confirmed function merely because its start/end look plausible.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from bisect import bisect_right
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_address(value: Any) -> int:
    return int(str(value), 0)


def parse_ranges(document: dict[str, Any], name: str) -> tuple[list[tuple[int, int]], list[int]]:
    rows = document.get("ranges", {}).get(name)
    if not isinstance(rows, list):
        raise ValueError(f"missing Ghidra range list: {name}")
    result: list[tuple[int, int]] = []
    previous_end = -1
    for row in rows:
        start, end = parse_address(row["start"]), parse_address(row["end"]) + 1
        if start < 0 or end <= start or start < previous_end:
            raise ValueError(f"invalid or overlapping Ghidra ranges: {name}")
        result.append((start, end))
        previous_end = end
    return result, [start for start, _ in result]


def contains(ranges: list[tuple[int, int]], starts: list[int], address: int) -> bool:
    index = bisect_right(starts, address) - 1
    return index >= 0 and ranges[index][0] <= address < ranges[index][1]


def extent_inside_one_range(ranges: list[tuple[int, int]], starts: list[int],
                            start: int, end: int) -> bool:
    index = bisect_right(starts, start) - 1
    return index >= 0 and ranges[index][0] <= start and end <= ranges[index][1]


def build_report(elf: bytes, detector: dict[str, Any] | list[dict[str, Any]],
                 ghidra_ranges: dict[str, Any], ghidra_functions: dict[str, Any],
                 opd: list[dict[str, Any]], inventory: dict[str, Any]) -> dict[str, Any]:
    digest = sha256(elf)
    if (ghidra_ranges.get("schema") != 1
            or ghidra_ranges.get("mode") != "existing_project_read_only_no_analysis"
            or ghidra_ranges.get("elf_sha256") != digest):
        raise ValueError("stale or unsupported Ghidra range report")
    # find_functions.py emits the function array directly. Accept that native
    # format as well as a wrapped report so the documented pipeline composes.
    rows = detector if isinstance(detector, list) else detector.get("functions")
    gh_functions = ghidra_functions.get("functions")
    if not isinstance(rows, list) or not isinstance(gh_functions, list):
        raise ValueError("detector or Ghidra function list is missing")
    bodies, body_starts = parse_ranges(ghidra_ranges, "function_bodies")
    instructions, instruction_starts = parse_ranges(ghidra_ranges, "instructions")
    gh_starts = {parse_address(row["addr"]) for row in gh_functions}
    opd_starts = {parse_address(row["start"]) for row in opd}
    inventory_rows = inventory.get("ppu_functions")
    if not isinstance(inventory_rows, list):
        raise ValueError("code inventory has no PPU function list")
    generated_starts = {parse_address(row["address"]) for row in inventory_rows
                        if row.get("generated_definition") is True}
    calls = {parse_address(value) for value in ghidra_ranges.get("direct_targets", {}).get("calls", [])}
    branches = {parse_address(value) for value in ghidra_ranges.get("direct_targets", {}).get("branches", [])}

    total_starts: set[int] = set()
    extra: list[dict[str, Any]] = []
    strict: list[dict[str, Any]] = []
    previous_detector_end = -1
    for row in rows:
        start, end = parse_address(row["start"]), parse_address(row["end"])
        if end <= start or (end - start) % 4:
            raise ValueError("detector emitted an empty, reversed, or unaligned range")
        if start < previous_detector_end:
            raise ValueError("detector function ranges overlap or are not ordered")
        previous_detector_end = end
        if start in total_starts:
            raise ValueError("detector emitted duplicate function starts")
        total_starts.add(start)
        if start in gh_starts:
            continue
        extra.append(row)
        fully_listed = extent_inside_one_range(instructions, instruction_starts, start, end)
        is_start_instruction = contains(instructions, instruction_starts, start)
        outside_body = not contains(bodies, body_starts, start)
        if (row.get("has_prologue") is True and row.get("has_epilogue") is True
                and fully_listed and is_start_instruction and outside_body):
            strict.append(row)

    def evidence_counts(candidates: list[dict[str, Any]]) -> dict[str, int]:
        return {
            "exact_ghidra_instruction_start": sum(contains(instructions, instruction_starts,
                                                              parse_address(row["start"]))
                                                  for row in candidates),
            "outside_ghidra_function_bodies": sum(not contains(bodies, body_starts,
                                                               parse_address(row["start"]))
                                                   for row in candidates),
            "prologue_and_epilogue": sum(row.get("has_prologue") is True
                                          and row.get("has_epilogue") is True for row in candidates),
            "ghidra_direct_call_targets": sum(parse_address(row["start"]) in calls for row in candidates),
            "ghidra_direct_branch_targets": sum(parse_address(row["start"]) in branches for row in candidates),
            "opd_starts": sum(parse_address(row["start"]) in opd_starts for row in candidates),
            "generated_definitions": sum(parse_address(row["start"]) in generated_starts for row in candidates),
            "detector_incoming_callers": sum(int(row.get("num_callers", 0)) > 0 for row in candidates),
        }

    return {
        "schema": "lbpk.ppu-detector-candidate-audit.v1",
        "elf_sha256": digest,
        "detector_function_count": len(rows),
        "detector_starts_matching_ghidra": len(rows) - len(extra),
        "detector_starts_not_in_ghidra": len(extra),
        "not_in_ghidra_evidence": evidence_counts(extra),
        "strict_shape_candidates": len(strict),
        "strict_shape_candidate_evidence": evidence_counts(strict),
        "confirmed_new_function_count": 0,
        "limitations": [
            "The independent detector is heuristic; its end is not accepted as a boundary without corroboration.",
            "A prologue/epilogue-shaped interval fully covered by Ghidra instructions is still only a candidate.",
            "Missing direct references do not prove dead code; indirect callbacks and data-derived entries may exist.",
            "This report does not add candidates to the game function inventory.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--detector", type=Path, required=True,
                        help="JSON from ps3recomp/tools/find_functions.py --json")
    parser.add_argument("--ghidra-ranges", type=Path,
                        default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--ghidra-functions", type=Path,
                        default=ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--opd", type=Path, default=ROOT / "out/EBOOT.functions.json")
    parser.add_argument("--inventory", type=Path, default=ROOT / "build/analysis/code_inventory.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ppu_detector_candidates.json")
    args = parser.parse_args()
    if ROOT / "build/private" not in args.output.resolve().parents:
        parser.error("address-free detector audit must be written under build/private")
    try:
        elf = args.elf.read_bytes()
        report = build_report(elf, json.loads(args.detector.read_text()),
                              json.loads(args.ghidra_ranges.read_text()),
                              json.loads(args.ghidra_functions.read_text()),
                              json.loads(args.opd.read_text()), json.loads(args.inventory.read_text()))
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in (
        "detector_function_count", "detector_starts_matching_ghidra",
        "detector_starts_not_in_ghidra", "strict_shape_candidates",
        "confirmed_new_function_count")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
