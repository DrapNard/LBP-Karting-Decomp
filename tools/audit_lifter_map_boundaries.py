#!/usr/bin/env python3
"""Check whether whole-title lifter-map ends are actual PPU function bounds.

The saved lifter map is used to partition a whole-title lift. This audit
compares it with OPD starts and exact Ghidra function ranges, and emits only
counts/hashes so guest addresses remain private.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def address(value: Any) -> int:
    return int(str(value), 0)


def address_map(rows: Any, label: str, *, end_field: str = "end") -> list[tuple[int, int]]:
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{label} must be a nonempty array")
    result = []
    seen = set()
    previous_start = -1
    for row in rows:
        if not isinstance(row, dict) or "start" not in row or end_field not in row:
            raise ValueError(f"malformed {label} entry")
        start, end = address(row["start"]), address(row[end_field])
        if start in seen or start <= previous_start or end <= start:
            raise ValueError(f"{label} starts must be unique/sorted and ranges nonempty")
        result.append((start, end))
        seen.add(start)
        previous_start = start
    return result


def analyze(lifter_rows: Any, opd_rows: Any, ghidra_rows: Any,
            elf_sha256: str, input_hashes: dict[str, str]) -> dict[str, Any]:
    lifter = address_map(lifter_rows, "lifter-map", end_field="end")
    opd = address_map(opd_rows, "OPD function map", end_field="end")
    ghidra = address_map(ghidra_rows, "Ghidra function ranges", end_field="end")
    lifter_starts = {start for start, _ in lifter}
    opd_starts = {start for start, _ in opd}
    ghidra_ends = dict(ghidra)
    if lifter_starts != opd_starts:
        raise ValueError("lifter-map starts disagree with OPD function starts")

    next_start_matches = sum(lifter[i][1] == lifter[i + 1][0]
                             for i in range(len(lifter) - 1))
    ghidra_matched = [(start, end, ghidra_ends[start]) for start, end in lifter
                      if start in ghidra_ends]
    exact_extent_matches = sum(map_end == ghidra_end
                               for _start, map_end, ghidra_end in ghidra_matched)
    segment_contains_ghidra_body = sum(map_end >= ghidra_end
                                       for _start, map_end, ghidra_end in ghidra_matched)
    return {
        "schema": "lbpk.lifter-map-boundary-audit.v1",
        "elf_sha256": elf_sha256,
        "input_sha256": dict(sorted(input_hashes.items())),
        "counts": {
            "lifter_map_entries": len(lifter),
            "opd_function_starts": len(opd),
            "starts_common_to_lifter_map_and_opd": len(lifter_starts),
            "saved_ghidra_function_ranges": len(ghidra),
            "lifter_map_starts_with_exact_ghidra_range": len(ghidra_matched),
            "lifter_end_equals_next_start_pairs": next_start_matches,
            "lifter_end_is_following_opd_start_pairs": next_start_matches,
            "lifter_ranges_with_exact_ghidra_end": exact_extent_matches,
            "lifter_ranges_without_exact_ghidra_end": len(ghidra_matched) - exact_extent_matches,
            "lifter_ranges_ending_after_or_at_ghidra_function_end": segment_contains_ghidra_body,
        },
        "conclusion": {
            "lifter_map_end_semantics": "whole-title lift segment boundary; it is the next OPD start except at the terminal sentinel",
            "use_lifter_map_end_as_function_size_without_crosscheck": False,
            "function_end_evidence": "an endpoint matching an exact saved Ghidra body end is independently confirmed; other segment ends are not function boundaries",
        },
        "limitations": [
            "The audit validates start correspondence and endpoint behavior; it does not prove semantic function understanding.",
            "The terminal lifter-map end is a segmentation sentinel and is not interpreted as a function boundary.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--lifter-map", type=Path, default=ROOT / "build/analysis/lifter-map/functions.json")
    parser.add_argument("--opd", type=Path, default=ROOT / "out/EBOOT.functions.json")
    parser.add_argument("--ghidra", type=Path, default=ROOT / "build/analysis/lifter-map/ghidra_functions.json")
    parser.add_argument("--analysis-manifest", type=Path,
                        default=ROOT / "build/analysis/ghidra-ppu-export/analysis_manifest.json")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/lifter_map_boundary_audit.json")
    args = parser.parse_args()
    private = (ROOT / "build/private").resolve()
    output = args.output.resolve()
    if private not in output.parents:
        parser.error("address-derived audit output must remain under build/private")
    paths = {"elf": args.elf, "lifter_map": args.lifter_map, "opd": args.opd,
             "ghidra": args.ghidra, "analysis_manifest": args.analysis_manifest}
    for label, path in paths.items():
        if not path.is_file():
            parser.error(f"{label} input not found: {path}")
    try:
        elf_sha = sha256(args.elf)
        manifest = json.loads(args.analysis_manifest.read_text(encoding="utf-8"))
        if manifest.get("elf_sha256") != elf_sha:
            raise ValueError("saved Ghidra analysis manifest ELF SHA-256 mismatch")
        report = analyze(*(json.loads(path.read_text(encoding="utf-8")) for path in
                           (args.lifter_map, args.opd, args.ghidra)), elf_sha,
                         {label: sha256(path) for label, path in paths.items()})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["counts"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
