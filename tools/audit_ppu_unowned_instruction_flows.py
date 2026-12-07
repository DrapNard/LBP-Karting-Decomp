#!/usr/bin/env python3
"""Summarize saved Ghidra instructions outside all saved function bodies.

The saved interval export contains unique direct-flow destinations but not
their source instructions. This audit therefore reports intersections only;
it never claims reachability, ownership, or a new function boundary. All
address-bearing source data stays in build/private and the compact report
contains counts only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def parse_ranges(doc: dict[str, Any], key: str) -> list[tuple[int, int]]:
    raw = doc.get("ranges", {}).get(key)
    if not isinstance(raw, list):
        raise ValueError(f"missing {key} ranges")
    result = []
    previous_end = -1
    for row in raw:
        start, end = int(row["start"], 0), int(row["end"], 0)
        if start > end or start <= previous_end:
            raise ValueError(f"{key} ranges must be sorted, nonempty, and nonoverlapping")
        result.append((start, end))
        previous_end = end
    return result


def subtract_ranges(source: list[tuple[int, int]], remove: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return exact inclusive intervals in source that are absent from remove."""
    result: list[tuple[int, int]] = []
    j = 0
    for start, end in source:
        while j < len(remove) and remove[j][1] < start:
            j += 1
        cursor = start
        k = j
        while k < len(remove) and remove[k][0] <= end:
            cut_start, cut_end = remove[k]
            if cut_start > cursor:
                result.append((cursor, min(end, cut_start - 1)))
            cursor = max(cursor, cut_end + 1)
            if cursor > end:
                break
            k += 1
        if cursor <= end:
            result.append((cursor, end))
    return [(start, end) for start, end in result if start <= end]


def parse_targets(doc: dict[str, Any], key: str) -> list[int]:
    raw = doc.get("direct_targets", {}).get(key)
    if not isinstance(raw, list):
        raise ValueError(f"missing direct {key} targets")
    values = [int(value, 0) for value in raw]
    if values != sorted(set(values)):
        raise ValueError(f"direct {key} targets must be sorted and unique")
    return values


def intersect_targets(targets: list[int], spans: list[tuple[int, int]]) -> tuple[int, int]:
    """Count unique targets in spans and those at a span's first byte."""
    span_starts = {start for start, _ in spans}
    hits = 0
    at_start = 0
    j = 0
    for target in targets:
        while j < len(spans) and spans[j][1] < target:
            j += 1
        if j < len(spans) and spans[j][0] <= target <= spans[j][1]:
            hits += 1
            at_start += target in span_starts
    return hits, at_start


def summarize(doc: dict[str, Any], expected_elf_sha256: str | None = None) -> dict[str, Any]:
    if doc.get("schema") != 1 or doc.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("unsupported Ghidra listing range export")
    elf_hash = doc.get("elf_sha256")
    if not isinstance(elf_hash, str) or len(elf_hash) != 64:
        raise ValueError("listing export has no valid ELF SHA-256")
    if expected_elf_sha256 and elf_hash != expected_elf_sha256:
        raise ValueError("listing export ELF SHA-256 does not match the selected ELF")
    instructions = parse_ranges(doc, "instructions")
    functions = parse_ranges(doc, "function_bodies")
    orphan = subtract_ranges(instructions, functions)
    orphan_bytes = sum(end - start + 1 for start, end in orphan)
    calls = parse_targets(doc, "calls")
    branches = parse_targets(doc, "branches")
    call_hits, call_at_start = intersect_targets(calls, orphan)
    branch_hits, branch_at_start = intersect_targets(branches, orphan)
    return {
        "schema": "lbpk.ppu-unowned-instruction-flow-audit.v1",
        "elf_sha256": elf_hash,
        "instruction_bytes_outside_function_body_union": orphan_bytes,
        "disjoint_unowned_instruction_interval_count": len(orphan),
        "direct_flow_destination_intersections": {
            "call_destination_count_in_unowned_instructions": call_hits,
            "call_destinations_at_interval_start": call_at_start,
            "branch_destination_count_in_unowned_instructions": branch_hits,
            "branch_destinations_at_interval_start": branch_at_start,
            "branch_destinations_inside_interval": branch_hits - branch_at_start,
        },
        "interpretation": [
            "Destinations are unique addresses from direct flow references in the saved Listing; source addresses are absent from this export.",
            "A branch destination in an unowned instruction interval does not establish that the source is reachable or identify a source function.",
            "Branch targets can be internal control-flow labels and are not promoted to function starts.",
            "No direct call destination was observed in the unowned instruction set; indirect calls and callbacks are not ruled out.",
            "This is a census of saved Listing facts, not semantic or execution coverage.",
        ],
    }


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listing", type=Path, default=root / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--output", type=Path,
                        default=root / "build/private/ppu_unowned_instruction_flow_audit.json")
    args = parser.parse_args()
    output = args.output.resolve()
    private = (root / "build/private").resolve()
    if private not in output.parents:
        parser.error("report must stay under build/private")
    try:
        doc = json.loads(args.listing.read_text(encoding="utf-8"))
        report = summarize(doc, file_hash(args.elf))
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    report["input_hashes"] = {"listing_sha256": file_hash(args.listing), "elf_sha256": file_hash(args.elf)}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "instruction_bytes_outside_function_body_union": report["instruction_bytes_outside_function_body_union"],
        "disjoint_unowned_instruction_interval_count": report["disjoint_unowned_instruction_interval_count"],
        **report["direct_flow_destination_intersections"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
