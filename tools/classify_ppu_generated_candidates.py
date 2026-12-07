#!/usr/bin/env python3
"""Classify generated PPU starts against exact saved Ghidra listing evidence.

This is a candidate triage report, not a function discovery oracle. In
particular, a decoded instruction or branch target is not promoted to a
function boundary, and lack of a direct call does not rule out indirect entry.
Address-bearing output is restricted to build/private.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def ranges(doc: dict[str, Any], key: str) -> list[tuple[int, int]]:
    raw = doc.get("ranges", {}).get(key)
    if not isinstance(raw, list):
        raise ValueError(f"missing exact {key} ranges")
    result: list[tuple[int, int]] = []
    previous = -1
    for row in raw:
        start, end = int(row["start"], 0), int(row["end"], 0)
        if start > end or start <= previous:
            raise ValueError(f"{key} ranges are invalid or overlap")
        result.append((start, end))
        previous = end
    return result


def contains(items: list[tuple[int, int]], address: int) -> bool:
    # The lists are small enough (tens of thousands) that this simple binary
    # search keeps the validation logic dependency-free and easy to audit.
    lo, hi = 0, len(items)
    while lo < hi:
        mid = (lo + hi) // 2
        if items[mid][0] <= address:
            lo = mid + 1
        else:
            hi = mid
    return lo > 0 and items[lo - 1][1] >= address


def build_report(inventory: dict, functions: dict, listing: dict) -> dict:
    if listing.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("listing export is not the expected read-only saved-project export")
    if listing.get("elf_sha256") != functions.get("source_elf_sha256", listing.get("elf_sha256")):
        raise ValueError("Ghidra exports do not identify the same ELF")
    if inventory.get("source_elf_sha256") not in (None, listing.get("elf_sha256")):
        raise ValueError("inventory ELF SHA-256 does not match Ghidra export")

    rows = inventory.get("ppu_functions")
    gh_rows = functions.get("functions")
    if not isinstance(rows, list) or not isinstance(gh_rows, list):
        raise ValueError("inventory or Ghidra function array missing")
    generated = {int(row["address"], 0) for row in rows
                 if row.get("generated_definition") is True}
    known = {int(row["addr"], 0) for row in gh_rows}
    candidates = generated - known
    instruction_ranges = ranges(listing, "instructions")
    body_ranges = ranges(listing, "function_bodies")
    call_targets = {int(x, 0) for x in listing.get("direct_targets", {}).get("calls", [])}
    branch_targets = {int(x, 0) for x in listing.get("direct_targets", {}).get("branches", [])}

    buckets: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    for address in candidates:
        aligned = address % 4 == 0
        in_listing_instruction = aligned and contains(instruction_ranges, address)
        in_function_body = contains(body_ranges, address)
        direct_call_target = address in call_targets
        direct_branch_target = address in branch_targets
        key = ("instruction" if in_listing_instruction else "not_instruction") + ":" + (
            "inside_body" if in_function_body else "outside_body") + ":" + (
            "call_target" if direct_call_target else "no_direct_call_target") + ":" + (
            "branch_target" if direct_branch_target else "no_direct_branch_target")
        buckets[key] = buckets.get(key, 0) + 1
        examples.setdefault(key, [])
        if len(examples[key]) < 20:
            examples[key].append(f"0x{address:08X}")

    return {
        "schema": "lbpk.ppu-generated-start-triage.v1",
        "elf_sha256": listing["elf_sha256"],
        "counts": {
            "generated_starts": len(generated),
            "saved_ghidra_function_starts": len(known),
            "generated_only_unconfirmed_candidates": len(candidates),
            "candidate_partition_sum": sum(buckets.values()),
        },
        "candidate_evidence_buckets": [
            {"evidence": key, "count": count, "sample_addresses_private": examples[key]}
            for key, count in sorted(buckets.items())
        ],
        "limitations": [
            "Generated starts absent from Ghidra remain unconfirmed function candidates.",
            "Listing instruction membership is an instruction-start clue, not a function-boundary proof.",
            "A direct branch target is compatible with an internal basic block and is not promoted to a function.",
            "No direct call target does not exclude indirect calls, callbacks, jump tables, or computed entry points.",
            "This report does not infer semantics, dead code, or code/data classification outside saved Ghidra ranges.",
        ],
    }


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--functions", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--listing", type=Path, default=root / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--output", type=Path, default=root / "build/private/ppu_generated_start_triage.json")
    args = parser.parse_args()
    out = args.output.resolve()
    private = (root / "build/private").resolve()
    if private not in out.parents:
        parser.error("address-bearing output must stay under build/private")
    try:
        docs = [json.loads(p.read_text(encoding="utf-8")) for p in
                (args.inventory, args.functions, args.listing)]
        report = build_report(*docs)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    report["input_sha256"] = {p.name: sha256(p) for p in
                              (args.inventory, args.functions, args.listing)}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(out), **report["counts"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
