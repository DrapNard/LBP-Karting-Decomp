#!/usr/bin/env python3
"""Summarize direct flows from saved Listing instructions into orphan code.

Consumes the private read-only Ghidra interval export. Source ownership says
only whether the source instruction has a containing saved function; it is not
a dynamic reachability proof. Output is a compact count-only private report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from ghidra_coverage_ranges import validate_ranges  # noqa: E402


def summarize(doc: dict[str, Any]) -> dict[str, Any]:
    edges = doc.get("orphan_flow_edges")
    if not isinstance(edges, list):
        raise ValueError("listing export does not contain orphan flow edges")
    by_kind_owner: Counter[tuple[str, str]] = Counter()
    source_sets: dict[tuple[str, str], set[int]] = {}
    all_sources: set[int] = set()
    all_targets: set[int] = set()
    functions: set[int] = set()
    branch_edges = call_edges = 0
    for edge in edges:
        kind, ownership = edge["kind"], edge["source_ownership"]
        source, target = int(edge["source"], 0), int(edge["target"], 0)
        by_kind_owner[(kind, ownership)] += 1
        source_sets.setdefault((kind, ownership), set()).add(source)
        all_sources.add(source)
        all_targets.add(target)
        if kind == "branch":
            branch_edges += 1
        else:
            call_edges += 1
        if edge["source_function"] is not None:
            functions.add(int(edge["source_function"], 0))
    groups = []
    for key in sorted(by_kind_owner):
        groups.append({
            "flow_kind": key[0],
            "source_ownership": key[1],
            "edge_count": by_kind_owner[key],
            "unique_source_instruction_count": len(source_sets[key]),
        })
    return {
        "schema": "lbpk.ppu-orphan-flow-sources.v1",
        "elf_sha256": doc["elf_sha256"],
        "direct_flow_edges_into_unowned_instructions": len(edges),
        "edge_kind_counts": {"branch": branch_edges, "call": call_edges},
        "unique_source_instruction_count": len(all_sources),
        "unique_destination_instruction_count": len(all_targets),
        "unique_containing_function_count_for_owned_sources": len(functions),
        "source_ownership_groups": groups,
        "limitations": [
            "A source tagged function_entry/function_body belongs to a saved Ghidra function body; this does not prove execution reached that instruction.",
            "A source tagged unknown has no containing saved Ghidra function in this Listing export.",
            "The report is based on static direct-flow references only; computed branches, indirect calls, runtime callbacks, and execution traces are outside scope.",
            "A flow into an unowned instruction interval does not establish a new function boundary or the full extent of a function.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listing", type=Path, default=ROOT / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "build/private/ppu_orphan_flow_sources.json")
    args = parser.parse_args()
    output = args.output.resolve()
    private = (ROOT / "build/private").resolve()
    if private not in output.parents:
        parser.error("report must stay under build/private")
    try:
        doc = json.loads(args.listing.read_text(encoding="utf-8"))
        elf_hash = hashlib.sha256(args.elf.read_bytes()).hexdigest()
        validate_ranges(doc, elf_hash)
        report = summarize(doc)
        report["input_hashes"] = {
            "listing_sha256": hashlib.sha256(args.listing.read_bytes()).hexdigest(),
            "elf_sha256": elf_hash,
        }
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "direct_flow_edges_into_unowned_instructions": report["direct_flow_edges_into_unowned_instructions"],
        "edge_kind_counts": report["edge_kind_counts"],
        "source_ownership_groups": report["source_ownership_groups"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
