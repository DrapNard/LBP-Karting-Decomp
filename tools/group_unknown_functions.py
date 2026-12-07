#!/usr/bin/env python3
"""Build low-confidence navigation clusters from a saved Ghidra export.

Clusters group unknown functions by Ghidra's instruction-shape fingerprint,
then refine exact-shape groups by the fingerprints of their resolved direct
callers and callees. They are similarity/navigation hints only: this tool does
not rename functions, infer a semantic role, delete code, or prove equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


DEFAULT_PLACEHOLDER = re.compile(
    r"^(?:FUN_|LAB_|SUB_|thunk_FUN_|func_)[0-9A-Fa-f]*$", re.IGNORECASE)


def parse_address(value) -> int:
    return int(str(value), 0)


def meaningful_name(value) -> bool:
    name = str(value or "")
    if name.startswith("."):
        name = name.rsplit(".", 1)[-1]
    return bool(name and not DEFAULT_PLACEHOLDER.fullmatch(name))


def records(doc, key: str) -> list[dict]:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict) and isinstance(doc.get(key), list):
        return doc[key]
    return []


def _neighbor_fingerprints(values, functions_by_address):
    fingerprints = []
    unresolved = 0
    for raw in values or []:
        try:
            address = parse_address(raw.get("addr") if isinstance(raw, dict) else raw)
        except (TypeError, ValueError):
            unresolved += 1
            continue
        target = functions_by_address.get(address)
        if target is None:
            unresolved += 1
            continue
        fingerprints.append(target.get("structural_fingerprint") or "missing-fingerprint")
    return tuple(sorted(fingerprints)), unresolved


def _candidate_group(group_id: str, basis: str, fingerprint: str,
                     members: list[dict], graph_signature: dict | None = None):
    member_rows = sorted(members, key=lambda row: parse_address(row["addr"]))
    sources = Counter(row.get("source", "unknown") for row in member_rows)
    result = {
        "group_id": group_id,
        "basis": basis,
        "confidence": "low_candidate",
        "provenance": "saved_ghidra_export",
        "structural_fingerprint": fingerprint,
        "member_count": len(member_rows),
        "members": [
            {"address": f"0x{parse_address(row['addr']):08X}",
             "name": row.get("name", "unknown")}
            for row in member_rows
        ],
        "source_counts": dict(sorted(sources.items())),
        "semantic_role": None,
        "rename_or_removal_allowed": False,
    }
    if graph_signature is not None:
        result["resolved_direct_neighbor_shape"] = graph_signature
    return result


def build_report(function_inventory: dict, registry_doc: dict,
                 symbol_doc: dict | None = None) -> dict:
    functions = records(function_inventory, "functions")
    if not functions:
        raise ValueError("Ghidra inventory has no functions")
    annotations = records(registry_doc, "symbols")
    curated = {}
    for row in annotations:
        try:
            curated[parse_address(row.get("address", row.get("addr")))] = row
        except (TypeError, ValueError):
            continue
    symbols = records(symbol_doc or [], "symbols")
    symbol_by_address = {}
    for row in symbols:
        try:
            symbol_by_address[parse_address(row.get("address", row.get("addr")))] = row
        except (TypeError, ValueError):
            continue

    by_address = {}
    all_by_address = {}
    unknown = []
    exclusion_counts = Counter()
    for row in functions:
        try:
            address = parse_address(row.get("addr", row.get("address")))
        except (TypeError, ValueError):
            exclusion_counts["invalid_address"] += 1
            continue
        all_by_address[address] = row
        if row.get("external"):
            exclusion_counts["external"] += 1
            continue
        if row.get("thunk"):
            exclusion_counts["thunk"] += 1
            continue
        registry_row = curated.get(address, {})
        symbol = symbol_by_address.get(address, {})
        if registry_row.get("name"):
            exclusion_counts["semantic_registry_named"] += 1
            continue
        if meaningful_name(row.get("name")) or meaningful_name(symbol.get("name")):
            exclusion_counts["meaningfully_named"] += 1
            continue
        by_address[address] = row
        unknown.append(row)

    structural = defaultdict(list)
    for row in unknown:
        fingerprint = row.get("structural_fingerprint")
        if fingerprint:
            structural[str(fingerprint)].append(row)
        else:
            exclusion_counts["missing_structural_fingerprint"] += 1

    structure_groups = []
    refined = defaultdict(list)
    graph_metadata = {}
    for fingerprint, members in sorted(structural.items()):
        if len(members) < 2:
            continue
        structure_groups.append(_candidate_group(
            f"sf:{fingerprint[:24]}", "exact_instruction_shape", fingerprint, members))
        for row in members:
            callees, unresolved_callees = _neighbor_fingerprints(
                row.get("callees"), all_by_address)
            callers, unresolved_callers = _neighbor_fingerprints(
                row.get("callers"), all_by_address)
            key = (fingerprint, callees, unresolved_callees,
                   callers, unresolved_callers)
            refined[key].append(row)
            graph_metadata[key] = {
                "caller_fingerprints": list(callers),
                "callee_fingerprints": list(callees),
                "unresolved_direct_caller_edges_per_member": unresolved_callers,
                "unresolved_direct_callee_edges_per_member": unresolved_callees,
            }

    refined_groups = []
    for key, members in sorted(refined.items(), key=lambda item: item[0]):
        if len(members) < 2:
            continue
        fingerprint = key[0]
        payload = json.dumps(key, separators=(",", ":"), ensure_ascii=True).encode()
        group_hash = hashlib.sha256(payload).hexdigest()[:24]
        refined_groups.append(_candidate_group(
            f"cg:{group_hash}", "instruction_shape_plus_resolved_direct_call_neighborhood",
            fingerprint, members, graph_metadata[key]))

    algorithm = function_inventory.get("fingerprint_algorithm") if isinstance(function_inventory, dict) else None
    note = function_inventory.get("analysis_note") if isinstance(function_inventory, dict) else None
    return {
        "schema": 1,
        "generator": "tools/group_unknown_functions.py",
        "source": "saved_ghidra_export",
        "fingerprint_algorithm": algorithm or "unspecified",
        "fingerprint_interpretation": note or "Ghidra fingerprint is a similarity hint, not an equivalence proof.",
        "policy": {
            "confidence": "low_candidate_only",
            "unknown_definition": "not named by semantic registry or meaningful binary/Ghidra symbol",
            "graph_scope": "resolved direct Ghidra callers/callees only; indirect calls and callbacks may be missing",
            "semantic_role": "never inferred",
            "renaming_or_removal": "never performed or authorized by these groups",
        },
        "summary": {
            "input_function_count": len(functions),
            "unknown_candidate_function_count": len(unknown),
            "unknown_with_fingerprint_count": sum(bool(row.get("structural_fingerprint")) for row in unknown),
            "exact_shape_group_count": len(structure_groups),
            "exact_shape_grouped_function_count": sum(row["member_count"] for row in structure_groups),
            "callgraph_refined_group_count": len(refined_groups),
            "callgraph_refined_function_count": sum(row["member_count"] for row in refined_groups),
            "excluded_counts": dict(sorted(exclusion_counts.items())),
        },
        "exact_shape_groups": structure_groups,
        "callgraph_refined_groups": refined_groups,
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-functions", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--registry", type=Path,
                        default=root / "registry/ppu_symbols.consolidated.json")
    parser.add_argument("--symbols", type=Path,
                        help="Optional saved symbol_provenance.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    inventory = json.loads(args.ghidra_functions.read_text(encoding="utf-8"))
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    symbols = json.loads(args.symbols.read_text(encoding="utf-8")) if args.symbols else None
    report = build_report(inventory, registry, symbols)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, separators=(",", ":"), ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print(json.dumps(report["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
