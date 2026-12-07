#!/usr/bin/env python3
"""Convert a saved Ghidra export + semantic registry into existing lifter inputs.

No analysis is run here. Registry annotations win over Ghidra labels; Ghidra
signatures remain unverified candidates; no function is dropped merely because
the call graph lacks a reference.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def addr(value) -> int:
    return int(str(value), 0)


def ident(value: str) -> str:
    result = re.sub(r"[^A-Za-z0-9_]", "_", value)
    if not result or result[0].isdigit():
        result = "fn_" + result
    return result


def registry_replacement_is_safe(record: dict, address: int) -> bool:
    repl = record.get("replacement")
    return bool(
        isinstance(repl, dict)
        and repl.get("status") == "validated"
        and repl.get("abi_verified") is True
        and repl.get("semantic_equivalence") == "proven"
        and repl.get("symbol") == f"func_{address:08X}"
        and repl.get("link_evidence")
    )


def build(function_inventory: dict, symbol_doc: dict, registry_doc: dict,
          baseline_functions: list[dict] | None = None):
    funcs = function_inventory.get("functions") if isinstance(function_inventory, dict) else None
    if not isinstance(funcs, list):
        raise ValueError("Ghidra inventory is missing its functions array")
    symbols = symbol_doc.get("symbols", [])
    annotations = registry_doc.get("symbols", [])
    symbol_by_addr = {}
    for symbol in symbols:
        try:
            symbol_by_addr[addr(symbol["address"])] = symbol
        except (KeyError, TypeError, ValueError):
            continue
    registry_by_addr = {}
    for row in annotations:
        try:
            registry_by_addr[addr(row.get("address", row.get("addr")))] = row
        except (TypeError, ValueError):
            continue

    # The exported signature sidecar is ordered independently of the function
    # inventory. Index it once; a repeated linear search here turns a 36k
    # function map into over a billion address comparisons.
    signatures_by_addr = {}
    for row in symbol_doc.get("function_signatures", []):
        try:
            signatures_by_addr[addr(row["addr"])] = row
        except (KeyError, TypeError, ValueError):
            continue

    ghidra_ranges = []
    names = {}
    graph_nodes = []
    signature_candidates = []
    untyped_ghidra_signatures = 0
    replacement_candidates = []
    excluded = []
    for fn in funcs:
        start = addr(fn["addr"])
        size = int(fn.get("size_bytes", 0))
        if fn.get("external") or size <= 0:
            continue
        end = start + size
        annotation = registry_by_addr.get(start, {})
        symbol = symbol_by_addr.get(start, {})
        name = annotation.get("name") or symbol.get("name") or fn.get("name") or f"func_{start:08X}"
        source = "registry" if annotation.get("name") else (
            "symbol" if symbol.get("name") else "ghidra")
        evidence_row = annotation if annotation.get("name") else symbol if symbol.get("name") else fn
        module = (annotation.get("module") or annotation.get("middleware") or
                  symbol.get("module") or symbol.get("library") or
                  annotation.get("category") or symbol.get("category"))

        ghidra_ranges.append({"start": f"0x{start:08X}", "end": f"0x{end:08X}"})
        names[f"0x{start:08X}"] = {
            "label": name,
            "cident": ident(name),
            "src": source,
            # Preserve the evidence trail for source readers. Confidence is a
            # claim from the source record, not an endorsement by the mapper.
            "confidence": evidence_row.get("confidence", "unspecified"),
            "module": module or "unclassified",
            "evidence": evidence_row.get("evidence", ""),
            "evidence_source": evidence_row.get("source", ""),
            "abi_verified": annotation.get("abi_verified") is True,
            "semantic_equivalence": annotation.get("semantic_equivalence", "unverified"),
            "replacement_validated": registry_replacement_is_safe(annotation, start),
        }
        graph_nodes.append({
            "address": f"0x{start:08X}",
            "name": name,
            "callees": fn.get("callees", []),
            "callers": fn.get("callers", []),
            "direct_call_count": fn.get("direct_call_count", len(fn.get("callees", []))),
            "indirect_edges_resolved": False,
        })

        signature = annotation.get("native_signature_candidate") or annotation.get("signature")
        verified = bool(annotation.get("abi_verified") and
                         annotation.get("semantic_equivalence") == "proven")
        if signature:
            signature_candidates.append({
                "address": f"0x{start:08X}", "name": name,
                "source": "registry", "verification": "registry_verified" if verified else "registry_unverified",
                "signature": signature,
            })
        else:
            # Ghidra's inferred parameters can suggest PPU ABI registers but do
            # not prove the title's call contract or HLE boundaries.
            gh_signature = signatures_by_addr.get(start)
            if gh_signature:
                ret = gh_signature.get("return") or {}
                params = gh_signature.get("parameters", [])
                has_abi_evidence = (
                    ret.get("type") not in (None, "undefined")
                    or ret.get("storage") not in (None, "<UNASSIGNED>")
                    or any(p.get("storage") not in (None, "<UNASSIGNED>")
                           or p.get("source") not in (None, "DEFAULT") for p in params)
                )
                if has_abi_evidence:
                    signature_candidates.append({
                        "address": f"0x{start:08X}", "name": name,
                        "source": "ghidra", "verification": gh_signature.get(
                            "analysis_status", "candidate_unverified_abi"),
                        "signature": gh_signature,
                    })
                else:
                    untyped_ghidra_signatures += 1

        replacement = annotation.get("replacement")
        if replacement:
            safe = registry_replacement_is_safe(annotation, start)
            row = {"address": f"0x{start:08X}", "name": name,
                   "replacement": replacement, "validated": safe}
            replacement_candidates.append(row)
            if safe:
                excluded.append(row)

    ghidra_ranges.sort(key=lambda x: addr(x["start"]))
    excluded_starts = {addr(row["address"]) for row in excluded}
    # Exact Ghidra ranges are useful for bounded lifter jobs. The preserved
    # whole-title input remains the existing coarser segmentation, because
    # Ghidra did not recover every one of the checked-in generated entries.
    exact_ranges = [row for row in ghidra_ranges if addr(row["start"]) not in excluded_starts]
    graph_edges = sorted({
        (node["address"], target)
        for node in graph_nodes for target in node["callees"]
    })
    baseline = set()
    for row in baseline_functions or []:
        try:
            baseline.add(addr(row["start"]))
        except (KeyError, ValueError, TypeError):
            pass
    ghidra_starts = {addr(row["start"]) for row in ghidra_ranges}
    summary = {
        "ghidra_function_ranges": len(ghidra_ranges),
        "baseline_function_ranges": len(baseline),
        "baseline_is_coarse_segmentation": bool(baseline),
        "only_in_ghidra_vs_baseline_starts": len(ghidra_starts - baseline) if baseline else None,
        "only_in_baseline_vs_ghidra_starts": len(baseline - ghidra_starts) if baseline else None,
        "registry_names": sum(row["src"] == "registry" for row in names.values()),
        "ghidra_or_symbol_names": sum(row["src"] != "registry" for row in names.values()),
        "direct_call_edges": len(graph_edges),
        "native_signature_candidates": len(signature_candidates),
        "untyped_ghidra_signature_records": untyped_ghidra_signatures,
        "replacement_candidates": len(replacement_candidates),
        "validated_replacements_excluded": len(excluded),
        "unreferenced_functions_excluded": 0,
        "indirect_and_callback_edges": "unresolved unless explicitly represented in the registry",
    }
    return {
        "functions": baseline_functions if baseline_functions is not None else exact_ranges,
        "ghidra_functions": exact_ranges,
        "names": names,
        "callgraph": {"schema": 1, "nodes": graph_nodes,
                      "edges": [{"caller": a, "callee": b} for a, b in graph_edges]},
        "signatures": {"schema": 1, "candidates": signature_candidates},
        "replacements": {"schema": 1, "candidates": replacement_candidates,
                         "excluded": excluded},
        "summary": summary,
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-functions", type=Path, required=True)
    parser.add_argument("--symbols", type=Path, required=True)
    parser.add_argument("--registry", type=Path, default=root / "registry/ppu_symbols.consolidated.json")
    parser.add_argument("--baseline-functions", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    inv = json.loads(args.ghidra_functions.read_text(encoding="utf-8"))
    symbol_doc = json.loads(args.symbols.read_text(encoding="utf-8"))
    registry = json.loads(args.registry.read_text(encoding="utf-8"))
    baseline = json.loads(args.baseline_functions.read_text(encoding="utf-8")) if args.baseline_functions else None
    result = build(inv, symbol_doc, registry, baseline)
    out = args.output_dir
    out.mkdir(parents=True, exist_ok=True)
    for name in ("functions", "ghidra_functions", "callgraph", "signatures", "replacements"):
        (out / f"{name}.json").write_text(json.dumps(result[name], separators=(",", ":")) + "\n")
    (out / "names.json").write_text(json.dumps(result["names"], separators=(",", ":"), ensure_ascii=False) + "\n")
    (out / "summary.json").write_text(json.dumps(result["summary"], indent=2) + "\n")
    print(json.dumps(result["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
