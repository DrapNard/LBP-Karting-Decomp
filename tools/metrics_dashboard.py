#!/usr/bin/env python3
"""Generate a public-safe decompilation & readability metrics dashboard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def build_dashboard(
    clf_summary: dict[str, Any],
    rtti_summary: dict[str, Any],
    sym_summary: dict[str, Any],
    scaffold_summary: dict[str, Any],
    verified_llm_count: int = 0,
) -> dict[str, Any]:
    """Aggregate public-safe readability and decompilation metrics."""
    total_funcs = int(clf_summary.get("total_ppu_functions", 0)) or 1
    total_bytes = int(clf_summary.get("total_known_range_bytes", 0)) or 1
    unknown_funcs = int(clf_summary.get("bucket_function_counts", {}).get("unknown", 0))
    unknown_bytes = int(clf_summary.get("bucket_range_bytes", {}).get("unknown", 0))
    named_funcs = int(sym_summary.get("named_functions", 0))
    decompiled_bodies = int(scaffold_summary.get("decompiled_bodies_injected", 0))
    active_cpp20 = int(scaffold_summary.get("active_cpp20_bodies", 0))

    return {
        "schema": "lbpk.decompilation-metrics.v1",
        "global_state": {
            "classified_percent": round(100.0 * (total_funcs - unknown_funcs) / total_funcs, 2),
            "ghidra_decompiled_percent": round(100.0 * decompiled_bodies / total_funcs, 2),
            "recomp_percent": round(100.0 * active_cpp20 / total_funcs, 2),
            "fully_decomp_human_readable": verified_llm_count,
            "fully_decomp_human_readable_percent": round(100.0 * verified_llm_count / total_funcs, 2),
        },
        "ppu": {
            "total_functions": total_funcs,
            "classified_functions_percent": round(100.0 * (total_funcs - unknown_funcs) / total_funcs, 2),
            "classified_bytes_percent": round(100.0 * (total_bytes - unknown_bytes) / total_bytes, 2),
            "named_functions": named_funcs,
            "named_functions_percent": round(100.0 * named_funcs / total_funcs, 2),
            "unique_source_units": sym_summary.get("unique_source_units", 0),
            "decompiled_bodies_injected": decompiled_bodies,
            "active_cpp20_bodies": scaffold_summary.get("active_cpp20_bodies", 0),
        },
        "rtti": {
            "classes": rtti_summary.get("type_info_count", 0),
            "inheritance_edges": rtti_summary.get("inheritance_edges", 0),
            "vtables": rtti_summary.get("vtable_count", 0),
            "virtual_functions": rtti_summary.get("unique_virtual_functions", 0),
            "recovered_fields": rtti_summary.get("total_recovered_fields", 0),
        },
        "cpp20_scaffold": {
            "subfolders": scaffold_summary.get("subfolder_count", 0),
            "headers": scaffold_summary.get("header_count", 0),
            "sources": scaffold_summary.get("source_count", 0),
            "cmake_targets": len(scaffold_summary.get("cmake_targets", {})),
            "total_stubs": scaffold_summary.get("total_function_stubs_emitted", 0),
        },
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=root / "docs/decompilation_metrics.json")
    args = parser.parse_args()

    clf = json.loads((root / "docs/ppu_module_classification_summary.json").read_text(encoding="utf-8"))
    rtti = json.loads((root / "docs/rtti_types_summary.json").read_text(encoding="utf-8"))
    sym = json.loads((root / "docs/recovered_symbols_summary.json").read_text(encoding="utf-8"))
    scaf = json.loads((root / "docs/cpp_scaffold_summary.json").read_text(encoding="utf-8"))
    verified_idx = root / "build/private/verified_rewrites_index.json"
    verified_count = 0
    if verified_idx.is_file():
        verified_count = int(json.loads(verified_idx.read_text(encoding="utf-8")).get("count", 0))

    dash = build_dashboard(clf, rtti, sym, scaf, verified_llm_count=verified_count)
    args.out.write_text(json.dumps(dash, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dash, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
