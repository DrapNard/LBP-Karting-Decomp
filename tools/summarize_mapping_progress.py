#!/usr/bin/env python3
"""Summarize saved PPU/SPU mapping evidence without launching Ghidra.

Input PPU data is the evidence-tagged report from build_code_inventory.py;
SPU data is the cached build/analysis/spu_inventory.json. Counts deliberately
separate structural analysis, generated definitions, and semantic registry
labels. A label, fingerprint, decompiler prototype, or callgraph edge alone is
not counted as a validated native replacement or a fully understood function.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def ratio(numerator: int, denominator: int) -> float | None:
    return round(100.0 * numerator / denominator, 4) if denominator else None


def summarize(ppu: dict, spu: dict, ppu_path: Path, spu_path: Path) -> dict:
    ps = ppu.get("summary", {})
    ppu_rows = ppu.get("ppu_functions", [])
    sem_rows = [row for row in ppu_rows if row.get("provenance") == "semantic_registry"]
    sem_ghidra = sum(row.get("ghidra_analyzed") is True for row in sem_rows)
    sem_confidence = Counter(str(row.get("semantic_confidence", "unknown")) for row in sem_rows)
    modules = ppu.get("module_classification", {})
    module_summary = modules.get("summary", {})

    images = spu.get("images", [])
    kinds = Counter(str(row.get("kind", "unknown")) for row in images)
    registration = Counter(str(row.get("registration", {}).get("status", "unknown"))
                           for row in images)
    hash_verified = sum(row.get("provenance", {}).get("hash_verified") is True for row in images)
    semantic = [
        row for row in images
        if row.get("semantic_classification", {}).get("domain", "unknown") != "unknown"
        and row.get("semantic_classification", {}).get("name")
        and row.get("semantic_classification", {}).get("confidence") not in (None, "unknown", "unclassified")
    ]
    semantic_confidence = Counter(
        str(row.get("semantic_classification", {}).get("confidence", "unknown"))
        for row in images
    )

    ppu_total = int(ps.get("ppu_function_count", len(ppu_rows)))
    generated = int(ps.get("ppu_generated_function_count", 0))
    ghidra = int(ps.get("ppu_ghidra_function_count", 0))
    structural = int(ps.get("ppu_ghidra_structural_fingerprints", 0))
    return {
        "schema": "lbpk.mapping-progress.v1",
        "sources": {
            "ppu_inventory": {"path": str(ppu_path), "sha256": sha256(ppu_path)},
            "spu_inventory": {"path": str(spu_path), "sha256": sha256(spu_path)},
        },
        "ppu": {
            "function_range_denominator": ppu_total,
            "generated_definitions": generated,
            "generated_definition_percent_of_inventory": ratio(generated, ppu_total),
            "ghidra_function_ranges": ghidra,
            "ghidra_ranges_percent_of_inventory": ratio(ghidra, ppu_total),
            "generated_ghidra_exact_overlap": int(ps.get("ppu_generated_ghidra_overlap", 0)),
            "generated_only": int(ps.get("ppu_generated_only", 0)),
            "ghidra_only": int(ps.get("ppu_ghidra_only", 0)),
            "structural_fingerprints": structural,
            "structural_fingerprint_percent_of_inventory": ratio(structural, ppu_total),
            "semantic_registry_labels": len(sem_rows),
            "semantic_registry_label_percent_of_inventory": ratio(len(sem_rows), ppu_total),
            "registry_labels_with_exact_ghidra_entry": sem_ghidra,
            "registry_labels_without_exact_ghidra_entry": len(sem_rows) - sem_ghidra,
            "registry_label_confidence_counts": dict(sorted(sem_confidence.items())),
            "registry_module_assigned_functions": int(module_summary.get("ppu_classified_function_count", 0)),
            "registry_module_assignment_percent_of_inventory": ratio(
                int(module_summary.get("ppu_classified_function_count", 0)), ppu_total),
            "ghidra_native_signature_candidates": int(ps.get("ppu_ghidra_signature_candidates", 0)),
            "ghidra_default_untyped_signatures": int(ps.get("ppu_ghidra_default_untyped_signatures", 0)),
            "generated_source_lines": ps.get("ppu_generated_source_lines"),
            "generated_source_bytes": ps.get("ppu_generated_source_bytes"),
            "direct_call_edges": int(ps.get("ppu_direct_call_edges", 0)),
            "semantic_modules": [
                {"name": row.get("module"), "function_count": row.get("function_count", 0)}
                for row in modules.get("ppu_modules", [])
                if row.get("module") != "unclassified"
            ],
        },
        "spu": {
            "image_denominator": len(images),
            "image_kinds": dict(sorted(kinds.items())),
            "registration_status_counts": dict(sorted(registration.items())),
            "hash_verified_images": hash_verified,
            "hash_verified_percent_of_images": ratio(hash_verified, len(images)),
            "semantically_classified_images": len(semantic),
            "semantic_classification_percent_of_images": ratio(len(semantic), len(images)),
            "semantic_confidence_counts": dict(sorted(semantic_confidence.items())),
            "total_registered_entries": spu.get("summary", {}).get("total_registered_entries"),
        },
        "interpretation_limits": [
            "PPU Ghidra ranges and fingerprints measure structural analysis coverage, not semantic understanding.",
            "Registry labels are hypotheses or observations at the confidence stated; they are not bytecode-equivalence proofs.",
            "A SPU image name with unknown domain is not counted as semantically classified.",
            "No function is declared dead, safely replaceable, or ABI-verified by this report.",
            "Percentages use the explicit inventory denominator for each architecture; PPU functions and SPU images are not combined.",
        ],
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ppu-inventory", type=Path, default=root / "build/analysis/code_inventory.json",
                        help="output of tools/build_code_inventory.py")
    parser.add_argument("--spu-inventory", type=Path, default=root / "build/analysis/spu_inventory.json",
                        help="cached SPU extraction/lift inventory; Ghidra is not launched")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.ppu_inventory.is_file() or not args.spu_inventory.is_file():
        parser.error("both cached inventory input files must exist")
    report = summarize(read_json(args.ppu_inventory), read_json(args.spu_inventory),
                       args.ppu_inventory.resolve(), args.spu_inventory.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(args.output),
        "ppu_functions": report["ppu"]["function_range_denominator"],
        "ppu_semantic_labels": report["ppu"]["semantic_registry_labels"],
        "spu_images": report["spu"]["image_denominator"],
        "spu_semantically_classified": report["spu"]["semantically_classified_images"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
