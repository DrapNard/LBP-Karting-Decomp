#!/usr/bin/env python3
"""Synthetic denominator and confidence tests for mapping progress output."""
import importlib.util
import json
import tempfile
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools/summarize_mapping_progress.py"
SPEC = importlib.util.spec_from_file_location("summarize_mapping_progress", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def test_report_keeps_structural_coverage_distinct_from_semantics():
    ppu = {
        "summary": {
            "ppu_function_count": 4,
            "ppu_generated_function_count": 3,
            "ppu_ghidra_function_count": 2,
            "ppu_generated_ghidra_overlap": 2,
            "ppu_generated_only": 1,
            "ppu_ghidra_only": 0,
            "ppu_ghidra_structural_fingerprints": 2,
            "ppu_ghidra_signature_candidates": 0,
            "ppu_ghidra_default_untyped_signatures": 2,
            "ppu_generated_source_lines": 123,
            "ppu_generated_source_bytes": 4096,
            "ppu_direct_call_edges": 7,
        },
        "ppu_functions": [
            {"provenance": "semantic_registry", "ghidra_analyzed": True,
             "semantic_confidence": "observed"},
            {"provenance": "semantic_registry", "ghidra_analyzed": False,
             "semantic_confidence": "inferred"},
            {"provenance": "address_derived"},
            {"provenance": "ghidra_analysis"},
        ],
        "module_classification": {"summary": {"ppu_classified_function_count": 1},
                                  "ppu_modules": [{"module": "subsystem/audio", "function_count": 1},
                                                  {"module": "unclassified", "function_count": 3}]},
    }
    spu = {
        "summary": {"total_registered_entries": 5},
        "images": [
            {"kind": "elf", "registration": {"status": "verified_registered"},
             "provenance": {"hash_verified": True},
             "semantic_classification": {"domain": "graphics", "name": "mesh", "confidence": "observed"}},
            {"kind": "raw_job", "registration": {"status": "verified_registered"},
             "provenance": {"hash_verified": True},
             "semantic_classification": {"domain": "unknown", "name": "job_q", "confidence": "observed"}},
            {"kind": "raw_job", "registration": {"status": "missing"},
             "provenance": {"hash_verified": False},
             "semantic_classification": {"domain": "unknown", "name": None, "confidence": "unclassified"}},
        ],
    }
    with tempfile.TemporaryDirectory() as temp:
        ppu_path = Path(temp) / "ppu.json"
        spu_path = Path(temp) / "spu.json"
        ppu_path.write_text(json.dumps(ppu), encoding="utf-8")
        spu_path.write_text(json.dumps(spu), encoding="utf-8")
        report = API.summarize(ppu, spu, ppu_path, spu_path)

    assert report["ppu"]["function_range_denominator"] == 4
    assert report["ppu"]["ghidra_ranges_percent_of_inventory"] == 50.0
    assert report["ppu"]["semantic_registry_labels"] == 2
    assert report["ppu"]["registry_labels_with_exact_ghidra_entry"] == 1
    assert report["ppu"]["registry_labels_without_exact_ghidra_entry"] == 1
    assert report["ppu"]["ghidra_native_signature_candidates"] == 0
    assert report["spu"]["image_denominator"] == 3
    assert report["spu"]["hash_verified_images"] == 2
    assert report["spu"]["semantically_classified_images"] == 1


if __name__ == "__main__":
    test_report_keeps_structural_coverage_distinct_from_semantics()
    print("PASS: semantic coverage denominators remain separate from structural coverage")
