#!/usr/bin/env python3
"""Registry-first deterministic lowering of cached Ghidra metadata."""
from ghidra_lifter_map import build

inventory = {"functions": [
    {"addr": "0x1000", "name": "FUN_1000", "size_bytes": 16,
     "callees": ["0x2000"], "callers": [], "direct_call_count": 1},
    {"addr": "0x2000", "name": "FUN_2000", "size_bytes": 8,
     "callees": [], "callers": ["0x1000"], "direct_call_count": 0},
]}
symbols = {
    "symbols": [{"address": "0x00002000", "name": "AK::Render",
                 "library": "Wwise", "source": "IMPORTED"}],
    "function_signatures": [{"addr": "0x00002000", "analysis_status": "candidate_unverified_abi",
                             "return": {"type": "void"}, "parameters": [{"storage": "r3"}]},
                            {"addr": "0x00001000", "analysis_status": "ghidra_analysis_candidate",
                             "evidence_grade": "none",
                             "return": {"type": "undefined", "source": "DEFAULT",
                                        "storage": "<UNASSIGNED>"}, "parameters": []}],
}
registry = {"symbols": [{
    "address": "0x00001000", "name": "RSX::Submit",
    "replacement": "native_backend_symbol",
    "abi_verified": False,
} ]}
result = build(inventory, symbols, registry, [
    {"start": "0x1000", "end": "0x1010"},
])
assert result["names"]["0x00001000"]["label"] == "RSX::Submit"
assert result["names"]["0x00002000"]["label"] == "AK::Render"
assert result["names"]["0x00001000"]["src"] == "registry"
assert result["names"]["0x00001000"]["confidence"] == "unspecified"
assert result["names"]["0x00001000"]["semantic_equivalence"] == "unverified"
assert result["names"]["0x00001000"]["replacement_validated"] is False
assert result["names"]["0x00002000"]["src"] == "symbol"
assert result["names"]["0x00002000"]["module"] == "Wwise"
assert result["summary"]["only_in_ghidra_vs_baseline_starts"] == 1
assert result["summary"]["replacement_candidates"] == 1
assert result["summary"]["validated_replacements_excluded"] == 0
assert result["summary"]["unreferenced_functions_excluded"] == 0
assert result["summary"]["native_signature_candidates"] == 1
assert result["summary"]["untyped_ghidra_signature_records"] == 1
assert result["signatures"]["candidates"][0]["verification"] == "candidate_unverified_abi"

registry["symbols"][0]["replacement"] = {
    "status": "validated", "abi_verified": True,
    "semantic_equivalence": "proven", "symbol": "func_00001000",
    "link_evidence": "fixture symbol map",
}
result = build(inventory, symbols, registry)
assert result["summary"]["validated_replacements_excluded"] == 1
assert result["names"]["0x00001000"]["replacement_validated"] is True
assert len(result["functions"]) == 1
print("PASS: cached Ghidra map feeds lifter inputs with registry precedence and gated replacement")
