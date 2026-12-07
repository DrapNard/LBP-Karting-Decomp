#!/usr/bin/env python3
"""Verify low-confidence structure/callgraph grouping is deterministic."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from group_unknown_functions import build_report  # noqa: E402


def fn(addr, name, fingerprint, callers=(), callees=(), **extra):
    return {
        "addr": f"0x{addr:08X}", "name": name, "source": "DEFAULT",
        "size_bytes": 16, "instruction_count": 4, "thunk": False,
        "external": False, "structural_fingerprint": fingerprint,
        "callers": [f"0x{x:08X}" for x in callers],
        "callees": [f"0x{x:08X}" for x in callees], **extra,
    }


inventory = {
    "schema": 1,
    "fingerprint_algorithm": "SHA-256(mnemonic, operand count/types, flow type)",
    "analysis_note": "Similarity hint only; no equivalence proof.",
    "functions": [
        fn(0x1000, "FUN_00001000", "a" * 64, callers=(0x4000,), callees=(0x3000,)),
        fn(0x2000, "FUN_00002000", "a" * 64, callers=(0x4000,), callees=(0x3000,)),
        fn(0x3000, "FUN_00003000", "b" * 64, callers=(0x1000, 0x2000)),
        fn(0x4000, "FUN_00004000", "c" * 64, callers=(0x1000, 0x2000)),
        fn(0x5000, "FUN_00005000", "a" * 64),
        fn(0x6000, "FUN_00006000", "a" * 64),
        fn(0x7000, "FUN_00007000", "a" * 64, external=True),
        fn(0x8000, "FUN_00008000", "a" * 64, thunk=True),
        fn(0x9000, "FUN_00009000", ""),
    ],
}
registry = {"symbols": [{"address": "0x00006000", "name": "Gameplay::Update"}]}
symbols = {"symbols": [{"address": "0x00004000", "name": "Engine::Update"}]}

first = build_report(inventory, registry, symbols)
second = build_report(inventory, registry, symbols)
assert first == second
summary = first["summary"]
assert summary["input_function_count"] == 9
assert summary["unknown_candidate_function_count"] == 5
assert summary["unknown_with_fingerprint_count"] == 4
assert summary["exact_shape_group_count"] == 1
assert summary["exact_shape_grouped_function_count"] == 3
assert summary["callgraph_refined_group_count"] == 1
assert summary["callgraph_refined_function_count"] == 2
assert summary["excluded_counts"] == {
    "external": 1, "meaningfully_named": 1,
    "missing_structural_fingerprint": 1,
    "semantic_registry_named": 1, "thunk": 1,
}
exact = first["exact_shape_groups"][0]
refined = first["callgraph_refined_groups"][0]
assert exact["confidence"] == refined["confidence"] == "low_candidate"
assert exact["semantic_role"] is None and not exact["rename_or_removal_allowed"]
assert [m["address"] for m in refined["members"]] == ["0x00001000", "0x00002000"]
assert refined["resolved_direct_neighbor_shape"]["callee_fingerprints"] == ["b" * 64]
assert refined["resolved_direct_neighbor_shape"]["caller_fingerprints"] == ["c" * 64]
print("PASS: unknown-function similarity clusters are deterministic and non-authoritative")
