#!/usr/bin/env python3
"""Deterministic and conservative contract tests for callgraph communities."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from cluster_callgraph import (build_call_graph, canonicalize_partition,
                               summarize_claim_coverage, summarize_partition)


inventory = {"functions": [
    {"addr": "0x1000", "callees": ["0x2000", "0x2000", "0x1000", "0xDEAD"]},
    {"addr": "0x2000", "callees": ["0x1000"]},
    {"addr": "0x3000", "callees": []},
]}
addresses, records, edges, stats = build_call_graph(inventory)
assert addresses == [0x1000, 0x2000, 0x3000]
assert len(records) == 3
assert edges == [(0, 1, 3)]  # directed duplicates are kept as undirected weight
assert stats == {
    "function_count": 3,
    "direct_call_edge_count": 5,
    "unresolved_direct_edge_count": 1,
    "self_call_edge_count_excluded": 1,
    "undirected_unique_edge_count": 1,
    "undirected_weight_sum": 3,
}

# Community IDs are stable regardless of set iteration or algorithm return order.
left = [{1, 2}, {0}, {3}]
right = [{3}, {0}, {2, 1}]
groups_a, ids_a = canonicalize_partition([0x1000, 0x2000, 0x3000, 0x4000], left)
groups_b, ids_b = canonicalize_partition([0x1000, 0x2000, 0x3000, 0x4000], right)
assert groups_a == groups_b
assert ids_a == ids_b
assert ids_a == {0: "C000001", 1: "C000002", 2: "C000002", 3: "C000003"}

# Registry alignment is an aggregate candidate statistic only, never proof.
ann = {"symbols": [
    {"address": "0x1000", "name": "Thing::A", "category": "candidate"},
    {"address": "0x2000", "name": "Thing::B", "category": "candidate"},
    {"address": "0x3000", "name": "Thing::C", "category": "candidate"},
    {"address": "0x9999", "name": "Thing::Outside", "category": "candidate"},
]}
communities, membership = canonicalize_partition(addresses, [{0, 1}, {2}])
summary = summarize_partition("fixture", addresses, communities, membership, 0.25, ann)
align = summary["registry_alignment_candidates"]["category"]["candidate"]
assert align["annotated_functions_in_graph"] == 3
assert align["communities_touched"] == 2
assert align["largest_shared_community_count"] == 2
assert align["largest_community_size"] == 2
assert align["label_share_of_largest_community"] == 1.0
assert summary["registry_alignment_candidates"]["unmatched_annotation_count"] == 1
print("PASS: callgraph projection, stable IDs, and non-authoritative registry alignment")

# Coverage distinguishes machine-produced inventory facts from registry
# confidence labels; it never upgrades "observed" into verified evidence.
coverage = summarize_claim_coverage(inventory, {"symbols": [
    {"address": "0x1000", "confidence": "observed", "category": "test", "evidence": "fixture"},
    {"address": "0x2000", "confidence": "inferred", "source": "fixture.log"},
    {"address": "0x9999", "confidence": "verified"},
]})
assert coverage["function_universe"] == 3
assert coverage["registry"]["matched_unique_functions"] == 2
assert coverage["registry"]["functions_without_registry_claim"] == 1
assert coverage["registry"]["confidence_row_counts"] == {"inferred": 1, "observed": 1}
assert coverage["registry"]["independently_machine_verified_claim_count"] is None
assert coverage["registry"]["verification_status"] == "not_representable_in_current_registry_schema"
assert coverage["saved_machine_fact_functions"]["callees"] == 3
print("PASS: claim coverage separates inventory facts from literal registry confidence")
