#!/usr/bin/env python3
"""Build deterministic, low-confidence communities from a saved Ghidra call graph.

This consumes function_inventory.json; it never launches Ghidra. Communities are
navigation candidates only and do not establish module ownership, function
meaning, dead code, or permission to rename/remove/replace a function.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import sys
import time
from pathlib import Path


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def address(value) -> int:
    return int(str(value), 0)


def build_call_graph(function_inventory: dict):
    functions = function_inventory.get("functions")
    if not isinstance(functions, list):
        raise ValueError("Ghidra inventory is missing its functions array")
    records = {}
    for row in functions:
        try:
            addr = address(row["addr"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid Ghidra function address: {row!r}") from exc
        if addr in records:
            raise ValueError(f"duplicate Ghidra function address 0x{addr:X}")
        records[addr] = row

    addresses = sorted(records)
    index = {addr: i for i, addr in enumerate(addresses)}
    weights = collections.Counter()
    direct_edges = unresolved = self_edges = 0
    for src, row in records.items():
        for raw_dst in row.get("callees", []):
            direct_edges += 1
            try:
                dst = address(raw_dst)
            except (TypeError, ValueError):
                unresolved += 1
                continue
            if dst not in index:
                unresolved += 1
                continue
            if src == dst:
                self_edges += 1
                continue
            weights[tuple(sorted((src, dst)))] += 1

    weighted_edges = [(index[src], index[dst], weight)
                      for (src, dst), weight in sorted(weights.items())]
    return addresses, records, weighted_edges, {
        "function_count": len(addresses),
        "direct_call_edge_count": direct_edges,
        "unresolved_direct_edge_count": unresolved,
        "self_call_edge_count_excluded": self_edges,
        "undirected_unique_edge_count": len(weighted_edges),
        "undirected_weight_sum": sum(weight for _, _, weight in weighted_edges),
    }


def canonicalize_partition(addresses: list[int], communities) -> tuple[list[set[int]], dict[int, str]]:
    """Normalize community order by its smallest guest address for stable IDs."""
    normalized = [set(group) for group in communities]
    flat = [node for group in normalized for node in group]
    expected = set(range(len(addresses)))
    if len(flat) != len(expected) or set(flat) != expected:
        raise ValueError("community partition must assign every graph node exactly once")
    normalized.sort(key=lambda group: min(addresses[node] for node in group))
    membership = {}
    for number, group in enumerate(normalized, 1):
        community_id = f"C{number:06d}"
        for node in group:
            membership[node] = community_id
    return normalized, membership


def _percentile(sorted_values: list[int], fraction: float):
    if not sorted_values:
        return 0
    # Nearest-rank percentile (1-indexed), independent of statistics packages.
    return sorted_values[max(0, math.ceil(fraction * len(sorted_values)) - 1)]


def _annotation_summary(annotations: dict | None, addresses: list[int], membership: dict,
                        community_sizes: dict[str, int]):
    if annotations is None:
        return {"category": {}, "library": {}, "module": {}, "matched_annotation_count": 0,
                "unmatched_annotation_count": 0}
    rows = annotations.get("symbols", []) if isinstance(annotations, dict) else []
    dimensions = {"category": collections.defaultdict(collections.Counter),
                  "library": collections.defaultdict(collections.Counter),
                  "module": collections.defaultdict(collections.Counter)}
    address_to_node = {addr: node for node, addr in enumerate(addresses)}
    unmatched = 0
    matched = 0
    for row in rows:
        value = row.get("address", row.get("addr"))
        if value is None:
            continue
        try:
            addr = address(value)
        except (TypeError, ValueError):
            continue
        node = address_to_node.get(addr)
        if node is None:
            unmatched += 1
            continue
        matched += 1
        community_id = membership[node]
        for dimension in dimensions:
            label = row.get(dimension)
            if dimension == "library":
                label = label or row.get("middleware")
            if label:
                dimensions[dimension][str(label)][community_id] += 1

    reports = {}
    for dimension, labels in dimensions.items():
        reports[dimension] = {}
        for label, grouped_counts in sorted(labels.items()):
            community_id, cluster_members = grouped_counts.most_common(1)[0]
            annotation_count = sum(grouped_counts.values())
            cluster_size = community_sizes[community_id]
            reports[dimension][label] = {
                "annotated_functions_in_graph": annotation_count,
                "communities_touched": len(grouped_counts),
                "largest_shared_community_count": cluster_members,
                "share_of_label_in_largest_community": round(cluster_members / annotation_count, 6),
                "largest_community_size": cluster_size,
                "label_share_of_largest_community": round(cluster_members / cluster_size, 6),
            }
    return {**reports, "matched_annotation_count": matched,
            "unmatched_annotation_count": unmatched}


def summarize_claim_coverage(function_inventory: dict, annotations: dict | None) -> dict:
    """Count saved machine facts and existing registry claims without relabeling them.

    The registry's free-form ``confidence`` value is reported literally. In
    particular, ``observed`` is not promoted to independently verified or
    machine-backed: the current schema has no structured verification record.
    """
    functions = function_inventory.get("functions", [])
    fact_fields = ("structural_fingerprint", "instruction_count", "callees", "callers")
    machine_facts = {
        field: sum(field in row and row[field] is not None for row in functions)
        for field in fact_fields
    }
    rows = annotations.get("symbols", []) if isinstance(annotations, dict) else []
    address_set = set()
    for row in functions:
        try:
            address_set.add(address(row["addr"]))
        except (KeyError, TypeError, ValueError):
            continue

    confidence_rows = collections.Counter()
    confidence_functions = collections.defaultdict(set)
    matched_rows = unmatched_rows = evidence_rows = source_rows = 0
    categorized_functions = set()
    named_functions = set()
    matched_functions = set()
    for row in rows:
        raw_addr = row.get("address", row.get("addr"))
        if raw_addr is None:
            unmatched_rows += 1
            continue
        try:
            addr = address(raw_addr)
        except (TypeError, ValueError):
            unmatched_rows += 1
            continue
        if addr not in address_set:
            unmatched_rows += 1
            continue
        matched_rows += 1
        matched_functions.add(addr)
        confidence = str(row.get("confidence") or "unclassified")
        confidence_rows[confidence] += 1
        confidence_functions[confidence].add(addr)
        if row.get("category") or row.get("module") or row.get("middleware"):
            categorized_functions.add(addr)
        if row.get("name"):
            named_functions.add(addr)
        if row.get("evidence"):
            evidence_rows += 1
        if row.get("source"):
            source_rows += 1

    total = len(functions)
    return {
        "function_universe": total,
        "saved_machine_fact_functions": machine_facts,
        "registry": {
            "rows": len(rows),
            "matched_rows": matched_rows,
            "unmatched_or_invalid_rows": unmatched_rows,
            "matched_unique_functions": len(matched_functions),
            "functions_without_registry_claim": total - len(matched_functions),
            "matched_functions_with_classification": len(categorized_functions),
            "matched_functions_with_name_claim": len(named_functions),
            "matched_rows_with_free_text_evidence": evidence_rows,
            "matched_rows_with_source_reference": source_rows,
            "confidence_row_counts": dict(sorted(confidence_rows.items())),
            "confidence_unique_function_counts": {
                confidence: len(addrs)
                for confidence, addrs in sorted(confidence_functions.items())
            },
            "independently_machine_verified_claim_count": None,
            "verification_status": "not_representable_in_current_registry_schema",
        },
        "interpretation": [
            "Saved Ghidra fields are deterministic machine-derived inventory facts, not semantic proof.",
            "Registry confidence values are counted as written; 'observed' does not mean independently machine-verified.",
            "Free-text evidence and source strings are presence counts only, not validated evidence.",
        ],
    }


def summarize_partition(name: str, addresses: list[int], communities, membership: dict,
                        modularity: float, annotations: dict | None) -> dict:
    sizes = sorted((len(group) for group in communities), reverse=True)
    community_sizes = {f"C{i:06d}": len(group)
                       for i, group in enumerate(communities, 1)}
    return {
        "algorithm": name,
        "community_count": len(communities),
        "modularity": round(float(modularity), 6),
        "community_sizes": {
            "largest": sizes[0] if sizes else 0,
            "p50": _percentile(sorted(sizes), 0.50),
            "p90": _percentile(sorted(sizes), 0.90),
            "singleton_count": sum(size == 1 for size in sizes),
            "under_10_count": sum(size < 10 for size in sizes),
        },
        "registry_alignment_candidates": _annotation_summary(
            annotations, addresses, membership, community_sizes),
    }


def _run_networkx(weighted_edges, node_count: int, seed: int, resolution: float):
    try:
        import networkx as nx
    except ImportError as exc:
        raise RuntimeError("NetworkX is required for --method networkx/both") from exc
    graph = nx.Graph()
    graph.add_nodes_from(range(node_count))
    graph.add_weighted_edges_from(weighted_edges, weight="weight")
    start = time.perf_counter()
    raw_communities = list(nx.community.louvain_communities(
        graph, weight="weight", resolution=resolution, seed=seed))
    elapsed = time.perf_counter() - start
    communities, membership = canonicalize_partition(
        list(range(node_count)), raw_communities)
    modularity = (nx.community.modularity(graph, communities, weight="weight",
                                          resolution=resolution)
                  if graph.number_of_edges() else 0.0)
    return nx, communities, membership, modularity, elapsed


def _run_leiden(weighted_edges, node_count: int, seed: int, resolution: float,
                iterations: int):
    try:
        import igraph as ig
        import leidenalg
    except ImportError as exc:
        raise RuntimeError("python-igraph and leidenalg are required for --method leiden/both") from exc
    graph = ig.Graph(n=node_count,
                     edges=[(src, dst) for src, dst, _ in weighted_edges],
                     directed=False)
    graph.es["weight"] = [weight for _, _, weight in weighted_edges]
    start = time.perf_counter()
    partition = leidenalg.find_partition(
        graph, leidenalg.RBConfigurationVertexPartition,
        weights="weight", resolution_parameter=resolution,
        n_iterations=iterations, seed=seed)
    elapsed = time.perf_counter() - start
    communities, membership = canonicalize_partition(list(range(node_count)), list(partition))
    return ig, leidenalg, communities, membership, partition.modularity, elapsed


def build_report(function_inventory: dict, annotations: dict | None = None, *,
                 method: str = "both", seed: int = 42,
                 resolution: float = 1.0, leiden_iterations: int = 2,
                 provenance: dict | None = None):
    if method not in {"networkx", "leiden", "both"}:
        raise ValueError(f"unsupported method: {method}")
    addresses, _records, weighted_edges, input_stats = build_call_graph(function_inventory)
    results = []
    timings = {}
    versions = {}
    if method in {"networkx", "both"}:
        nx, communities, membership, modularity, elapsed = _run_networkx(
            weighted_edges, len(addresses), seed, resolution)
        versions["networkx"] = nx.__version__
        results.append(summarize_partition("networkx_louvain", addresses,
                                           communities, membership, modularity, annotations))
        timings["networkx_louvain_seconds"] = round(elapsed, 3)
    if method in {"leiden", "both"}:
        ig, leidenalg, communities, membership, modularity, elapsed = _run_leiden(
            weighted_edges, len(addresses), seed, resolution, leiden_iterations)
        versions.update({"igraph": ig.__version__, "leidenalg": leidenalg.__version__})
        results.append(summarize_partition("igraph_leiden_rb_configuration", addresses,
                                           communities, membership, modularity, annotations))
        timings["igraph_leiden_seconds"] = round(elapsed, 3)
    graph = None
    # Component/isolate statistics are deterministic and computed using the selected graph engine.
    if method in {"networkx", "both"}:
        import networkx as nx
        graph = nx.Graph()
        graph.add_nodes_from(range(len(addresses)))
        graph.add_weighted_edges_from(weighted_edges, weight="weight")
        components = [len(c) for c in nx.connected_components(graph)]
    else:
        import igraph as ig
        graph = ig.Graph(n=len(addresses), edges=[(a, b) for a, b, _ in weighted_edges], directed=False)
        components = [len(c) for c in graph.connected_components(mode="weak")]
    input_stats.update({"connected_component_count": len(components),
                        "largest_component_size": max(components, default=0),
                        "isolated_function_count": sum(size == 1 for size in components)})
    return {
        "schema": 2,
        "generator": "tools/cluster_callgraph.py",
        "source": "saved_ghidra_function_inventory",
        "input_provenance": provenance or {},
        "fingerprint_algorithm": function_inventory.get("fingerprint_algorithm"),
        "input": input_stats,
        "claim_coverage": summarize_claim_coverage(function_inventory, annotations),
        "algorithm_parameters": {
            "method": method,
            "seed": seed,
            "resolution": resolution,
            "leiden_iterations": leiden_iterations if method in {"leiden", "both"} else None,
            "graph_projection": "undirected weighted projection of resolved direct calls; self-calls excluded",
            "community_id_policy": "stable C ids ordered by minimum guest address in each community",
        },
        "versions": versions,
        "interpretation": {
            "confidence": "candidate_only",
            "communities_are_modules": False,
            "roles_inferred": False,
            "renames_or_removals_authorized": False,
            "caveats": [
                "Call edges come only from the saved Ghidra direct-call lists.",
                "Indirect calls, callbacks, vtables and runtime-generated targets may be missing.",
                "Undirected projection discards caller/callee direction; edge weights count direct references.",
                "Modularity communities are navigation hints, not proof of source modules or semantic roles.",
            ],
        },
        "results": results,
        "_timings_seconds_non_reproducible": timings,
    }


def write_membership(path: Path, function_inventory: dict, method: str,
                     seed: int, resolution: float, leiden_iterations: int,
                     provenance: dict, versions: dict):
    addresses, _records, weighted_edges, _stats = build_call_graph(function_inventory)
    rows = {"address": addresses}
    if method in {"networkx", "both"}:
        _, _, membership, _, _ = _run_networkx(weighted_edges, len(addresses), seed, resolution)
        rows["networkx_louvain"] = [membership[i] for i in range(len(addresses))]
    if method in {"leiden", "both"}:
        _, _, _, membership, _, _ = _run_leiden(
            weighted_edges, len(addresses), seed, resolution, leiden_iterations)
        rows["igraph_leiden"] = [membership[i] for i in range(len(addresses))]
    columns = list(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as out:
        out.write("# schema=1; candidate-only community assignments\n")
        out.write(f"# parameters={json.dumps({'method': method, 'seed': seed, 'resolution': resolution, 'leiden_iterations': leiden_iterations}, sort_keys=True, separators=(',', ':'))}\n")
        out.write(f"# versions={json.dumps(versions, sort_keys=True, separators=(',', ':'))}\n")
        out.write(f"# provenance={json.dumps(provenance, sort_keys=True, separators=(',', ':'))}\n")
        out.write("\t".join(columns) + "\n")
        for i, addr in enumerate(addresses):
            out.write("\t".join([f"0x{addr:08X}", *(rows[col][i] for col in columns[1:])]) + "\n")


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ghidra-functions", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--annotations", type=Path,
                        default=root / "registry/ppu_symbols.consolidated.json",
                        help="optional semantic annotations used only for aggregate alignment statistics")
    parser.add_argument("--analysis-manifest", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/analysis_manifest.json",
                        help="optional saved Ghidra manifest used to pin source ELF provenance")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--members-output", type=Path,
                        help="optional private TSV of address-to-community assignments")
    parser.add_argument("--method", choices=("networkx", "leiden", "both"), default="both")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--resolution", type=float, default=1.0)
    parser.add_argument("--leiden-iterations", type=int, default=2)
    args = parser.parse_args(argv)
    try:
        inventory = load_json(args.ghidra_functions)
        annotations = load_json(args.annotations) if args.annotations else None
        provenance = {"function_inventory_sha256": hashlib.sha256(
                          args.ghidra_functions.read_bytes()).hexdigest()}
        provenance["cluster_callgraph_script_sha256"] = hashlib.sha256(
            Path(__file__).read_bytes()).hexdigest()
        if args.annotations and args.annotations.is_file():
            provenance["annotations_sha256"] = hashlib.sha256(
                args.annotations.read_bytes()).hexdigest()
        if args.analysis_manifest and args.analysis_manifest.is_file():
            manifest_bytes = args.analysis_manifest.read_bytes()
            manifest = json.loads(manifest_bytes)
            provenance.update({"analysis_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                               "source_elf_sha256": manifest.get("elf_sha256")})
        report = build_report(inventory, annotations, method=args.method, seed=args.seed,
                              resolution=args.resolution,
                              leiden_iterations=args.leiden_iterations,
                              provenance=provenance)
        timings = report.pop("_timings_seconds_non_reproducible")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, separators=(",", ":"), sort_keys=True) + "\n",
                               encoding="utf-8")
        if args.members_output:
            write_membership(args.members_output, inventory, args.method, args.seed,
                             args.resolution, args.leiden_iterations,
                             report["input_provenance"], report["versions"])
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
        print(f"[cluster-callgraph] error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"output": str(args.output), "method": args.method,
                      "functions": report["input"]["function_count"],
                      "communities": {r["algorithm"]: r["community_count"] for r in report["results"]},
                      "timings_seconds_non_reproducible": timings},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
