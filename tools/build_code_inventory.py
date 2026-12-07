#!/usr/bin/env python3
"""Build a compact, evidence-tagged inventory from Ghidra/lifter manifests.

This consumes analysis products rather than generated C++ and deliberately
never treats an unobserved call as proof that a function is dead.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path


def load(path: Path | None, default):
    return json.loads(path.read_text()) if path else default


def address(record: dict) -> int:
    for key in ("addr", "address", "start", "entry", "entrypoint"):
        value = record.get(key)
        if value is not None:
            return int(str(value), 0)
    raise ValueError(f"record has no address: {record!r}")


def list_records(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("functions", "symbols", "strings", "edges", "programs", "images"):
            if isinstance(value.get(key), list):
                return value[key]
    return []


FUNCTION_DEF_RE = re.compile(rb"^\s*void\s+func_([0-9A-Fa-f]{8})\s*\(\s*ppu_context\s*\*\s*ctx\s*\)")


def scan_generated_functions(directory: Path):
    """Index checked-in generated function symbols without loading 2.8GB at once."""
    found: dict[int, str] = {}
    hashes = {}
    total_lines = 0
    total_bytes = 0
    files = sorted(directory.glob("ppu_recomp_*.cpp"))
    for path in files:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for line in source:
                digest.update(line)
                total_lines += 1
                match = FUNCTION_DEF_RE.match(line)
                if match:
                    address = int(match.group(1), 16)
                    if address in found:
                        raise ValueError(f"duplicate generated PPU function 0x{address:08X}")
                    found[address] = str(path)
        size = path.stat().st_size
        total_bytes += size
        hashes[str(path)] = digest.hexdigest()
    return found, hashes, {"files": len(files), "lines": total_lines,
                            "source_bytes": total_bytes}


def classify_library(name: str, annotation: dict) -> tuple[str | None, str]:
    explicit = annotation.get("middleware") or annotation.get("library")
    if explicit:
        return str(explicit), "registry"
    low = name.lower()
    for label, patterns in {
        "Wwise": (r"\bwwise\b", r"\bak::", r"ak_"),
        "Bink": (r"\bbink\b", r"radvideo"),
        "Havok": (r"\bhavok\b", r"hk_", r"hk::"),
        "Vorbis": (r"\bvorbis\b", r"\bivorbis\b"),
        "FFmpeg": (r"\bavcodec\b", r"\bavformat\b", r"\blibav\b"),
    }.items():
        if any(re.search(pat, low) for pat in patterns):
            return label, "name_heuristic_candidate"
    return None, "unknown"


def classify_subsystem(name: str, annotation: dict) -> tuple[str, str]:
    explicit = annotation.get("category") or annotation.get("subsystem")
    if explicit:
        return str(explicit), "registry"
    low = name.lower()
    for label, terms in {
        "graphics": ("rsx", "gcm", "cellvideoout", "render", "shader"),
        "audio": ("audio", "wwise", "sound", "ak_", "vorbis"),
        "media": ("bink", "movie", "video_decode", "avcodec"),
        "physics": ("havok", "physics", "collision"),
        "network": ("net", "npbasic", "socket"),
    }.items():
        if any(term in low for term in terms):
            return label, "name_heuristic_candidate"
    return "unknown", "unknown"


def classify_module(annotation: dict, library: str | None,
                    subsystem: str) -> tuple[str, str]:
    """Assign a reversible, evidence-tagged ownership bucket.

    Explicit registry module names take priority. Middleware/library names are
    the next strongest boundary; subsystem buckets are only broad groups and
    the final fallback is deliberately unclassified.
    """
    explicit = annotation.get("module") or annotation.get("module_name")
    if explicit:
        return str(explicit), "registry"
    if library:
        evidence = "registry" if annotation.get("middleware") or annotation.get("library") else "name_heuristic_candidate"
        return f"middleware/{library}", evidence
    if subsystem != "unknown":
        evidence = "registry" if annotation.get("category") or annotation.get("subsystem") else "name_heuristic_candidate"
        return f"subsystem/{subsystem}", evidence
    return "unclassified", "unknown"


def build_module_report(functions: list[dict], spu_programs: list[dict]) -> dict:
    """Summarize function ownership without inferring dead code or ABI.

    The output groups PPU functions by the strongest available ownership
    signal and aggregates only known direct-call edges. Unknown callees remain
    counted as unresolved; they are not discarded or treated as imports.
    """
    by_address = {int(row["address"], 0): row for row in functions}
    buckets: dict[str, dict] = {}
    edge_counts: Counter[tuple[str, str]] = Counter()
    unresolved_edges = 0
    total_edges = 0

    for row in functions:
        module = row.get("module", "unclassified")
        bucket = buckets.setdefault(module, {
            "module": module,
            "function_count": 0,
            "range_bytes": 0,
            "generated_count": 0,
            "ghidra_analyzed_count": 0,
            "provenance_counts": Counter(),
            "confidence_counts": Counter(),
            "library_counts": Counter(),
            "category_counts": Counter(),
            "evidence_counts": Counter(),
            "members": [],
        })
        bucket["function_count"] += 1
        bucket["range_bytes"] += int(row.get("range_bytes") or 0)
        bucket["generated_count"] += bool(row.get("generated_definition"))
        bucket["ghidra_analyzed_count"] += bool(row.get("ghidra_analyzed"))
        bucket["provenance_counts"][row.get("provenance", "unknown")] += 1
        bucket["confidence_counts"][row.get("semantic_confidence", "unknown")] += 1
        bucket["library_counts"][row.get("library") or "unknown"] += 1
        bucket["category_counts"][row.get("category") or "unknown"] += 1
        bucket["evidence_counts"][row.get("module_evidence", "unknown")] += 1
        bucket["members"].append(row["address"])

        for callee in row.get("callees", []):
            total_edges += 1
            try:
                callee_addr = int(str(callee), 0)
            except (TypeError, ValueError):
                unresolved_edges += 1
                continue
            target = by_address.get(callee_addr)
            if target is None:
                unresolved_edges += 1
                continue
            edge_counts[(module, target.get("module", "unclassified"))] += 1

    modules = []
    for module, bucket in sorted(buckets.items()):
        bucket["members"].sort()
        for field in ("provenance_counts", "confidence_counts", "library_counts",
                      "category_counts", "evidence_counts"):
            bucket[field] = dict(sorted(bucket[field].items()))
        modules.append(bucket)

    spu_buckets: dict[str, dict] = {}
    for row in spu_programs:
        domain = row.get("semantic_domain", "unknown")
        name = row.get("semantic_name")
        confidence = row.get("semantic_confidence", "unclassified")
        semantically_classified = bool(name and domain != "unknown" and
                                       confidence not in ("unknown", "unclassified"))
        kind = row.get("kind", "unknown")
        group = (f"spu/{domain}/{name}" if semantically_classified
                 else f"spu-kind/{kind}")
        bucket = spu_buckets.setdefault(group, {
            "module": group, "semantic_domain": domain,
            "semantic_name": name if semantically_classified else None,
            "kind": kind,
            "image_count": 0, "registered_count": 0, "hash_verified_count": 0,
            "confidence_counts": Counter(), "fingerprints": [],
        })
        bucket["image_count"] += 1
        bucket["registered_count"] += bool(row.get("registered"))
        bucket["hash_verified_count"] += bool(row.get("hash_verified"))
        bucket["confidence_counts"][row.get("semantic_confidence", "unclassified")] += 1
        if row.get("fingerprint"):
            bucket["fingerprints"].append(row["fingerprint"])

    return {
        "schema": 1,
        "classification_policy": "registry_module > registry_middleware/library > subsystem; unknown remains unclassified",
        "reachability_policy": "direct edges only; unresolved and indirect/callback edges are not dead-code evidence",
        "summary": {
            "ppu_module_count": len(modules),
            "ppu_classified_function_count": sum(m["function_count"] for m in modules if m["module"] != "unclassified"),
            "ppu_function_count": len(functions),
            "ppu_direct_call_edge_count": total_edges,
            "ppu_unresolved_direct_edge_count": unresolved_edges,
            "ppu_cross_module_direct_edge_count": sum(n for (src, dst), n in edge_counts.items() if src != dst),
            "spu_module_count": len(spu_buckets),
            "spu_image_count": len(spu_programs),
        },
        "ppu_modules": modules,
        "ppu_direct_module_edges": [
            {"from": src, "to": dst, "direct_calls": count}
            for (src, dst), count in sorted(edge_counts.items())
        ],
        "spu_modules": [
            {**bucket, "confidence_counts": dict(sorted(bucket["confidence_counts"].items())),
             "fingerprints": sorted(bucket["fingerprints"])}
            for _, bucket in sorted(spu_buckets.items())
        ],
    }


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--elf", type=Path, help="original PPU ELF for provenance/hash pinning")
    ap.add_argument("--functions", type=Path, default=root / "out/EBOOT.functions.json")
    ap.add_argument("--ghidra-functions", type=Path)
    ap.add_argument("--generated-dir", type=Path,
                    help="generated PPU source directory; indexes function definitions as a coverage baseline")
    ap.add_argument("--symbols", type=Path, help="Ghidra symbols.json")
    ap.add_argument("--strings", type=Path, help="Ghidra strings.json")
    ap.add_argument("--annotations", type=Path,
                    default=root / "registry/ppu_symbols.consolidated.json")
    ap.add_argument("--spu", type=Path, default=root / "registry/spu.json")
    ap.add_argument("--callgraph", type=Path,
                    help="Optional Ghidra edge list; only then are callers/callees known")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--modules-output", type=Path,
                    help="Optional compact module ownership/call-edge report")
    args = ap.parse_args()

    base = load(args.functions, [])
    ghidra = load(args.ghidra_functions, [])
    symbols_doc = load(args.symbols, [])
    symbols = list_records(symbols_doc)
    annotations_data = load(args.annotations, {"symbols": []})
    annotations = list_records(annotations_data)
    strings = list_records(load(args.strings, []))
    spu = list_records(load(args.spu, []))

    symbol_by_address = {}
    for row in symbols:
        try:
            symbol_by_address[address(row)] = row
        except ValueError:
            continue
    annotation_by_address = {}
    for row in annotations:
        try:
            annotation_by_address[address(row)] = row
        except ValueError:
            continue
    ghidra_by_address = {}
    for row in list_records(ghidra):
        try:
            ghidra_by_address[address(row)] = row
        except ValueError:
            continue
    base_by_address = {}
    for row in list_records(base):
        try:
            base_by_address[address(row)] = dict(row)
        except ValueError:
            continue
    generated_by_address, generated_hashes, generated_stats = {}, {}, {}
    if args.generated_dir:
        generated_by_address, generated_hashes, generated_stats = scan_generated_functions(args.generated_dir)
        # Here `--functions` is the old coarse lift-region manifest, not a
        # function list. Do not count those regions as functions.
        actual_addresses = set(generated_by_address) | set(ghidra_by_address)
        base_by_address = {addr: {"start": f"0x{addr:08X}"} for addr in actual_addresses}
    else:
        # Fallback for small test corpora and partial lifter manifests.
        for start, gh in ghidra_by_address.items():
            if start not in base_by_address:
                size = gh.get("size_bytes", gh.get("size"))
                synthetic = {"start": f"0x{start:08X}", "size": size}
                if size is not None:
                    synthetic["end"] = f"0x{start + int(size):08X}"
                base_by_address[start] = synthetic

    string_refs: dict[int, list[str]] = {}
    for row in strings:
        val = row.get("val", row.get("value", ""))
        refs = row.get("refs", row.get("functions", []))
        for ref in refs if isinstance(refs, list) else []:
            try:
                string_refs.setdefault(int(str(ref), 0), []).append(str(val)[:160])
            except ValueError:
                pass
    for fn in ghidra_by_address.values():
        try:
            owner = address(fn)
        except ValueError:
            continue
        for ref in fn.get("referenced_strings", []) or []:
            if isinstance(ref, dict) and ref.get("value"):
                string_refs.setdefault(owner, []).append(str(ref["value"])[:160])

    edges = list_records(load(args.callgraph, [])) if args.callgraph else []
    callers: dict[int, set[int]] = {}
    callees: dict[int, set[int]] = {}
    for edge in edges:
        try:
            src = int(str(edge.get("caller", edge.get("from"))), 0)
            dst = int(str(edge.get("callee", edge.get("to"))), 0)
        except (TypeError, ValueError):
            continue
        callees.setdefault(src, set()).add(dst)
        callers.setdefault(dst, set()).add(src)
    # The dedicated Ghidra inventory exporter stores adjacency on each node.
    for src, gh in ghidra_by_address.items():
        for field, graph in (("callees", callees), ("callers", callers)):
            for value in gh.get(field, []) or []:
                try:
                    dst = int(str(value.get("addr") if isinstance(value, dict) else value), 0)
                except (TypeError, ValueError):
                    continue
                graph.setdefault(src, set()).add(dst)

    functions = []
    seen = set()
    signature_rows = list(symbols_doc.get("function_signatures", [])) if isinstance(symbols_doc, dict) else []
    signatures_by_address = {}
    for signature_row in signature_rows:
        try:
            signatures_by_address[address(signature_row)] = signature_row
        except (ValueError, KeyError):
            pass

    for row in (base_by_address[key] for key in sorted(base_by_address)):
        start = address(row)
        if start in seen:
            raise SystemExit(f"duplicate PPU function start 0x{start:08X}")
        seen.add(start)
        gh = ghidra_by_address.get(start, {})
        symbol = symbol_by_address.get(start, {})
        annotation = annotation_by_address.get(start, {})
        # Merge metadata for classification, but keep the evidence sources
        # separate so a default Ghidra FUN_ label cannot be misreported as a
        # semantic-registry annotation.
        ann = {**symbol, **annotation}
        gh_name = gh.get("name", "")
        normalized_gh_name = gh_name.rsplit(".", 1)[-1] if gh_name.startswith(".") else gh_name
        meaningful_ghidra_name = bool(gh_name and not re.match(
            r"^(FUN_|LAB_|SUB_|thunk_FUN_|func_)[0-9A-Fa-f]*$", normalized_gh_name, re.I))
        symbol_name = symbol.get("name", "")
        normalized_symbol_name = symbol_name.rsplit(".", 1)[-1] if symbol_name.startswith(".") else symbol_name
        meaningful_symbol_name = bool(symbol_name and not re.match(
            r"^(FUN_|LAB_|SUB_|thunk_FUN_|func_)[0-9A-Fa-f]*$", normalized_symbol_name, re.I))
        name = (annotation.get("name") or
                (symbol_name if meaningful_symbol_name else None) or
                (gh_name if meaningful_ghidra_name else None)
                or row.get("name") or f"func_{start:08X}")
        if annotation.get("name"):
            provenance = "semantic_registry"
        elif meaningful_symbol_name:
            provenance = "binary_symbol"
        elif meaningful_ghidra_name:
            provenance = "ghidra_analysis"
        elif start in generated_by_address:
            provenance = "generated_lifter"
        elif gh:
            provenance = "ghidra_address_only"
        elif row.get("name"):
            provenance = "input_symbol"
        else:
            provenance = "address_derived"
        end = int(str(row["end"]), 0) if row.get("end") is not None else None
        size = row.get("size")
        if size is None:
            size = gh.get("size_bytes", gh.get("size"))
        if size is None and end is not None:
            size = max(0, end - start)
        library, library_evidence = classify_library(name, ann)
        subsystem, subsystem_evidence = classify_subsystem(name, ann)
        module, module_evidence = classify_module(ann, library, subsystem)
        refs = sorted(set(string_refs.get(start, [])))
        generated_source = None
        if start in generated_by_address:
            generated_path = Path(generated_by_address[start])
            try:
                generated_source = str(generated_path.relative_to(root))
            except ValueError:
                generated_source = str(generated_path)
        signature = ann.get("native_signature_candidate") or ann.get("signature")
        signature_source = "registry" if signature else None
        signature_evidence = "registry" if signature else None
        if not signature:
            inline_candidate = gh.get("native_signature_candidate")
            if inline_candidate:
                signature = inline_candidate
                signature_source = "ghidra_candidate_unverified"
                signature_evidence = inline_candidate.get("evidence_grade", "candidate_unverified_abi")
        if not signature:
            candidate = signatures_by_address.get(start, {})
            ret = candidate.get("return") or {}
            params = candidate.get("parameters", [])
            has_evidence = (ret.get("type") not in (None, "undefined")
                            or ret.get("storage") not in (None, "<UNASSIGNED>")
                            or any(p.get("storage") not in (None, "<UNASSIGNED>")
                                   or p.get("source") not in (None, "DEFAULT") for p in params))
            if candidate and has_evidence:
                signature = candidate
                signature_source = "ghidra_candidate_unverified"
                signature_evidence = candidate.get("evidence_grade", "unknown")
        function_row = {
            "address": f"0x{start:08X}",
            "end": f"0x{end:08X}" if end is not None else None,
            "range_bytes": size,
            "name": name,
            "provenance": provenance,
            "generated_definition": start in generated_by_address,
            "generated_source": generated_source,
            "ghidra_analyzed": bool(gh),
            "semantic_confidence": ann.get("confidence", "unknown"),
            "category": subsystem,
            "category_evidence": subsystem_evidence,
            "library": library,
            "library_evidence": library_evidence,
            "module": module,
            "module_evidence": module_evidence,
            "classification_evidence": ann.get("evidence"),
            "classification_source": ann.get("source"),
            "middleware_replacement": ann.get("replacement"),
            "ghidra_thunk": gh.get("thunk", row.get("thunk")),
            "calling_convention": gh.get("calling_convention", gh.get("calling", row.get("calling"))),
            "ghidra_source": gh.get("source"),
            "namespace": ann.get("namespace", gh.get("namespace")),
            "external": gh.get("external"),
            "instruction_count": gh.get("instruction_count"),
            "structural_fingerprint": gh.get("structural_fingerprint"),
            "direct_call_count": gh.get("direct_call_count"),
            "native_signature_candidate": signature,
            "signature_source": signature_source,
            "signature_evidence": signature_evidence,
            "string_references": refs,
            "callers": sorted(f"0x{x:08X}" for x in callers.get(start, ())),
            "callees": sorted(f"0x{x:08X}" for x in callees.get(start, ())),
        }
        # Omit absent graph/decompiler metadata. It is far less noisy to store
        # a missing caller list than 19k arrays of empty lists.
        functions.append({key: value for key, value in function_row.items()
                          if value not in (None, "", [])})

    def counts(field):
        return dict(sorted(Counter(str(row.get(field) or "unknown")
                                   for row in functions).items()))

    sizes = [row["range_bytes"] for row in functions if row.get("range_bytes") is not None]
    spu_programs = []
    for row in spu:
        registration = row.get("registration", {})
        provenance = row.get("provenance", {})
        lift = row.get("lift", {})
        semantic = row.get("semantic_classification", {})
        spu_programs.append({key: row.get(key) for key in (
            "fingerprint", "kind", "label", "size", "image_id", "entry",
            "registered", "lift_status", "registered_entries", "unsupported", "aliases")
            if key in row})
        spu_programs[-1].update({
            "size_bytes": row.get("size_bytes", row.get("size")),
            "registered": row.get("registered", registration.get("registered")),
            "registration_status": registration.get("status"),
            "lift_status": row.get("lift_status", registration.get("lift_status")),
            "registered_entries": row.get("registered_entries", registration.get("registered_entries")),
            "hash_verified": provenance.get("hash_verified"),
            "semantic_domain": semantic.get("domain", "unknown"),
            "semantic_name": semantic.get("name"),
            "semantic_confidence": semantic.get("confidence", "unclassified"),
            "function_ranges": lift.get("detected_function_ranges"),
            "call_targets": lift.get("call_targets"),
            "unsupported_instruction_kinds": lift.get("unsupported_instruction_kinds"),
        })
        spu_programs[-1] = {key: value for key, value in spu_programs[-1].items()
                            if value not in (None, "", [])}
    source_files = [args.functions]
    for path in (args.ghidra_functions, args.symbols, args.strings, args.annotations,
                 args.spu, args.callgraph):
        if path:
            source_files.append(path)
    if args.elf:
        source_files.append(args.elf)
    source_hashes = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                     for path in source_files if path.is_file()}
    source_hashes.update(generated_hashes)
    generated_addresses = set(generated_by_address)
    ghidra_addresses = set(ghidra_by_address)
    rtti_vtable_candidates = [
        {key: symbol.get(key) for key in ("address", "name", "source", "namespace", "candidate_type")
         if symbol.get(key) is not None}
        for symbol in symbols if symbol.get("kind") == "rtti_vtable_candidate"
    ]
    default_signatures = sum(
        row.get("evidence_grade") == "none" for row in signature_rows)
    module_report = build_module_report(functions, spu_programs)
    report = {
        "schema": 1,
        "generator": "tools/build_code_inventory.py",
        "analysis_completeness": {
            "ppu_function_ranges": ("union_of_Ghidra_functions_and_generated_definitions"
                                     if args.generated_dir else "input_function_ranges_and_Ghidra_functions"),
            "callgraph": ("direct_edges_from_input_analysis; indirect and callback edges may be unresolved"
                          if args.callgraph or ghidra_by_address else "not_provided"),
            "dead_function_claims": "none; missing dynamic edges are not proof of dead code",
            "function_id_bsim": {
                "function_id": "unavailable_for_PowerPC_language_in_installed_Ghidra_databases",
                "bsim": "not_configured_no_database_server",
            },
        },
        "sources_sha256": source_hashes,
        "summary": {
            "ppu_function_count": len(functions),
            "ppu_generated_function_count": len(generated_addresses),
            "ppu_ghidra_function_count": len(ghidra_addresses),
            "ppu_generated_ghidra_overlap": len(generated_addresses & ghidra_addresses),
            "ppu_generated_only": len(generated_addresses - ghidra_addresses),
            "ppu_ghidra_only": len(ghidra_addresses - generated_addresses),
            "ppu_generated_source_files": generated_stats.get("files", 0),
            "ppu_generated_source_lines": generated_stats.get("lines"),
            "ppu_generated_source_bytes": generated_stats.get("source_bytes"),
            "ppu_named_by_semantic_registry": sum(x["provenance"] == "semantic_registry" for x in functions),
            "ppu_named_by_ghidra": sum(x["provenance"] == "ghidra_analysis" for x in functions),
            "ppu_address_derived": sum(x["provenance"] == "address_derived" for x in functions),
            "ppu_range_bytes": sum(sizes),
            "ppu_ghidra_structural_fingerprints": sum(bool(x.get("structural_fingerprint")) for x in functions),
            "ppu_ghidra_signature_candidates": sum(bool(x.get("native_signature_candidate")) for x in functions),
            "ppu_ghidra_default_untyped_signatures": default_signatures,
            "ppu_direct_call_edges": sum(len(x.get("callees", [])) for x in functions),
            "ppu_range_bytes_percentiles": {
                p: (sorted(sizes)[round((len(sizes) - 1) * p / 100)] if sizes else None)
                for p in (50, 90, 99)
            },
            "ppu_categories": counts("category"),
            "ppu_libraries": counts("library"),
            "spu_program_count": len(spu_programs),
            "spu_registered_count": sum(x.get("registered") is True for x in spu_programs),
            "spu_lift_status": dict(sorted(Counter(str(x.get("lift_status", "unknown"))
                                                       for x in spu_programs).items())),
            "spu_hash_verified_count": sum(x.get("hash_verified") is True for x in spu_programs),
            "spu_semantically_classified_count": sum(
                x.get("semantic_domain", "unknown") != "unknown" for x in spu_programs),
            "dead_code_candidates": 0,
            "rtti_vtable_candidate_count": len(rtti_vtable_candidates),
        },
        "ppu_functions": functions,
        "rtti_vtable_candidates": rtti_vtable_candidates,
        "spu_programs": spu_programs,
        "module_classification": module_report,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, separators=(",", ":"), ensure_ascii=False) + "\n")
    if args.modules_output:
        args.modules_output.parent.mkdir(parents=True, exist_ok=True)
        args.modules_output.write_text(json.dumps(module_report, separators=(",", ":"),
                                                  ensure_ascii=False) + "\n")
    print(json.dumps(report["summary"], sort_keys=True))


if __name__ == "__main__":
    main()
