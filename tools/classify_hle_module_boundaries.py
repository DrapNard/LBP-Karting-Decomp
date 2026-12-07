#!/usr/bin/env python3
"""Map exact PS3 HLE import boundaries to existing native source definitions.

This is deliberately scoped to import stubs recorded by the game's ELF. The
ELF import library/NID/stub tuple is the ownership anchor; NID matches and
call-graph edges enrich provenance but never propagate ownership to callers or
structurally similar functions. Unresolved and ambiguous cases abstain.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCHEMA = "lbpk.hle-module-boundaries.v1"


def parse_address(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def _relative(path: str | Path, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def _normalize_imports(import_entries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict]]:
    """Expand function imports while preserving array-length problems."""
    expanded: list[dict[str, Any]] = []
    errors: list[dict] = []
    for lib_index, library in enumerate(import_entries):
        module = str(library.get("module") or "").strip()
        count = int(library.get("num_funcs", len(library.get("nids", []))))
        nids = library.get("nids", [])
        stubs = library.get("stub_addresses", library.get("addrs", []))
        if not module:
            errors.append({"library_index": lib_index, "error": "empty import-library name"})
        if len(nids) < count or len(stubs) < count:
            errors.append({
                "library_index": lib_index,
                "module": module or None,
                "error": "function NID/stub array shorter than num_funcs",
                "num_funcs": count,
                "nids": len(nids),
                "stubs": len(stubs),
            })
        for index in range(min(count, len(nids), len(stubs))):
            try:
                nid = parse_address(nids[index]) & 0xFFFFFFFF
                stub = parse_address(stubs[index])
            except (TypeError, ValueError) as exc:
                errors.append({"library_index": lib_index, "entry_index": index,
                               "module": module or None, "error": str(exc)})
                continue
            expanded.append({
                "import_library": module or None,
                "import_library_index": lib_index,
                "import_entry_index": index,
                "nid": f"0x{nid:08X}",
                "stub_address": f"0x{stub:08X}",
            })
    return expanded, errors


def build_report(
    import_entries: list[dict[str, Any]],
    ghidra_inventory: dict[str, Any],
    code_inventory: dict[str, Any],
    nid_lookup: dict[int, tuple[str, str]],
    source_definitions: dict[int, list[dict[str, str]]],
    nid_name_validator,
    source_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a conservative ownership/dependency report on ELF import stubs."""
    rows, errors = _normalize_imports(import_entries)
    ghidra_rows = ghidra_inventory.get("functions", [])
    ghidra_by_address = {
        parse_address(row["addr"]): row for row in ghidra_rows
        if isinstance(row, dict) and row.get("addr") is not None
    }
    code_rows = code_inventory.get("ppu_functions", [])
    code_by_address = {
        parse_address(row["address"]): row for row in code_rows
        if isinstance(row, dict) and row.get("address") is not None
    }

    owners_by_stub: dict[int, set[str]] = defaultdict(set)
    for row in rows:
        if row.get("import_library"):
            owners_by_stub[parse_address(row["stub_address"])].add(row["import_library"])
    ambiguous_stubs = {address for address, owners in owners_by_stub.items() if len(owners) > 1}
    for address in sorted(ambiguous_stubs):
        errors.append({
            "address": f"0x{address:08X}",
            "error": "stub address occurs under multiple import libraries; ownership abstains",
            "libraries": sorted(owners_by_stub[address]),
        })

    # Callgraph edges establish direct API use by client functions. They do not
    # establish that the caller belongs to the API's implementation module.
    caller_modules: dict[int, set[str]] = defaultdict(set)
    module_callers: dict[str, set[int]] = defaultdict(set)
    stub_callers: dict[int, set[int]] = defaultdict(set)
    module_direct_edges: Counter[str] = Counter()
    direct_edges = 0
    malformed_edges = 0
    for caller in code_rows:
        if not isinstance(caller, dict) or caller.get("address") is None:
            continue
        try:
            caller_address = parse_address(caller["address"])
        except (TypeError, ValueError):
            continue
        for raw_callee in caller.get("callees", []) or []:
            try:
                callee = parse_address(raw_callee)
            except (TypeError, ValueError):
                malformed_edges += 1
                continue
            modules = owners_by_stub.get(callee, set())
            if len(modules) != 1:
                continue
            direct_edges += 1
            stub_callers[callee].add(caller_address)
            for module in modules:
                caller_modules[caller_address].add(module)
                module_callers[module].add(caller_address)
                module_direct_edges[module] += 1

    module_rows: dict[str, dict[str, Any]] = {}
    for row in rows:
        address = parse_address(row["stub_address"])
        nid = parse_address(row["nid"])
        module = row.get("import_library")
        ghidra = ghidra_by_address.get(address)
        code = code_by_address.get(address)
        source_matches = source_definitions.get(nid, [])
        nid_result = nid_lookup.get(nid)

        # A local HLE definition is a file anchor only if its function name
        # hashes to the exact imported NID and it has one unique source file.
        valid_source_matches = [
            match for match in source_matches
            if nid_name_validator(match.get("name", "")) == nid
        ]
        source_files = sorted({match.get("path", "") for match in valid_source_matches})
        source_names = sorted({match.get("name") for match in valid_source_matches})
        if len(source_files) == 1 and len(source_names) == 1:
            source_status = "unique_exact_nid_definition"
            source_file = source_files[0]
            source_name = source_names[0]
        elif len(source_files) > 1 or len(source_names) > 1:
            source_status = "ambiguous_multiple_exact_definitions"
            source_file = None
            source_name = None
        else:
            source_status = "no_exact_local_hle_definition"
            source_file = None
            source_name = None

        if source_name:
            resolved_name = source_name
            name_provenance = "local_hle_source_nid_hash"
        elif nid_result and nid_name_validator(nid_result[1]) == nid:
            resolved_name = nid_result[1]
            name_provenance = "nid_database_name_hash"
        else:
            resolved_name = None
            name_provenance = "unresolved"

        owner_unique = bool(module) and len(owners_by_stub[address]) == 1
        owner_module = module if owner_unique and address not in ambiguous_stubs else None
        db_module = nid_result[0] if nid_result else None
        record = {
            **row,
            "owner_module": owner_module,
            "owner_status": "exact_elf_import_entry" if owner_module else "abstain_ambiguous_or_missing_module",
            "owner_provenance": "ELF import-library + function-NID/stub tuple" if owner_module else None,
            "resolved_function_name": resolved_name,
            "name_provenance": name_provenance,
            "nid_database_module": db_module,
            "nid_database_module_matches_import_library": (db_module == module) if db_module else None,
            "source_definition_status": source_status,
            "source_file": source_file,
            "ghidra_exact_start": ghidra is not None,
            "ghidra_symbol_source": ghidra.get("source") if ghidra else None,
            "ghidra_name": ghidra.get("name") if ghidra else None,
            "ghidra_fingerprint": ghidra.get("structural_fingerprint") if ghidra else None,
            "generated_inventory_entry": code is not None,
            "direct_caller_count": len(stub_callers.get(address, set())),
        }
        record.pop("ghidra_fingerprint", None)  # aggregated below to avoid repetition
        record.pop("ghidra_name", None)          # registry/default labels are not semantic proof
        row["_report"] = record
        if module:
            bucket = module_rows.setdefault(module, {
                "module": module,
                "import_function_count": 0,
                "unique_stub_count": 0,
                "exact_ghidra_start_count": 0,
                "generated_inventory_entry_count": 0,
                "nid_name_resolved_count": 0,
                "exact_local_source_definition_count": 0,
                "source_abstention_count": 0,
                "nid_database_module_mismatch_count": 0,
                "nid_database_module_candidates": Counter(),
                "direct_caller_count": 0,
                "direct_call_edge_count": 0,
                "structural_fingerprint_counts": Counter(),
                "source_files": set(),
            })
            bucket["import_function_count"] += 1
            bucket["unique_stub_count"] += address not in ambiguous_stubs
            bucket["exact_ghidra_start_count"] += ghidra is not None
            bucket["generated_inventory_entry_count"] += code is not None
            bucket["nid_name_resolved_count"] += resolved_name is not None
            bucket["exact_local_source_definition_count"] += source_status == "unique_exact_nid_definition"
            bucket["source_abstention_count"] += source_status != "unique_exact_nid_definition"
            bucket["nid_database_module_mismatch_count"] += bool(db_module and db_module != module)
            if db_module:
                bucket["nid_database_module_candidates"][db_module] += 1
            bucket["direct_caller_count"] = len(module_callers.get(module, set()))
            bucket["direct_call_edge_count"] = module_direct_edges.get(module, 0)
            if ghidra and ghidra.get("structural_fingerprint"):
                bucket["structural_fingerprint_counts"][ghidra["structural_fingerprint"]] += 1
            if source_file:
                bucket["source_files"].add(source_file)

    modules = []
    for module, bucket in sorted(module_rows.items()):
        fingerprint_counts = bucket.pop("structural_fingerprint_counts")
        bucket["nid_database_module_candidates"] = dict(
            sorted(bucket["nid_database_module_candidates"].items())
        )
        files = bucket.pop("source_files")
        bucket["source_files"] = sorted(files)
        bucket["structural_summary"] = {
            "distinct_fingerprints": len(fingerprint_counts),
            "fingerprints_shared_with_other_import_libraries": None,
        }
        modules.append(bucket)

    global_fingerprint_modules: dict[str, set[str]] = defaultdict(set)
    global_fingerprint_counts: Counter[str] = Counter()
    for row in rows:
        ghidra = ghidra_by_address.get(parse_address(row["stub_address"]))
        fp = ghidra.get("structural_fingerprint") if ghidra else None
        if fp and row.get("import_library"):
            global_fingerprint_modules[fp].add(row["import_library"])
            global_fingerprint_counts[fp] += 1
    for module in modules:
        fps = {
            fp for fp, names in global_fingerprint_modules.items()
            if module["module"] in names
        }
        module["structural_summary"]["fingerprints_shared_with_other_import_libraries"] = sum(
            len(global_fingerprint_modules[fp]) > 1 for fp in fps
        )

    usage_by_module = []
    for module in sorted(module_callers):
        addresses = sorted(module_callers[module])
        usage_by_module.append({
            "module": module,
            "direct_call_edge_count": module_direct_edges[module],
            "unique_direct_client_function_count": len(addresses),
            "sample_client_addresses": [f"0x{x:08X}" for x in addresses[:8]],
            "interpretation": "API dependency only; these functions are not assigned to the imported module",
        })

    exact_sources = sum(1 for row in rows if row["_report"]["source_definition_status"] == "unique_exact_nid_definition")
    source_abstentions = len(rows) - exact_sources
    ghidra_exact = sum(row["_report"]["ghidra_exact_start"] for row in rows)
    inventory_hits = sum(row["_report"]["generated_inventory_entry"] for row in rows)
    nid_name_resolved = sum(row["_report"]["resolved_function_name"] is not None for row in rows)
    nid_name_hash_verified = sum(
        row["_report"]["resolved_function_name"] is not None
        and row["_report"]["name_provenance"] in ("local_hle_source_nid_hash", "nid_database_name_hash")
        for row in rows
    )
    invalid_source_name_matches = sum(
        1
        for row in rows
        for candidate in source_definitions.get(parse_address(row["nid"]), [])
        if nid_name_validator(candidate.get("name", "")) != parse_address(row["nid"])
    )
    fingerprint_module_count: dict[str, set[str]] = defaultdict(set)
    fingerprint_function_count: Counter[str] = Counter()
    for row in rows:
        ghidra = ghidra_by_address.get(parse_address(row["stub_address"]))
        fingerprint = ghidra.get("structural_fingerprint") if ghidra else None
        if fingerprint and row.get("import_library"):
            fingerprint_module_count[fingerprint].add(row["import_library"])
            fingerprint_function_count[fingerprint] += 1
    shared_fingerprints = {
        fingerprint: modules
        for fingerprint, modules in fingerprint_module_count.items()
        if len(modules) > 1
    }
    compact_imports = []
    for row in rows:
        detail = row["_report"]
        compact = {
            "module": detail["owner_module"],
            "address": row["stub_address"],
            "nid": row["nid"],
            "source_status": detail["source_definition_status"],
            "ghidra_exact": detail["ghidra_exact_start"],
            "direct_callers": detail["direct_caller_count"],
        }
        if detail["resolved_function_name"]:
            compact["name"] = detail["resolved_function_name"]
        if detail["source_file"]:
            compact["source_file"] = detail["source_file"]
        if detail["resolved_function_name"]:
            compact["name_source"] = detail["name_provenance"]
        if detail["ghidra_symbol_source"]:
            compact["ghidra_source"] = detail["ghidra_symbol_source"]
        if detail["nid_database_module"]:
            compact["nid_module"] = detail["nid_database_module"]
        if detail["nid_database_module_matches_import_library"] is not None:
            compact["nid_module_match"] = detail["nid_database_module_matches_import_library"]
        compact_imports.append(compact)
    return {
        "schema": SCHEMA,
        "generator": "tools/classify_hle_module_boundaries.py",
        "policy": {
            "scope": "ELF import function stubs only",
            "owner_authority": "exact import library/NID/stub tuple from ELF",
            "nid_name_resolution": "only names whose NID hash matches; local source definitions take precedence",
            "nid_database_module_labels": "auxiliary alias candidates only; never override the ELF import-library owner",
            "native_file_boundary": "unique local HLE function definition with matching NID; otherwise abstain",
            "callgraph_policy": "direct calls record API dependencies only; caller ownership is never propagated",
            "similarity_policy": "structural fingerprints are summarized as collision evidence, never used for assignment",
            "global_labeling": "no ownership labels are inferred for the 58k-function inventory",
        },
        "sources": source_metadata or {},
        "summary": {
            "import_library_count": len(modules),
            "import_function_count": len(rows),
            "unique_import_stub_addresses": len(owners_by_stub),
            "unique_elf_supported_owner_assignment_count": sum(
                len(owners_by_stub.get(parse_address(row["stub_address"]), set())) == 1
                and parse_address(row["stub_address"]) not in ambiguous_stubs
                for row in rows
            ),
            "owner_assignment_coverage": (
                sum(len(owners_by_stub.get(parse_address(row["stub_address"]), set())) == 1
                    and parse_address(row["stub_address"]) not in ambiguous_stubs
                    for row in rows) / len(rows) if rows else 0.0
            ),
            "exact_ghidra_start_count": ghidra_exact,
            "ghidra_exact_start_coverage": ghidra_exact / len(rows) if rows else 0.0,
            "generated_inventory_entry_count": inventory_hits,
            "generated_inventory_coverage": inventory_hits / len(rows) if rows else 0.0,
            "hash_verified_nid_name_count": nid_name_hash_verified,
            "nid_name_resolution_coverage": nid_name_resolved / len(rows) if rows else 0.0,
            "unique_exact_native_source_file_count": exact_sources,
            "native_source_file_coverage": exact_sources / len(rows) if rows else 0.0,
            "native_source_match_nid_hash_valid_count": exact_sources,
            "native_source_match_precision_against_nid_hash": (
                exact_sources / exact_sources if exact_sources else None
            ),
            "source_definition_names_failing_nid_hash": invalid_source_name_matches,
            "native_source_abstention_count": source_abstentions,
            "callgraph_direct_import_edges": direct_edges,
            "unique_non_import_client_functions": len(caller_modules),
            "ghidra_import_stub_distinct_fingerprints": len({
                ghidra_by_address[parse_address(row["stub_address"])].get("structural_fingerprint")
                for row in rows
                if parse_address(row["stub_address"]) in ghidra_by_address
                and ghidra_by_address[parse_address(row["stub_address"])].get("structural_fingerprint")
            }),
            "fingerprints_shared_across_import_libraries": len(shared_fingerprints),
            "shared_fingerprint_module_count": max(
                (len(modules) for modules in shared_fingerprints.values()), default=0
            ),
            "ambiguous_stub_addresses": len(ambiguous_stubs),
            "errors": len(errors),
        },
        "modules": modules,
        "import_functions": compact_imports,
        "direct_import_usage": usage_by_module,
        "structural_collision_evidence": [
            {
                "fingerprint": fingerprint,
                "import_function_count": fingerprint_function_count[fingerprint],
                "import_library_count": len(shared_fingerprints[fingerprint]),
                "import_libraries": sorted(shared_fingerprints[fingerprint]),
                "classification_use": "do_not use this shared shape as module ownership evidence",
            }
            for fingerprint in sorted(shared_fingerprints)
        ],
        "errors": errors,
        "limitations": [
            "Import-table module ownership is exact for imports represented by the parsed ELF, not a reconstruction of every generated function's source file.",
            "Local-file matches depend on the deterministic exported-function scanner and NID hash; macros, aliases, and non-exported helpers may not be found.",
            "NID database module mismatches are retained as alias candidates; the ELF import library remains authoritative.",
            "The report is an analysis artifact and does not change the authoritative semantic registry.",
        ],
    }


def load_repo_inputs(root: Path, elf_path: Path, inventory_path: Path,
                     ghidra_path: Path) -> dict[str, Any]:
    tool_dir = root / "ps3recomp/tools"
    sys.path.insert(0, str(tool_dir))
    from elf_parser import ELFFile
    from gen_hle_nids import scan as scan_hle_source
    from nid_database import compute_nid, get_default_db

    parsed = ELFFile(str(elf_path))
    parsed.load()
    import_entries = [
        {"module": entry.name_str, "num_funcs": entry.num_funcs,
         "num_vars": entry.num_vars, "nids": entry.nids, "stub_addresses": entry.addrs}
        for entry in parsed.imports
    ]
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    ghidra = json.loads(ghidra_path.read_text(encoding="utf-8"))

    source_definitions: dict[int, list[dict[str, str]]] = defaultdict(list)
    source_root = root / "ps3recomp/libs"
    source_files = sorted(source_root.glob("**/*.c"))
    scanned_source_file_count = 0
    for path in source_files:
        if "/tests/" in path.as_posix():
            continue
        scanned_source_file_count += 1
        try:
            entries = scan_hle_source(str(path))
        except (OSError, UnicodeError):
            continue
        for nid, name in entries:
            source_definitions[nid].append({"name": name, "path": _relative(path, root)})

    database = get_default_db()
    nid_lookup = {nid: (module, name) for nid, module, name in database.all_entries()}
    db_payload = json.dumps(
        [[f"0x{nid:08X}", module, name] for nid, module, name in database.all_entries()],
        separators=(",", ":"), ensure_ascii=False,
    ).encode()
    return {
        "import_entries": import_entries,
        "inventory": inventory,
        "ghidra": ghidra,
        "source_definitions": dict(source_definitions),
        "nid_lookup": nid_lookup,
        "nid_name_validator": compute_nid,
        "source_metadata": {
            "elf_path": _relative(elf_path, root),
            "elf_sha256": hashlib.sha256(elf_path.read_bytes()).hexdigest(),
            "elf_parser_path": _relative(tool_dir / "elf_parser.py", root),
            "elf_parser_sha256": hashlib.sha256((tool_dir / "elf_parser.py").read_bytes()).hexdigest(),
            "code_inventory_path": _relative(inventory_path, root),
            "code_inventory_sha256": hashlib.sha256(inventory_path.read_bytes()).hexdigest(),
            "ghidra_inventory_path": _relative(ghidra_path, root),
            "ghidra_inventory_sha256": hashlib.sha256(ghidra_path.read_bytes()).hexdigest(),
            "local_hle_source_root": _relative(source_root, root),
            "local_hle_scanner_path": _relative(tool_dir / "gen_hle_nids.py", root),
            "local_hle_scanner_sha256": hashlib.sha256((tool_dir / "gen_hle_nids.py").read_bytes()).hexdigest(),
            "local_hle_c_file_count": scanned_source_file_count,
            "local_hle_source_index_sha256": hashlib.sha256(json.dumps(
                [
                    [f"0x{nid:08X}", row["name"], row["path"]]
                    for nid in sorted(source_definitions)
                    for row in sorted(source_definitions[nid], key=lambda x: (x["name"], x["path"]))
                ], separators=(",", ":"), ensure_ascii=False,
            ).encode()).hexdigest(),
            "nid_database_entries": database.size,
            "nid_database_path": _relative(tool_dir / "nid_database.py", root),
            "nid_database_code_sha256": hashlib.sha256((tool_dir / "nid_database.py").read_bytes()).hexdigest(),
            "nid_database_sha256": hashlib.sha256(db_payload).hexdigest(),
        },
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--ghidra-inventory", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--output", type=Path, default=root / "build/analysis/hle_module_boundaries.json")
    args = parser.parse_args(argv)
    try:
        inputs = load_repo_inputs(root, args.elf, args.inventory, args.ghidra_inventory)
        report = build_report(
            inputs["import_entries"], inputs["ghidra"], inputs["inventory"],
            inputs["nid_lookup"], inputs["source_definitions"],
            inputs["nid_name_validator"], inputs["source_metadata"],
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, separators=(",", ":"), ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print(json.dumps({"output": str(args.output), **report["summary"]}, sort_keys=True))
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
