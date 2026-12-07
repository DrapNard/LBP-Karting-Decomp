#!/usr/bin/env python3
"""Summarize saved PPU, HLE-import, and SPU structural inventories.

The report keeps these populations separate: generated PPU functions,
Ghidra function ranges, PPU imports/HLE modules, and SPU images are not
interchangeable units of coverage. It consumes saved JSON only and does not
run Ghidra, rewrite registries, or emit game-derived data into source files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from bisect import bisect_right
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


class CoverageError(ValueError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CoverageError(f"cannot read JSON input {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise CoverageError(f"JSON input must be an object: {path}")
    return value


def load_json_value(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CoverageError(f"cannot read JSON input {path}: {exc}") from exc


def address_set(rows: Any, address_key: str, label: str) -> set[int]:
    if not isinstance(rows, list):
        raise CoverageError(f"{label} must be an array")
    result: set[int] = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get(address_key), str):
            raise CoverageError(f"{label} contains a row without {address_key}")
        try:
            result.add(int(row[address_key], 16))
        except ValueError as exc:
            raise CoverageError(f"{label} contains an invalid address") from exc
    return result


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def count_map(raw: Any, label: str) -> dict[str, int]:
    if not isinstance(raw, dict):
        raise CoverageError(f"{label} must be an object of counts")
    result: dict[str, int] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, int) or value < 0:
            raise CoverageError(f"{label} contains an invalid count")
        result[key] = value
    return dict(sorted(result.items()))


def ratio(part: int, total: int) -> float | None:
    return round(part / total, 8) if total else None


def summarize(
    inventory: dict[str, Any],
    ghidra: dict[str, Any],
    hle: dict[str, Any],
    spu: dict[str, Any],
    mapping: dict[str, Any],
    listing: dict[str, Any],
    opd: list[dict[str, Any]],
    inputs: dict[str, str],
    candidate_triage: dict[str, Any] | None = None,
    spu_body_decode: dict[str, Any] | None = None,
    orphan_flows: dict[str, Any] | None = None,
    cell_vmx_reachability: dict[str, Any] | None = None,
    spu_cfg_reachability: dict[str, Any] | None = None,
    spu_pointer_tables: dict[str, Any] | None = None,
    spu_pointer_bodies: dict[str, Any] | None = None,
    spu_constructor_tail_bodies: dict[str, Any] | None = None,
    ppu_structural_gaps: dict[str, Any] | None = None,
    spu_pointer_thunks: dict[str, Any] | None = None,
    ppu_generated_unclassified_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ppu = inventory.get("summary", {})
    if not isinstance(ppu, dict):
        raise CoverageError("code inventory summary is absent or invalid")
    total = ppu.get("ppu_function_count")
    generated = ppu.get("ppu_generated_function_count")
    ghidra_ranges = ppu.get("ppu_ghidra_function_count")
    overlap = ppu.get("ppu_generated_ghidra_overlap")
    if not all(isinstance(x, int) and x >= 0 for x in (total, generated, ghidra_ranges, overlap)):
        raise CoverageError("PPU inventory lacks valid function counts")
    if generated > total or ghidra_ranges > total or overlap > min(generated, ghidra_ranges):
        raise CoverageError("PPU function counts are internally inconsistent")

    ghidra_rows = ghidra.get("functions")
    if not isinstance(ghidra_rows, list):
        raise CoverageError("Ghidra inventory has no functions array")
    if len(ghidra_rows) != ghidra_ranges:
        raise CoverageError("Ghidra inventory count disagrees with code inventory")

    inventory_rows = inventory.get("ppu_functions")
    if not isinstance(inventory_rows, list):
        raise CoverageError("code inventory has no ppu_functions array")
    generated_starts = address_set(
        [row for row in inventory_rows if row.get("generated_definition")],
        "address", "generated PPU functions")
    ghidra_starts = address_set(ghidra_rows, "addr", "Ghidra PPU functions")
    opd_starts = address_set(opd, "start", "OPD function map")
    if len(generated_starts) != generated:
        raise CoverageError("generated PPU address set disagrees with generated function count")
    if len(ghidra_starts) != ghidra_ranges:
        raise CoverageError("Ghidra PPU address set has duplicate starts")
    opd_not_generated = opd_starts - generated_starts
    opd_not_ghidra = opd_starts - ghidra_starts
    if opd_not_generated or opd_not_ghidra:
        raise CoverageError(
            "OPD-confirmed starts are missing from generated/Ghidra sets "
            f"(generated={len(opd_not_generated)}, ghidra={len(opd_not_ghidra)})")
    ghidra_only = ghidra_starts - generated_starts
    ghidra_additional = ghidra_starts - opd_starts - ghidra_only
    generated_only = generated_starts - ghidra_starts
    partition_count = len(opd_starts) + len(ghidra_additional) + len(generated_only)
    if partition_count != generated:
        raise CoverageError("generated function starts do not partition by provenance")

    candidate_triage_summary = None
    if candidate_triage is not None:
        if candidate_triage.get("schema") != "lbpk.ppu-generated-start-triage.v1":
            raise CoverageError("unsupported generated PPU start triage report")
        source_hash = mapping.get("inputs", {}).get("source_elf", {}).get("sha256")
        if candidate_triage.get("elf_sha256") != source_hash:
            raise CoverageError("generated PPU start triage report ELF SHA-256 mismatch")
        triage_counts = candidate_triage.get("counts", {})
        buckets = candidate_triage.get("candidate_evidence_buckets", [])
        if not isinstance(triage_counts, dict) or not isinstance(buckets, list):
            raise CoverageError("generated PPU start triage report is malformed")
        bucket_total = 0
        bucket_rows = []
        for bucket in buckets:
            if not isinstance(bucket, dict) or not isinstance(bucket.get("evidence"), str):
                raise CoverageError("generated PPU start triage bucket is malformed")
            count = bucket.get("count")
            if not isinstance(count, int) or count < 0:
                raise CoverageError("generated PPU start triage count is invalid")
            bucket_total += count
            bucket_rows.append({"evidence": bucket["evidence"], "count": count})
        if (triage_counts.get("generated_starts") != generated
                or triage_counts.get("generated_only_unconfirmed_candidates") != len(generated_only)
                or bucket_total != len(generated_only)):
            raise CoverageError("generated PPU start triage disagrees with function-start partition")
        candidate_triage_summary = {
            "unit": "generated-only candidate start address; buckets do not confirm function boundaries",
            "candidate_count": bucket_total,
            "evidence_buckets": sorted(bucket_rows, key=lambda row: row["evidence"]),
        }

    orphan_flow_summary = None
    if orphan_flows is not None:
        source_hash = mapping.get("inputs", {}).get("source_elf", {}).get("sha256")
        if (orphan_flows.get("schema") != "lbpk.ppu-orphan-flow-sources.v1"
                or orphan_flows.get("elf_sha256") != source_hash):
            raise CoverageError("orphan PPU flow report schema or ELF SHA-256 mismatch")
        edge_count = orphan_flows.get("direct_flow_edges_into_unowned_instructions")
        source_count = orphan_flows.get("unique_source_instruction_count")
        destination_count = orphan_flows.get("unique_destination_instruction_count")
        kind_counts = orphan_flows.get("edge_kind_counts", {})
        groups = orphan_flows.get("source_ownership_groups", [])
        if not all(isinstance(value, int) and value >= 0 for value in
                   (edge_count, source_count, destination_count)) or not isinstance(kind_counts, dict) or not isinstance(groups, list):
            raise CoverageError("orphan PPU flow summary is malformed")
        if sum(kind_counts.values()) != edge_count or sum(
                row.get("edge_count", 0) for row in groups if isinstance(row, dict)) != edge_count:
            raise CoverageError("orphan PPU flow counts do not partition")
        orphan_flow_summary = {
            "unit": "static direct-flow edges into Ghidra instruction bytes outside saved function bodies",
            "edges": edge_count,
            "edge_kinds": dict(sorted(kind_counts.items())),
            "unique_source_instructions": source_count,
            "unique_destination_instructions": destination_count,
            "source_ownership_groups": sorted(
                [{"source_ownership": row.get("source_ownership"),
                  "flow_kind": row.get("flow_kind"), "edges": row.get("edge_count", 0)}
                 for row in groups], key=lambda row: (str(row["source_ownership"]), str(row["flow_kind"]))),
            "interpretation": "Static references do not prove execution reachability or new function boundaries.",
        }

    cell_vmx_summary = None
    if cell_vmx_reachability is not None:
        source_hash = mapping.get("inputs", {}).get("source_elf", {}).get("sha256")
        if (cell_vmx_reachability.get("schema") != "lbpk.ppu-cell-vmx-reachability.v1"
                or cell_vmx_reachability.get("elf_sha256") != source_hash):
            raise CoverageError("Cell VMX reachability report schema or ELF SHA-256 mismatch")
        counts = cell_vmx_reachability.get("summary", {})
        values = [counts.get(key) for key in (
            "cell_opcode_gap_candidates", "complete_cfg_candidates", "incomplete_cfg_candidates",
            "complete_cfg_outside_ghidra_instruction_bytes_union",
            "reachable_outside_ghidra_instruction_bytes_union",
        )]
        if not all(isinstance(value, int) and value >= 0 for value in values):
            raise CoverageError("Cell VMX reachability counts are malformed")
        candidates, complete, incomplete, complete_bytes, all_bytes = values
        if complete + incomplete != candidates or complete_bytes > all_bytes:
            raise CoverageError("Cell VMX reachability counts are inconsistent")
        cell_vmx_summary = {
            "unit": "CFG-reachable candidates after Cell-only VMX decode gaps; excluded from confirmed byte coverage",
            "cell_opcode_gap_candidates": candidates,
            "complete_cfg_walk_candidates": complete,
            "incomplete_cfg_walk_candidates": incomplete,
            "complete_cfg_reachable_bytes_outside_ghidra_instructions": complete_bytes,
            "all_candidate_reachable_bytes_outside_ghidra_instructions": all_bytes,
            "included_in_confirmed_structural_byte_accounting": False,
        }

    binary = mapping.get("coverage", {}).get("binary_ranges", {})
    inventory_metrics = mapping.get("coverage", {}).get("inventory", {})
    if not isinstance(binary, dict) or not isinstance(inventory_metrics, dict):
        raise CoverageError("mapping audit lacks coverage groups")
    listing_totals = listing.get("totals", {})
    if not isinstance(listing_totals, dict):
        raise CoverageError("exact Ghidra listing report lacks totals")
    function_body_union = listing_totals.get("function_range_union_bytes")
    listing_executable_bytes = listing_totals.get("executable_bytes")
    elf_pf_x_bytes = binary.get("executable_file_backed_bytes")
    instruction_bytes = listing_totals.get("instruction_bytes")
    defined_data_bytes = listing_totals.get("defined_data_bytes")
    unclassified_bytes = listing_totals.get("unclassified_bytes")
    if not all(isinstance(value, int) and value >= 0 for value in
               (function_body_union, listing_executable_bytes, elf_pf_x_bytes,
                instruction_bytes, defined_data_bytes, unclassified_bytes)):
        raise CoverageError("exact Ghidra body union or ELF PF_X denominator is missing")
    if function_body_union > instruction_bytes or instruction_bytes + defined_data_bytes + unclassified_bytes != listing_executable_bytes:
        raise CoverageError("Ghidra executable memory partition is inconsistent")
    outside_ghidra_bytes = elf_pf_x_bytes - listing_executable_bytes
    if outside_ghidra_bytes < 0:
        raise CoverageError("Ghidra executable memory exceeds ELF PF_X file-backed bytes")
    outside_exec_section_bytes = binary.get("pt_load_pf_x_outside_ghidra_inside_exec_section_bytes")
    outside_alloc_nonexec_bytes = binary.get(
        "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_section_bytes")
    outside_unsectioned_bytes = binary.get(
        "pt_load_pf_x_outside_ghidra_outside_allocated_sections_bytes")
    if not all(isinstance(value, int) and value >= 0 for value in
               (outside_exec_section_bytes, outside_alloc_nonexec_bytes, outside_unsectioned_bytes)):
        raise CoverageError("ELF PF_X outside-Ghidra section categories are missing")
    if outside_ghidra_bytes != (outside_exec_section_bytes + outside_alloc_nonexec_bytes
                                + outside_unsectioned_bytes):
        raise CoverageError("ELF PF_X outside-Ghidra section categories do not partition")
    accounted_pf_x_bytes = (instruction_bytes + defined_data_bytes + unclassified_bytes
                            + outside_exec_section_bytes + outside_alloc_nonexec_bytes
                            + outside_unsectioned_bytes)
    if accounted_pf_x_bytes != elf_pf_x_bytes:
        raise CoverageError("ELF PF_X structural byte partition is incomplete")
    if cell_vmx_summary is not None:
        candidate_bytes = cell_vmx_summary["complete_cfg_reachable_bytes_outside_ghidra_instructions"]
        cell_vmx_summary["instruction_coverage_percent_if_complete_candidates_are_code"] = round(
            100 * (instruction_bytes + candidate_bytes) / elf_pf_x_bytes, 6
        ) if elf_pf_x_bytes else None

    hle_summary = hle.get("summary", {})
    hle_modules = hle.get("modules", [])
    if not isinstance(hle_summary, dict) or not isinstance(hle_modules, list):
        raise CoverageError("HLE report is missing summary or modules")
    hle_sources = hle.get("sources", {})
    mapping_elf_hash = mapping.get("inputs", {}).get("source_elf", {}).get("sha256")
    if not isinstance(hle_sources, dict) or hle_sources.get("elf_sha256") != mapping_elf_hash:
        raise CoverageError("HLE report ELF identity does not match the structural summary")
    for source_field, input_field, label in (
            ("code_inventory_sha256", "inventory", "code inventory"),
            ("ghidra_inventory_sha256", "ghidra", "Ghidra inventory")):
        expected_hash = inputs.get(input_field)
        if expected_hash is not None and hle_sources.get(source_field) != expected_hash:
            raise CoverageError(f"HLE report {label} hash does not match the structural summary")
    import_rows = hle.get("import_functions")
    import_count = hle_summary.get("import_function_count")
    if not isinstance(import_rows, list) or not isinstance(import_count, int) or import_count < 0:
        raise CoverageError("HLE report is missing its exact import-stub inventory")
    try:
        import_addresses = [int(row["address"], 0) for row in import_rows]
        import_modules = {row["module"] for row in import_rows}
        exact_ghidra_imports = sum(row["ghidra_exact"] is True for row in import_rows)
        generated_imports = sum(address in generated_starts for address in import_addresses)
    except (KeyError, TypeError, ValueError) as exc:
        raise CoverageError("HLE exact import-stub inventory is malformed") from exc
    module_counts = {row.get("module"): row.get("import_function_count") for row in hle_modules
                     if isinstance(row, dict)}
    hle_import_start_set = set(import_addresses)
    generated_only_hle_imports = hle_import_start_set & generated_only
    if (len(import_addresses) != import_count or len(set(import_addresses)) != import_count
            or hle_summary.get("unique_import_stub_addresses") != import_count
            or hle_summary.get("unique_elf_supported_owner_assignment_count") != import_count
            or hle_summary.get("generated_inventory_entry_count") != generated_imports
            or generated_imports != import_count
            or hle_summary.get("exact_ghidra_start_count") != exact_ghidra_imports
            or len(hle_import_start_set & ghidra_starts) != exact_ghidra_imports
            or sum(module_counts.values()) != import_count
            or set(module_counts) != import_modules
            or len(module_counts) != hle_summary.get("import_library_count")):
        raise CoverageError("HLE import-stub addresses, ownership, or generated entries do not partition")
    module_rows = []
    for row in hle_modules:
        if not isinstance(row, dict) or not isinstance(row.get("module"), str):
            raise CoverageError("HLE module entry has no module name")
        imports = row.get("import_function_count", 0)
        ghidra_starts = row.get("exact_ghidra_start_count", 0)
        native_defs = row.get("exact_local_source_definition_count", 0)
        if not all(isinstance(x, int) and x >= 0 for x in (imports, ghidra_starts, native_defs)):
            raise CoverageError("HLE module counts must be nonnegative integers")
        module_rows.append({
            "module": row["module"],
            "elf_import_stubs": imports,
            "exact_ghidra_starts": ghidra_starts,
            "exact_native_source_definitions": native_defs,
            "source_abstentions": row.get("source_abstention_count", 0),
        })
    module_rows.sort(key=lambda row: row["module"])

    spu_images = spu.get("images")
    spu_summary = spu.get("summary", {})
    if not isinstance(spu_images, list) or not isinstance(spu_summary, dict):
        raise CoverageError("SPU report is missing images or summary")
    kinds: dict[str, int] = {}
    hash_verified = 0
    for row in spu_images:
        if not isinstance(row, dict):
            raise CoverageError("SPU image entry is invalid")
        kind = row.get("kind", "unknown")
        if not isinstance(kind, str):
            raise CoverageError("SPU image kind must be a string")
        kinds[kind] = kinds.get(kind, 0) + 1
        if row.get("registration", {}).get("status") in ("verified", "verified_registered"):
            hash_verified += 1
    if kinds != count_map(spu_summary.get("kinds", {}), "SPU kind summary"):
        raise CoverageError("SPU image rows disagree with kind summary")
    spu_byte_coverage = None
    if spu_body_decode is not None:
        if spu_body_decode.get("schema") != "lbpk.spu-body-decode-correlation.v1":
            raise CoverageError("unsupported SPU body/decode correlation report")
        correlation = spu_body_decode.get("totals", {})
        spu_byte_coverage = {}
        for kind in ("elf", "raw_job"):
            row = correlation.get(kind, {}) if isinstance(correlation, dict) else {}
            if not isinstance(row, dict):
                raise CoverageError(f"SPU body/decode totals are missing: {kind}")
            scanned = row.get("scanned_bytes")
            decoded = row.get("decoded_bytes")
            body = row.get("ghidra_function_body_union_bytes")
            undecoded = row.get("undecoded_word_bytes")
            inside = row.get("decoded_bytes_inside_function_bodies")
            outside = row.get("decoded_bytes_outside_function_bodies")
            image_count = row.get("images")
            if not all(isinstance(value, int) and value >= 0 for value in
                       (scanned, decoded, body, undecoded, inside, outside, image_count)):
                raise CoverageError(f"invalid SPU body/decode counts: {kind}")
            if image_count != kinds.get(kind, 0) or body != inside or decoded != inside + outside:
                raise CoverageError(f"SPU body/decode totals disagree with image inventory: {kind}")
            if (kind == "elf" and (decoded != scanned or undecoded != 0)) or (
                    kind == "raw_job" and decoded + undecoded != scanned):
                raise CoverageError(f"SPU scanned-byte partition is inconsistent: {kind}")
            entry_images = row.get("entry_offset_present_images")
            entry_matches = row.get("entry_exact_ghidra_function_matches")
            entry_inside = row.get("entry_inside_ghidra_function_bodies")
            entrypoint_matches = None
            if any(value is not None for value in (entry_images, entry_matches, entry_inside)):
                if not all(isinstance(value, int) and 0 <= value <= image_count for value in
                           (entry_images, entry_matches, entry_inside)):
                    raise CoverageError(f"invalid SPU entrypoint correlation counts: {kind}")
                if entry_matches > entry_images or entry_inside > entry_images:
                    raise CoverageError(f"inconsistent SPU entrypoint correlation counts: {kind}")
                entrypoint_matches = {
                    "images_with_entry_offset": entry_images,
                    "entry_matches_exact_ghidra_function_start": entry_matches,
                    "entrypoints_inside_ghidra_function_body": entry_inside,
                    "interpretation": "Entry-point correspondence confirms the start location, not full image coverage or semantics.",
                }
            spu_byte_coverage[kind] = {
                "images": image_count,
                "scan_scope": "ELF executable sections" if kind == "elf" else "entire raw blob; code/data boundary unknown",
                "scanned_bytes": scanned,
                "decoder_recognized_bytes": decoded,
                "decoder_recognized_percent": round(100 * decoded / scanned, 6) if scanned else None,
                "ghidra_function_body_union_bytes": body,
                "function_body_percent_of_scanned_bytes": round(100 * body / scanned, 6) if scanned else None,
                "decoded_bytes_outside_function_bodies": outside,
                "undecoded_word_bytes": undecoded,
                "entrypoint_correlation": entrypoint_matches,
                "interpretation": "Decode recognition does not establish semantic purpose; raw blobs have no proven executable boundary.",
            }

    spu_cfg_summary = None
    if spu_cfg_reachability is not None:
        if spu_cfg_reachability.get("schema") != "lbpk.spu-entry-cfg-coverage.v1":
            raise CoverageError("unsupported SPU CFG reachability report")
        if spu_body_decode is None:
            raise CoverageError("SPU CFG reachability requires hash-pinned body/decode evidence")
        cfg_inputs = spu_cfg_reachability.get("inputs", {})
        body_inputs = spu_body_decode.get("inputs", {})
        for key in ("registry_sha256", "range_manifest_sha256"):
            if cfg_inputs.get(key) != body_inputs.get(key):
                raise CoverageError(f"SPU CFG/body-decode {key} mismatch")
        cfg_rows = spu_cfg_reachability.get("images")
        body_rows = spu_body_decode.get("images")
        if not isinstance(cfg_rows, list) or not isinstance(body_rows, list):
            raise CoverageError("SPU CFG or body/decode image rows are malformed")
        cfg_by_fp = {row.get("fingerprint"): row for row in cfg_rows if isinstance(row, dict)}
        body_by_fp = {row.get("fingerprint"): row for row in body_rows if isinstance(row, dict)}
        if len(cfg_by_fp) != len(cfg_rows) or cfg_by_fp.keys() != body_by_fp.keys():
            raise CoverageError("SPU CFG and body/decode fingerprint sets differ")
        for fingerprint, cfg_row in cfg_by_fp.items():
            body_row = body_by_fp[fingerprint]
            if (cfg_row.get("source_sha256") != body_row.get("image_sha256")
                    or cfg_row.get("ghidra_range_sha256") != body_row.get("range_export_sha256")
                    or cfg_row.get("kind") != body_row.get("kind")):
                raise CoverageError(f"SPU CFG evidence is stale for {fingerprint}")
        summary_by_kind = spu_cfg_reachability.get("summary", {}).get("by_kind", {})
        spu_cfg_summary = {}
        for kind in ("elf", "raw_job"):
            rows = [row for row in cfg_rows if row.get("kind") == kind]
            if len(rows) != kinds.get(kind, 0):
                raise CoverageError(f"SPU CFG image count disagrees with registry: {kind}")
            fields = (
                "reachable_instruction_count", "reachable_instruction_bytes",
                "reachable_bytes_outside_saved_function_bodies", "reachable_unowned_instruction_count",
                "unresolved_or_indirect_flow_count", "missing_instruction_count",
                "out_of_scope_target_count", "local_decoder_unknown_reachable_instruction_count",
            )
            totals = {}
            for field in fields:
                values = [row.get(field) for row in rows]
                if not all(isinstance(value, int) and value >= 0 for value in values):
                    raise CoverageError(f"invalid SPU CFG {field}: {kind}")
                totals[field] = sum(values)
            reported = summary_by_kind.get(kind, {})
            aliases = {"unresolved_or_indirect_flow_count": "indirect_or_unresolved_flows"}
            if any(reported.get(aliases.get(field, field)) != value for field, value in totals.items()):
                raise CoverageError(f"SPU CFG aggregates disagree with image rows: {kind}")
            byte_row = (spu_byte_coverage or {}).get(kind)
            body_union = byte_row.get("ghidra_function_body_union_bytes") if byte_row else None
            scanned = byte_row.get("scanned_bytes") if byte_row else None
            root_policies = sorted({str(row.get("root_policy", "verified_image_entry")) for row in rows})
            totals.update({
                "images": len(rows),
                "root_policies": root_policies,
                "saved_function_body_union_bytes": body_union,
                "scanned_bytes": scanned,
                "reachable_percent_of_saved_function_body_union": round(
                    100 * totals["reachable_instruction_bytes"] / body_union, 6
                ) if body_union else None,
                "reachable_percent_of_scanned_bytes": round(
                    100 * totals["reachable_instruction_bytes"] / scanned, 6
                ) if scanned and kind == "elf" else None,
                "interpretation": "Reachability evidence from the listed roots; no new function boundaries are promoted.",
            })
            spu_cfg_summary[kind] = totals

    spu_pointer_body_summary = None
    if spu_pointer_tables is not None or spu_pointer_bodies is not None:
        if spu_pointer_tables is None or spu_pointer_bodies is None:
            raise CoverageError("SPU pointer-table roots and body-recovery reports must be supplied together")
        if (spu_pointer_tables.get("schema") != "lbpk.spu-function-pointer-tables.v1"
                or spu_pointer_bodies.get("schema") != "lbpk.spu-function-pointer-bodies.v1"):
            raise CoverageError("unsupported SPU pointer-table/body-recovery report")
        table_inputs = spu_pointer_tables.get("inputs", {})
        body_inputs = spu_pointer_bodies.get("inputs", {})
        if (body_inputs.get("registry_sha256") != table_inputs.get("registry_sha256")
                or body_inputs.get("range_manifest_sha256") != table_inputs.get("range_manifest_sha256")):
            raise CoverageError("SPU pointer-table and body-recovery inputs do not match")
        table_rows, body_rows = spu_pointer_tables.get("images"), spu_pointer_bodies.get("images")
        if not isinstance(table_rows, list) or not isinstance(body_rows, list):
            raise CoverageError("SPU pointer-table/body-recovery image rows are malformed")
        table_by_fp = {row.get("fingerprint"): row for row in table_rows if isinstance(row, dict)}
        body_by_fp = {row.get("fingerprint"): row for row in body_rows if isinstance(row, dict)}
        if len(table_by_fp) != len(table_rows) or table_by_fp.keys() != body_by_fp.keys():
            raise CoverageError("SPU pointer-table and body-recovery fingerprints differ")
        root_count = recovered_count = checked_count = checked_bytes = 0
        for fingerprint, table_row in table_by_fp.items():
            body_row = body_by_fp[fingerprint]
            if table_row.get("image_sha256") != body_row.get("image_sha256"):
                raise CoverageError(f"SPU pointer/body image hash mismatch for {fingerprint}")
            expected_roots = table_row.get("valid_function_start_candidate_count")
            recovered = body_row.get("recovered")
            functions = body_row.get("functions")
            if (not isinstance(expected_roots, int) or not isinstance(recovered, int)
                    or not isinstance(functions, list) or recovered != len(functions)
                    or recovered > expected_roots):
                raise CoverageError(f"invalid SPU pointer-body counts for {fingerprint}")
            if body_row.get("function_pointer_root_count") != expected_roots:
                raise CoverageError(f"SPU pointer-body root count mismatch for {fingerprint}")
            root_count += expected_roots
            recovered_count += recovered
            for function in functions:
                if function.get("candidate_body_boundary_checks_pass"):
                    size = function.get("candidate_body_validated_bytes")
                    if not isinstance(size, int) or size <= 0:
                        raise CoverageError(f"invalid validated SPU body size for {fingerprint}")
                    checked_count += 1
                    checked_bytes += size
        declared = spu_pointer_bodies.get("summary", {})
        if (declared.get("function_pointer_roots") != root_count
                or declared.get("exact_entry_functions_recovered") != recovered_count
                or declared.get("candidate_functions_passing_boundary_checks") != checked_count
                or declared.get("candidate_body_bytes_passing_boundary_checks") != checked_bytes):
            raise CoverageError("SPU pointer-body aggregate does not match image rows")
        spu_pointer_body_summary = {
            "elf_images": len(body_rows), "function_pointer_table_roots": root_count,
            "exact_entry_functions_recovered": recovered_count,
            "candidate_functions_passing_boundary_checks": checked_count,
            "candidate_body_bytes_passing_boundary_checks": checked_bytes,
            "interpretation": "Supplementary candidates only; not merged into canonical SPU function-body coverage.",
        }

    spu_tail_body_summary = None
    if spu_constructor_tail_bodies is not None:
        if spu_pointer_tables is None or spu_pointer_bodies is None:
            raise CoverageError("SPU constructor-tail evidence requires the pointer-table and pointer-body reports")
        if spu_constructor_tail_bodies.get("schema") != "lbpk.spu-constructor-tail-bodies.v1":
            raise CoverageError("unsupported SPU constructor-tail body report")
        tail_inputs = spu_constructor_tail_bodies.get("inputs", {})
        if (tail_inputs.get("registry_sha256") != spu_pointer_tables.get("inputs", {}).get("registry_sha256")
                or tail_inputs.get("range_manifest_sha256") != spu_pointer_tables.get("inputs", {}).get("range_manifest_sha256")
                or tail_inputs.get("pointer_tables_sha256") != inputs.get("spu_function_pointer_tables")
                or tail_inputs.get("pointer_bodies_sha256") != inputs.get("spu_function_pointer_bodies")):
            raise CoverageError("SPU constructor-tail report is stale or joined to different source evidence")
        tail_rows = spu_constructor_tail_bodies.get("images")
        pointer_rows = spu_pointer_tables.get("images")
        if not isinstance(tail_rows, list) or not isinstance(pointer_rows, list):
            raise CoverageError("SPU constructor-tail image rows are malformed")
        tail_by_fp = {row.get("fingerprint"): row for row in tail_rows if isinstance(row, dict)}
        pointer_by_fp = {row.get("fingerprint"): row for row in pointer_rows if isinstance(row, dict)}
        if len(tail_by_fp) != len(tail_rows) or tail_by_fp.keys() != pointer_by_fp.keys():
            raise CoverageError("SPU constructor-tail fingerprints differ from pointer-table ELF set")
        totals = {"constructor_tail_targets": 0, "exact_entry_functions_recovered": 0,
                  "candidate_functions_passing_boundary_checks": 0,
                  "candidate_body_bytes_passing_boundary_checks": 0}
        candidate_ranges_by_fp: dict[str, list[tuple[int, int]]] = {}
        pointer_body_by_fp = {row.get("fingerprint"): row for row in spu_pointer_bodies.get("images", [])
                              if isinstance(row, dict)}
        for fingerprint, row in tail_by_fp.items():
            if row.get("image_sha256") != pointer_by_fp[fingerprint].get("image_sha256"):
                raise CoverageError(f"SPU constructor-tail image hash mismatch for {fingerprint}")
            functions = row.get("functions")
            if not isinstance(functions, list) or row.get("exact_entry_functions_recovered") != len(functions):
                raise CoverageError(f"SPU constructor-tail function count mismatch for {fingerprint}")
            if not isinstance(row.get("tail_branch_target_count"), int) or row["tail_branch_target_count"] < 0:
                raise CoverageError(f"invalid SPU constructor-tail root count for {fingerprint}")
            totals["constructor_tail_targets"] += row["tail_branch_target_count"]
            totals["exact_entry_functions_recovered"] += len(functions)
            checked_count = checked_bytes = 0
            candidate_ranges_by_fp[fingerprint] = []
            for function in functions:
                if function.get("candidate_body_boundary_checks_pass"):
                    if not function.get("source_table_entries") or function.get("candidate_body_overlaps_other_recovered_target"):
                        raise CoverageError(f"SPU tail body lacks source/overlap checks for {fingerprint}")
                    size = function.get("candidate_body_validated_bytes")
                    if not isinstance(size, int) or size <= 0:
                        raise CoverageError(f"invalid SPU tail body size for {fingerprint}")
                    checked_count += 1
                    checked_bytes += size
                    ranges = function.get("ranges")
                    if not isinstance(ranges, list) or sum(hi - lo for lo, hi in ranges) != size:
                        raise CoverageError(f"SPU tail body ranges disagree with byte count for {fingerprint}")
                    candidate_ranges_by_fp[fingerprint].extend((lo, hi) for lo, hi in ranges)
            if (row.get("candidate_functions_passing_boundary_checks") != checked_count
                    or row.get("candidate_body_bytes_passing_boundary_checks") != checked_bytes):
                raise CoverageError(f"SPU constructor-tail aggregate mismatch for {fingerprint}")
            totals["candidate_functions_passing_boundary_checks"] += checked_count
            totals["candidate_body_bytes_passing_boundary_checks"] += checked_bytes
            pointer_image = pointer_body_by_fp.get(fingerprint, {})
            for function in pointer_image.get("functions", []):
                if function.get("candidate_body_boundary_checks_pass"):
                    size = function.get("candidate_body_validated_bytes")
                    ranges = function.get("ranges")
                    if (not isinstance(size, int) or not isinstance(ranges, list)
                            or sum(hi - lo for lo, hi in ranges) != size):
                        raise CoverageError(f"SPU pointer body ranges disagree with byte count for {fingerprint}")
                    candidate_ranges_by_fp[fingerprint].extend((lo, hi) for lo, hi in ranges)
        declared = spu_constructor_tail_bodies.get("summary", {})
        if any(declared.get(key) != value for key, value in totals.items()):
            raise CoverageError("SPU constructor-tail summary does not match image rows")
        union_bytes = 0
        cross_report_overlap_bytes = 0
        for fingerprint, intervals in candidate_ranges_by_fp.items():
            table_functions = pointer_body_by_fp[fingerprint].get("functions", [])
            table_ranges = [interval for function in table_functions
                            if function.get("candidate_body_boundary_checks_pass")
                            for interval in function.get("ranges", [])]
            tail_ranges = [interval for function in tail_by_fp[fingerprint].get("functions", [])
                           if function.get("candidate_body_boundary_checks_pass")
                           for interval in function.get("ranges", [])]
            cross_report_overlap_bytes += sum(max(0, min(hi, rhi) - max(lo, rlo))
                                              for lo, hi in table_ranges for rlo, rhi in tail_ranges)
            merged = []
            for lo, hi in sorted(intervals):
                if merged and lo <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
                else:
                    merged.append((lo, hi))
            union_bytes += sum(hi - lo for lo, hi in merged)
        spu_tail_body_summary = {"elf_images": len(tail_rows), **totals,
                                 "union_candidate_body_bytes_across_pointer_and_tail_audits": union_bytes,
                                 "cross_report_overlap_bytes": cross_report_overlap_bytes,
                                 "interpretation": "Supplementary tail-target bodies only; excluded from canonical SPU body coverage."}

    spu_pointer_thunk_summary = None
    if spu_pointer_thunks is not None:
        if spu_pointer_tables is None or spu_pointer_bodies is None:
            raise CoverageError("SPU pointer-thunk evidence requires pointer-table and pointer-body reports")
        if spu_pointer_thunks.get("schema") != "lbpk.spu-pointer-thunk-bodies.v1":
            raise CoverageError("unsupported SPU pointer-thunk report")
        thunk_inputs = spu_pointer_thunks.get("inputs", {})
        if (thunk_inputs.get("registry_sha256") != spu_pointer_tables.get("inputs", {}).get("registry_sha256")
                or thunk_inputs.get("pointer_tables_sha256") != inputs.get("spu_function_pointer_tables")
                or thunk_inputs.get("pointer_bodies_sha256") != inputs.get("spu_function_pointer_bodies")
                or thunk_inputs.get("validator_sha256") != inputs.get("spu_pointer_thunks_validator")):
            raise CoverageError("SPU pointer-thunk report is stale or joined to different source evidence")
        thunk_rows = spu_pointer_thunks.get("images")
        pointer_rows = spu_pointer_tables.get("images")
        if not isinstance(thunk_rows, list) or not isinstance(pointer_rows, list):
            raise CoverageError("SPU pointer-thunk image rows are malformed")
        thunk_by_fp = {row.get("fingerprint"): row for row in thunk_rows if isinstance(row, dict)}
        pointer_by_fp = {row.get("fingerprint"): row for row in pointer_rows if isinstance(row, dict)}
        if (len(thunk_by_fp) != len(thunk_rows) or thunk_by_fp.keys() != pointer_by_fp.keys()
                or len(thunk_by_fp) != len(thunk_rows)):
            raise CoverageError("SPU pointer-thunk images differ from pointer-table ELF set")
        thunk_count = thunk_bytes = 0
        for fingerprint, row in thunk_by_fp.items():
            if row.get("image_sha256") != pointer_by_fp[fingerprint].get("image_sha256"):
                raise CoverageError(f"SPU pointer-thunk image hash mismatch for {fingerprint}")
            bodies = row.get("bodies")
            if not isinstance(bodies, list) or row.get("verified_thunk_count") != len(bodies):
                raise CoverageError(f"SPU pointer-thunk function count mismatch for {fingerprint}")
            table_targets = {int(candidate["target_address"])
                             for candidate in pointer_by_fp[fingerprint].get("candidates", [])}
            previous_end = -1
            image_bytes = 0
            for body in sorted(bodies, key=lambda x: x.get("range", [0])[0]):
                interval = body.get("range")
                size = body.get("bytes")
                if (not isinstance(interval, list) or len(interval) != 2
                        or not all(isinstance(value, int) for value in interval)
                        or interval[1] <= interval[0] or interval[0] < previous_end
                        or body.get("entry") != interval[0] or body["entry"] not in table_targets
                        or not isinstance(size, int) or size != interval[1] - interval[0]
                        or body.get("terminal_form") not in ("direct_tail_branch", "return_bi_r0")):
                    raise CoverageError(f"invalid or overlapping validated SPU thunk body for {fingerprint}")
                previous_end = interval[1]
                image_bytes += size
            if row.get("verified_thunk_bytes") != image_bytes:
                raise CoverageError(f"SPU pointer-thunk byte total mismatch for {fingerprint}")
            thunk_count += len(bodies)
            thunk_bytes += image_bytes
        declared = spu_pointer_thunks.get("summary", {})
        if (declared.get("verified_thunk_function_bodies") != thunk_count
                or declared.get("verified_thunk_body_bytes") != thunk_bytes):
            raise CoverageError("SPU pointer-thunk summary does not match image rows")
        canonical_elf_bytes = (spu_byte_coverage or {}).get("elf", {}).get("ghidra_function_body_union_bytes")
        scanned_elf_bytes = (spu_byte_coverage or {}).get("elf", {}).get("scanned_bytes")
        if (not isinstance(canonical_elf_bytes, int) or not isinstance(scanned_elf_bytes, int)
                or canonical_elf_bytes + thunk_bytes > scanned_elf_bytes):
            raise CoverageError("SPU pointer-thunk body union exceeds scanned ELF executable bytes")
        spu_pointer_thunk_summary = {
            "verified_constructor_table_thunk_bodies": thunk_count,
            "verified_constructor_table_thunk_bytes": thunk_bytes,
            "saved_body_union_plus_verified_thunks_bytes": canonical_elf_bytes + thunk_bytes,
            "saved_body_union_plus_verified_thunks_percent_of_scanned_elf_bytes": round(
                100 * (canonical_elf_bytes + thunk_bytes) / scanned_elf_bytes, 6),
            "interpretation": "Exact table-rooted, locally decoded single-block thunks only; supplementary to canonical general function-body coverage.",
        }

    ppu_gap_summary = None
    if ppu_structural_gaps is not None:
        if ppu_structural_gaps.get("schema") != "lbpk.ppu-structural-gap-audit.v1":
            raise CoverageError("unsupported PPU structural-gap report")
        gap_inputs = ppu_structural_gaps.get("input_hashes", {})
        mapping_inputs = mapping.get("inputs", {})
        elf_sha = (mapping_inputs.get("elf") or mapping_inputs.get("source_elf") or {}).get("sha256")
        if (gap_inputs.get("ppu_inventory_sha256") != inputs.get("inventory")
                or gap_inputs.get("ghidra_functions_sha256") != inputs.get("ghidra")
                or gap_inputs.get("elf_sha256") != elf_sha):
            raise CoverageError("PPU structural-gap report is stale or joined to different source hashes")
        coverage = ppu_structural_gaps.get("coverage", {})
        words = ppu_structural_gaps.get("missing_start_entry_word_checks", {})
        if (coverage.get("inventory_function_starts") != total
                or coverage.get("ghidra_function_ranges") != ghidra_ranges
                or coverage.get("inventory_starts_without_ghidra_range") != total - ghidra_ranges
                or coverage.get("generated_definition_claims_in_inventory") != generated):
            raise CoverageError("PPU structural-gap counts disagree with central inventory")
        fields = ("executable_file_backed_mapped", "all_zero_words",
                  "capstone_decodable_nonzero_words", "nonzero_words_not_decoded",
                  "no_file_backed_executable_bytes", "unaligned_addresses")
        if any(not isinstance(words.get(field), int) or words[field] < 0 for field in fields):
            raise CoverageError("invalid PPU generated-start word counts")
        missing_starts = coverage["inventory_starts_without_ghidra_range"]
        if (words["executable_file_backed_mapped"] + words["no_file_backed_executable_bytes"] != missing_starts
                or words["all_zero_words"] + words["capstone_decodable_nonzero_words"]
                + words["nonzero_words_not_decoded"] != words["executable_file_backed_mapped"]):
            raise CoverageError("PPU generated-start word counts do not partition missing starts")
        listing_crosscheck = ppu_structural_gaps.get("ghidra_listing_crosscheck")
        listing_crosscheck_summary = None
        if listing_crosscheck is not None:
            if (gap_inputs.get("ghidra_listing_sha256") != inputs.get("ghidra_listing")
                    or listing_crosscheck.get("elf_sha256") != elf_sha
                    or listing_crosscheck.get("candidate_count") != missing_starts):
                raise CoverageError("PPU Ghidra-listing crosscheck is stale or joined to different source hashes")
            buckets = listing_crosscheck.get("evidence_buckets")
            if not isinstance(buckets, list):
                raise CoverageError("invalid PPU Ghidra-listing evidence buckets")
            bucket_total = 0
            bucket_counts: dict[str, int] = {}
            required_keys = {"instruction_membership", "function_body_membership",
                             "direct_call_target", "direct_branch_target", "entry_word_class", "count"}
            for bucket in buckets:
                if (not isinstance(bucket, dict) or set(bucket) != required_keys
                        or bucket["instruction_membership"] not in ("instruction", "not_instruction")
                        or bucket["function_body_membership"] not in ("inside_body", "outside_body")
                        or not isinstance(bucket["direct_call_target"], bool)
                        or not isinstance(bucket["direct_branch_target"], bool)
                        or bucket["entry_word_class"] not in ("zero", "capstone_decodable",
                                                                 "nonzero_undecoded", "unavailable")
                        or not isinstance(bucket["count"], int) or bucket["count"] <= 0):
                    raise CoverageError("malformed PPU Ghidra-listing evidence bucket")
                bucket_total += bucket["count"]
                key = (f"{bucket['entry_word_class']}_{bucket['instruction_membership']}_"
                       f"{bucket['function_body_membership']}_call{int(bucket['direct_call_target'])}_"
                       f"branch{int(bucket['direct_branch_target'])}")
                bucket_counts[key] = bucket["count"]
            if bucket_total != missing_starts:
                raise CoverageError("PPU Ghidra-listing evidence buckets do not partition missing starts")
            listing_crosscheck_summary = {
                "candidate_count": missing_starts,
                "evidence_bucket_count": len(buckets),
                "entry_word_class_and_listing_membership_counts": dict(sorted(bucket_counts.items())),
                "capstone_decodable_outside_body_without_listing_instruction_or_direct_target": sum(
                    b["count"] for b in buckets
                    if b["entry_word_class"] == "capstone_decodable"
                    and b["function_body_membership"] == "outside_body"
                    and b["instruction_membership"] == "not_instruction"
                    and not b["direct_call_target"] and not b["direct_branch_target"]),
                "interpretation": "Crosschecked against the saved Ghidra listing. These are entry candidates, not proven functions.",
            }
        generated_decode = ppu_structural_gaps.get("generated_start_unclassified_decode_crosscheck")
        generated_decode_summary = None
        if generated_decode is not None:
            if gap_inputs.get("project_ppu_decoder_sha256") != inputs.get("ppu_project_decoder"):
                raise CoverageError("generated-start cross-decoder report is stale or joined to a different project decoder")
            generated_fields = ("generated_definition_starts_in_ghidra_unclassified_bytes",
                                "starts_recognized_by_project_ppu_decoder", "starts_recognized_by_capstone",
                                "starts_recognized_by_both_decoders", "candidate_instruction_bytes")
            if any(not isinstance(generated_decode.get(field), int) or generated_decode[field] < 0
                   for field in generated_fields):
                raise CoverageError("invalid generated-start cross-decoder counts")
            if (generated_decode["candidate_instruction_bytes"]
                    != generated_decode["starts_recognized_by_both_decoders"] * 4
                    or generated_decode["starts_recognized_by_both_decoders"]
                    > min(generated_decode["starts_recognized_by_project_ppu_decoder"],
                          generated_decode["starts_recognized_by_capstone"])
                    or generated_decode["starts_recognized_by_project_ppu_decoder"]
                    > generated_decode["generated_definition_starts_in_ghidra_unclassified_bytes"]
                    or generated_decode["starts_recognized_by_capstone"]
                    > generated_decode["generated_definition_starts_in_ghidra_unclassified_bytes"]):
                raise CoverageError("generated-start cross-decoder counts are inconsistent")
            generated_decode_summary = {
                "generated_definition_starts_in_ghidra_unclassified_bytes": generated_decode[
                    "generated_definition_starts_in_ghidra_unclassified_bytes"],
                "starts_recognized_by_both_decoders": generated_decode["starts_recognized_by_both_decoders"],
                "candidate_instruction_bytes": generated_decode["candidate_instruction_bytes"],
                "interpretation": "One-word code-entry evidence only; separate from confirmed Ghidra instruction bytes and function-body coverage.",
            }
            rizin = generated_decode.get("rizin_crosscheck")
            if rizin is not None:
                required = ("candidate_count", "rows_decoded", "elf_byte_matches",
                            "recognized_decodes", "validated_bytes")
                if (not isinstance(rizin, dict)
                        or any(not isinstance(rizin.get(key), int) or rizin[key] < 0 for key in required)
                        or not isinstance(rizin.get("version"), str)
                        or not isinstance(rizin.get("executable_sha256"), str)):
                    raise CoverageError("malformed Rizin PPU entry-word crosscheck")
                if (rizin["candidate_count"] != generated_decode["starts_recognized_by_both_decoders"]
                        or rizin["rows_decoded"] > rizin["candidate_count"]
                        or rizin["elf_byte_matches"] > rizin["rows_decoded"]
                        or rizin["recognized_decodes"] > rizin["rows_decoded"]
                        or rizin["validated_bytes"] != (4 * rizin["recognized_decodes"]
                                                         if rizin["rows_decoded"]
                                                         == rizin["elf_byte_matches"]
                                                         == rizin["recognized_decodes"] else 0)):
                    raise CoverageError("Rizin PPU entry-word counts are inconsistent")
                generated_decode_summary["rizin_crosscheck"] = {
                    "version": rizin["version"],
                    "candidate_words": rizin["candidate_count"],
                    "rows_decoded": rizin["rows_decoded"],
                    "elf_byte_matches": rizin["elf_byte_matches"],
                    "recognized_decodes": rizin["recognized_decodes"],
                    "verified_entry_word_bytes": rizin["validated_bytes"],
                    "executable_sha256": rizin["executable_sha256"],
                    "interpretation": "Three-decoder entry-word evidence; not function-boundary proof.",
                }
                verified_entry_bytes = rizin["validated_bytes"]
                if verified_entry_bytes > unclassified_bytes:
                    raise CoverageError("verified generated PPU entry words exceed Ghidra-unclassified bytes")
                generated_decode_summary["code_byte_coverage_with_verified_entry_words"] = {
                    "ghidra_instruction_bytes": instruction_bytes,
                    "rizin_verified_generated_entry_word_bytes": verified_entry_bytes,
                    "combined_instruction_evidence_bytes": instruction_bytes + verified_entry_bytes,
                    "combined_percent_of_ghidra_executable_blocks": round(
                        100 * (instruction_bytes + verified_entry_bytes) / listing_executable_bytes, 6)
                    if listing_executable_bytes else None,
                    "remaining_ghidra_unclassified_bytes_after_verified_words": unclassified_bytes - verified_entry_bytes,
                    "interpretation": "Adds only disjoint four-byte generated-entry words verified by project decoder, Capstone, Rizin, and ELF bytes; function boundaries remain unchanged.",
                }
        ppu_gap_summary = {"generated_starts_without_ghidra_ranges": coverage["inventory_starts_without_ghidra_range"],
                           **{field: words[field] for field in fields},
                           "capstone_decodable_percent_of_missing_start_words": round(
                               100 * words["capstone_decodable_nonzero_words"] /
                               coverage["inventory_starts_without_ghidra_range"], 6)
                           if coverage["inventory_starts_without_ghidra_range"] else None,
                           "interpretation": "One-word entry checks only; a decoded word does not prove a function boundary or body."}
        if listing_crosscheck_summary is not None:
            ppu_gap_summary["ghidra_listing_crosscheck"] = listing_crosscheck_summary
        if generated_decode_summary is not None:
            ppu_gap_summary["generated_start_unclassified_decode_crosscheck"] = generated_decode_summary
    if ppu_generated_unclassified_cfg is not None:
        if ppu_gap_summary is None or ppu_structural_gaps is None:
            raise CoverageError("PPU generated-entry CFG requires the structural-gap crosscheck")
        if ppu_generated_unclassified_cfg.get("schema") != "lbpk.ppu-generated-unclassified-cfg.v1":
            raise CoverageError("unsupported PPU generated-entry CFG report")
        cfg_inputs = ppu_generated_unclassified_cfg.get("inputs", {})
        source_hashes = ppu_structural_gaps.get("input_hashes", {})
        if (cfg_inputs.get("elf_sha256") != source_hashes.get("elf_sha256")
                or cfg_inputs.get("inventory_sha256") != inputs.get("inventory")
                or cfg_inputs.get("ghidra_functions_sha256") != inputs.get("ghidra")
                or cfg_inputs.get("ghidra_listing_sha256") != inputs.get("ghidra_listing")
                or cfg_inputs.get("gap_report_sha256") != inputs.get("ppu_structural_gaps")
                or cfg_inputs.get("generated_source_set_sha256")
                != ppu_structural_gaps.get("generated_source_scan", {}).get("source_set_sha256")
                or cfg_inputs.get("project_decoder_sha256") != source_hashes.get("project_ppu_decoder_sha256")):
            raise CoverageError("PPU generated-entry CFG is stale or joined to different source evidence")
        cfg = ppu_generated_unclassified_cfg.get("summary", {})
        generated_decode = ppu_structural_gaps.get("generated_start_unclassified_decode_crosscheck", {})
        root_count = generated_decode.get("starts_recognized_by_both_decoders")
        all_three = cfg.get("all_three_decoder_addresses")
        candidate_addresses = cfg.get("candidate_addresses")
        rizin = cfg.get("rizin_crosscheck", {})
        if (not isinstance(all_three, list) or not isinstance(candidate_addresses, list)
                or len(set(all_three)) != len(all_three)
                or len(set(candidate_addresses)) != len(candidate_addresses)
                or cfg.get("roots") != root_count
                or not set(generated_decode.get("candidate_addresses", [])).issubset(
                    {f"0x{value:08X}" for value in all_three})
                or not set(all_three).issubset(
                    {int(value, 16) for value in candidate_addresses})
                or cfg.get("reachable_all_three_decoder_bytes") != len(all_three) * 4
                or cfg.get("reachable_project_decoded_bytes") != len(candidate_addresses) * 4
                or rizin.get("all_three_decoder_instructions") != len(all_three)
                or rizin.get("all_three_decoder_verified_bytes") != len(all_three) * 4):
            raise CoverageError("PPU generated-entry CFG counts or root containment are inconsistent")
        unclassified_rows = listing.get("ranges", {}).get("unclassified", [])
        unclassified_ranges = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                                     for row in unclassified_rows)
        if any(start >= end for start, end in unclassified_ranges) or any(
                previous_end > next_start
                for (_, previous_end), (next_start, _) in zip(unclassified_ranges, unclassified_ranges[1:])):
            raise CoverageError("Ghidra unclassified ranges overlap or are malformed")
        unclassified_starts = [lo for lo, _ in unclassified_ranges]
        for value in all_three:
            if not isinstance(value, int):
                raise CoverageError("invalid PPU CFG verified address")
            index = bisect_right(unclassified_starts, value) - 1
            if index < 0 or value + 4 > unclassified_ranges[index][1]:
                raise CoverageError("PPU CFG verified word is outside Ghidra-unclassified bytes")
        verified_cfg_bytes = cfg["reachable_all_three_decoder_bytes"]
        if verified_cfg_bytes > unclassified_bytes:
            raise CoverageError("PPU CFG verified bytes exceed Ghidra-unclassified bytes")
        entry_bytes = generated_decode.get("rizin_crosscheck", {}).get("validated_bytes", 0)
        if not set(int(value, 16) for value in generated_decode.get("candidate_addresses", [])).issubset(set(all_three)):
            raise CoverageError("PPU CFG omitted a Rizin-verified generated root")
        ppu_gap_summary["generated_entry_cfg_reachability"] = {
            "roots": root_count,
            "reachable_all_three_decoder_bytes": verified_cfg_bytes,
            "verified_generated_entry_word_bytes_already_in_cfg": entry_bytes,
            "instruction_evidence_bytes_including_reachable_cfg": instruction_bytes + verified_cfg_bytes,
            "percent_of_ghidra_executable_blocks_including_reachable_cfg": round(
                100 * (instruction_bytes + verified_cfg_bytes) / listing_executable_bytes, 6)
            if listing_executable_bytes else None,
            "remaining_ghidra_unclassified_bytes_after_cfg": unclassified_bytes - verified_cfg_bytes,
            "interpretation": "Multi-source direct-CFG reachability inside Ghidra-unclassified executable ranges; all counted words decode via project decoder, Capstone, Rizin, and match ELF bytes. No function boundaries are promoted.",
        }

    return {
        "schema": "lbpk.structural-coverage-summary.v1",
        "generator": "tools/summarize_structural_coverage.py",
        "inputs": dict(sorted(inputs.items())),
        "ppu": {
            "population": "all functions in saved recompilation inventory",
            "functions_total": total,
            "generated_functions": generated,
            "generated_coverage_ratio": ratio(generated, total),
            "ghidra_function_ranges": ghidra_ranges,
            "ghidra_range_coverage_ratio": ratio(ghidra_ranges, total),
            "ranges_present_in_both_generated_and_ghidra": overlap,
            "generated_only_functions": generated - overlap,
            "ghidra_only_ranges": ghidra_ranges - overlap,
            "range_category_counts": count_map(ppu.get("ppu_categories", {}), "PPU category counts"),
            "range_library_counts": count_map(ppu.get("ppu_libraries", {}), "PPU library counts"),
            "exact_ghidra_function_body_address_union_bytes": function_body_union,
            "ghidra_listing_executable_block_bytes": listing_executable_bytes,
            "elf_pf_x_file_backed_byte_denominator": elf_pf_x_bytes,
            "exact_function_body_union_count_as_percent_of_elf_pf_x_file_backed_bytes": round(
                function_body_union * 100 / elf_pf_x_bytes, 6) if elf_pf_x_bytes else None,
            "structural_byte_accounting": {
                "unit": "file-backed virtual bytes in ELF PT_LOAD PF_X segments",
                "total_bytes": elf_pf_x_bytes,
                "accounted_bytes": accounted_pf_x_bytes,
                "accounting_percent": round(100 * accounted_pf_x_bytes / elf_pf_x_bytes, 6) if elf_pf_x_bytes else None,
                "ghidra_instruction_bytes": instruction_bytes,
                "ghidra_defined_data_bytes": defined_data_bytes,
                "ghidra_unclassified_bytes": unclassified_bytes,
                "pt_load_pf_x_outside_ghidra_in_exec_sections_bytes": outside_exec_section_bytes,
                "pt_load_pf_x_outside_ghidra_in_allocated_nonexec_sections_bytes": outside_alloc_nonexec_bytes,
                "pt_load_pf_x_outside_ghidra_outside_allocated_sections_bytes": outside_unsectioned_bytes,
                "outside_ghidra_executable_memory_bytes": outside_ghidra_bytes,
                "instruction_bytes_percent_of_elf_pf_x": round(100 * instruction_bytes / elf_pf_x_bytes, 6) if elf_pf_x_bytes else None,
                "unclassified_or_unmapped_bytes": unclassified_bytes + outside_exec_section_bytes + outside_unsectioned_bytes,
                "interpretation": "100% means every executable file-backed byte is assigned to an evidence bucket; section flags do not prove semantic data/code content, and unclassified buckets are not claimed as understood code.",
            },
            "cross_disassembler_sample_functions": mapping.get("verified_evidence", {})
                .get("ppu_decode_crosscheck", {}).get("functions_with_capstone_radare2_rizin_and_elf_byte_concordance"),
            "function_start_provenance": {
                "unit": "unique function start address; not a whole-binary byte or semantic coverage percentage",
                "generated_candidate_denominator": generated,
                "partition_sum": partition_count,
                "partition_complete": partition_count == generated,
                "opd_confirmed_starts": len(opd_starts),
                "opd_confirmed_fraction_of_generated_candidates": ratio(len(opd_starts), generated),
                "ghidra_additional_starts_not_in_opd": len(ghidra_additional),
                "ghidra_additional_fraction_of_generated_candidates": ratio(len(ghidra_additional), generated),
                "generated_only_unconfirmed_candidates": len(generated_only),
                "generated_only_fraction_of_generated_candidates": ratio(len(generated_only), generated),
                "generated_only_hle_import_stubs_with_exact_elf_table_evidence": len(generated_only_hle_imports),
                "generated_only_other_unconfirmed_candidates": len(generated_only) - len(generated_only_hle_imports),
                "hle_import_starts_missing_exact_ghidra_boundary": import_count - exact_ghidra_imports,
                "ghidra_only_anomaly_count_excluded": len(ghidra_only),
                "ghidra_only_anomaly_addresses_private": [f"0x{x:08X}" for x in sorted(ghidra_only)],
                "opd_unique_start_count": len(opd_starts),
            },
            "generated_only_candidate_triage": candidate_triage_summary,
            "generated_only_start_entry_word_checks": ppu_gap_summary,
            "orphan_instruction_flow": orphan_flow_summary,
            "cell_vmx_reachability_candidates": cell_vmx_summary,
        },
        "hle_imports": {
            "population": "ELF import stubs, separate from game-owned PPU functions",
            "modules": hle_summary.get("import_library_count"),
            "stubs": hle_summary.get("import_function_count"),
            "exact_stub_addresses": import_count,
            "generated_inventory_entries": generated_imports,
            "generated_inventory_coverage_ratio": ratio(generated_imports, import_count),
            "exact_ghidra_start_count": exact_ghidra_imports,
            "exact_ghidra_start_ratio": ratio(exact_ghidra_imports, import_count),
            "unique_elf_module_owner_ratio": hle_summary.get("owner_assignment_coverage"),
            "native_source_file_match_ratio": hle_summary.get("native_source_file_coverage"),
            "native_source_abstentions": hle_summary.get("native_source_abstention_count"),
            "module_rows": module_rows,
        },
        "spu": {
            "population": "registered SPU images, not functions",
            "images": len(spu_images),
            "image_kinds": dict(sorted(kinds.items())),
            "hash_verified_images": hash_verified,
            "semantically_classified_images": spu_summary.get("semantically_classified", 0),
            "structural_byte_coverage": spu_byte_coverage,
            "cfg_reachability": spu_cfg_summary,
            "function_pointer_body_candidates": spu_pointer_body_summary,
            "constructor_tail_body_candidates": spu_tail_body_summary,
            "verified_constructor_table_thunks": spu_pointer_thunk_summary,
        },
        "interpretation_limits": [
            "Generated PPU function count measures code emission, not successful semantic decompilation.",
            "Ghidra body coverage uses the exported address-set union; function-start counts are separate and do not imply semantic understanding.",
            "HLE import stubs are a separate ELF population and must not be added to game-function coverage.",
            "SPU image counts are artifacts, not function counts; hash identity does not establish purpose.",
            "Unassigned PPU ranges remain unclassified; this report does not infer extra functions from gaps.",
            "CFG-reachable bytes after Cell-only VMX decode gaps are reported as candidates and excluded from confirmed byte coverage.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=ROOT / "build/analysis/code_inventory.json")
    parser.add_argument("--ghidra", type=Path, default=ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--hle", type=Path, default=ROOT / "build/analysis/hle_module_boundaries.json")
    parser.add_argument("--spu", type=Path, default=ROOT / "build/analysis/spu_inventory.json")
    parser.add_argument("--mapping", type=Path, default=ROOT / "build/analysis/mapping_metric_audit.json")
    parser.add_argument("--ghidra-listing", type=Path,
                        default=ROOT / "build/private/ghidra_listing_coverage.json",
                        help="exact function-body address-set union exported from saved Ghidra listing")
    parser.add_argument("--opd", type=Path, default=ROOT / "out/EBOOT.functions.json",
                        help="saved OPD function map; provides confirmed function starts")
    parser.add_argument("--ppu-triage", type=Path,
                        default=ROOT / "build/private/ppu_generated_start_triage.json",
                        help="private evidence buckets for generated-only PPU start candidates")
    parser.add_argument("--spu-body-decode", type=Path,
                        default=ROOT / "build/private/spu_body_decode_correlation.json",
                        help="private exact Ghidra body versus SPU decode report")
    parser.add_argument("--spu-cfg-reachability", type=Path,
                        default=ROOT / "build/private/spu_entry_cfg_coverage.json",
                        help="private SPU CFG traversal report (entry roots by default; --all-function-roots for the expanded audit)")
    parser.add_argument("--spu-function-pointer-tables", type=Path,
                        help="optional hash-verified SPU ELF constructor/destructor pointer-table audit")
    parser.add_argument("--spu-function-pointer-bodies", type=Path,
                        help="optional isolated Ghidra candidate-body recovery report")
    parser.add_argument("--spu-constructor-tail-bodies", type=Path,
                        help="optional isolated Ghidra audit of direct tail targets from validated constructor roots")
    parser.add_argument("--spu-pointer-thunks", type=Path,
                        help="optional independently decoded simple-thunk subset of exact SPU constructor-table roots")
    parser.add_argument("--ppu-orphan-flows", type=Path,
                        default=ROOT / "build/private/ppu_orphan_flow_sources.json",
                        help="private source ownership summary for flows into orphan instructions")
    parser.add_argument("--ppu-cell-vmx-reachability", type=Path,
                        default=ROOT / "build/private/ppu_cell_vmx_reachability.json",
                        help="private candidate CFG report for Cell-only VMX decode gaps")
    parser.add_argument("--ppu-structural-gaps", type=Path,
                        help="optional byte/hash-pinned first-word audit for generated starts absent from saved Ghidra ranges")
    parser.add_argument("--ppu-generated-unclassified-cfg", type=Path,
                        help="optional hash-joined multi-source CFG audit of generated roots inside Ghidra-unclassified PPU ranges")
    parser.add_argument("--output", type=Path, default=ROOT / "build/analysis/module_coverage_summary.json")
    args = parser.parse_args()
    root = ROOT.resolve()
    output = args.output.resolve()
    if not output.is_relative_to(root / "build"):
        parser.error("report must be written under ROOT/build/ (ignored local outputs)")
    paths = {"inventory": args.inventory.resolve(), "ghidra": args.ghidra.resolve(),
             "hle": args.hle.resolve(), "spu": args.spu.resolve(), "mapping": args.mapping.resolve(),
             "ghidra_listing": args.ghidra_listing.resolve(), "opd": args.opd.resolve(),
             "ppu_triage": args.ppu_triage.resolve(),
             "spu_body_decode": args.spu_body_decode.resolve(),
             "spu_cfg_reachability": args.spu_cfg_reachability.resolve(),
             "ppu_orphan_flows": args.ppu_orphan_flows.resolve(),
             "ppu_cell_vmx_reachability": args.ppu_cell_vmx_reachability.resolve()}
    if args.spu_function_pointer_tables is not None:
        paths["spu_function_pointer_tables"] = args.spu_function_pointer_tables.resolve()
    if args.spu_function_pointer_bodies is not None:
        paths["spu_function_pointer_bodies"] = args.spu_function_pointer_bodies.resolve()
    if args.spu_constructor_tail_bodies is not None:
        paths["spu_constructor_tail_bodies"] = args.spu_constructor_tail_bodies.resolve()
    if args.spu_pointer_thunks is not None:
        paths["spu_pointer_thunks"] = args.spu_pointer_thunks.resolve()
        paths["spu_pointer_thunks_validator"] = (ROOT / "tools/audit_spu_pointer_thunks.py").resolve()
    if args.ppu_structural_gaps is not None:
        paths["ppu_structural_gaps"] = args.ppu_structural_gaps.resolve()
        paths["ppu_project_decoder"] = (ROOT / "ps3recomp/tools/ppu_disasm.py").resolve()
    if args.ppu_generated_unclassified_cfg is not None:
        paths["ppu_generated_unclassified_cfg"] = args.ppu_generated_unclassified_cfg.resolve()
    try:
        report = summarize(*(load_json(paths[key]) for key in ("inventory", "ghidra", "hle", "spu", "mapping")),
                           load_json(paths["ghidra_listing"]), load_json_value(paths["opd"]),
                           {key: sha256(path) for key, path in paths.items()},
                           load_json(paths["ppu_triage"]), load_json(paths["spu_body_decode"]),
                           load_json(paths["ppu_orphan_flows"]),
                           load_json(paths["ppu_cell_vmx_reachability"]),
                           load_json(paths["spu_cfg_reachability"]),
                           load_json(paths["spu_function_pointer_tables"]) if "spu_function_pointer_tables" in paths else None,
                           load_json(paths["spu_function_pointer_bodies"]) if "spu_function_pointer_bodies" in paths else None,
                           load_json(paths["spu_constructor_tail_bodies"]) if "spu_constructor_tail_bodies" in paths else None,
                           load_json(paths["ppu_structural_gaps"]) if "ppu_structural_gaps" in paths else None,
                           load_json(paths["spu_pointer_thunks"]) if "spu_pointer_thunks" in paths else None,
                           load_json(paths["ppu_generated_unclassified_cfg"])
                           if "ppu_generated_unclassified_cfg" in paths else None)
    except CoverageError as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "ppu_ghidra_ranges": report["ppu"]["ghidra_function_ranges"],
        "ppu_total": report["ppu"]["functions_total"],
        "hle_imports": report["hle_imports"]["stubs"],
        "spu_images": report["spu"]["images"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
