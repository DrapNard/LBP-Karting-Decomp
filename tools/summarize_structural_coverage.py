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
import re
import shutil
from bisect import bisect_right
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]


class CoverageError(ValueError):
    pass


def intervals_overlap(left: tuple[int, int], right: tuple[int, int]) -> bool:
    return max(left[0], right[0]) < min(left[1], right[1])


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


def summarize_spu_candidate_cfg_closure(
    report: dict[str, Any], inputs: dict[str, str], byte_coverage: dict[str, Any] | None,
    pointer_tables: dict[str, Any] | None, pointer_bodies: dict[str, Any] | None,
    constructor_tails: dict[str, Any] | None, all_roots_cfg: dict[str, Any] | None,
    code_initialized_calls: dict[str, Any] | None = None,
    code_initialized_bodies: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if report.get("schema") != "lbpk.spu-candidate-body-cfg-closure.v1":
        raise CoverageError("unsupported SPU candidate CFG-closure report")
    if byte_coverage is None or any(x is None for x in
                                    (pointer_tables, pointer_bodies, constructor_tails, all_roots_cfg)):
        raise CoverageError("SPU candidate CFG closure requires byte coverage, boundary reports, and all-roots CFG evidence")
    report_inputs = report.get("inputs", {})
    expected_hashes = {
        "pointer_tables_sha256": inputs.get("spu_function_pointer_tables"),
        "pointer_bodies_sha256": inputs.get("spu_function_pointer_bodies"),
        "constructor_tails_sha256": inputs.get("spu_constructor_tail_bodies"),
        "lifter_sha256": inputs.get("spu_candidate_cfg_closure_lifter"),
        "ghidra_recovery_script_sha256": inputs.get("spu_candidate_cfg_closure_ghidra_script"),
        "validator_sha256": inputs.get("spu_candidate_cfg_closure_validator"),
        "decoder_sha256": inputs.get("spu_candidate_cfg_closure_decoder"),
        "all_roots_cfg_sha256": inputs.get("spu_all_roots_cfg"),
    }
    if any(value is None or report_inputs.get(key) != value for key, value in expected_hashes.items()):
        raise CoverageError("SPU candidate CFG-closure report is stale or joined to different source evidence")
    if (code_initialized_calls is None) != (code_initialized_bodies is None):
        raise CoverageError("code-initialized SPU summary requires both target and body reports")
    code_roots: dict[str, dict[int, list[int]]] = {}
    code_call_roots: dict[str, dict[int, list[int]]] = {}
    if code_initialized_calls is not None:
        call_hash = inputs.get("spu_code_initialized_calls")
        body_hash = inputs.get("spu_code_initialized_bodies")
        if (call_hash is None or body_hash is None
                or report_inputs.get("code_initialized_calls_sha256") != call_hash
                or report_inputs.get("code_initialized_bodies_sha256") != body_hash
                or code_initialized_calls.get("schema") != "lbpk.spu-code-initialized-indirect-calls.v1"
                or code_initialized_bodies.get("schema") != "lbpk.spu-function-pointer-bodies-with-code-initialized.v1"):
            raise CoverageError("SPU code-initialized target/body evidence is missing, stale, or incompatible")
        body_inputs = code_initialized_bodies.get("inputs", {})
        table_hash = inputs.get("spu_function_pointer_tables")
        registry_hash = pointer_tables.get("inputs", {}).get("registry_sha256")
        range_hash = pointer_tables.get("inputs", {}).get("range_manifest_sha256")
        if (body_inputs.get("code_initialized_calls_sha256") != call_hash
                or body_inputs.get("pointer_tables_sha256") != table_hash
                or body_inputs.get("registry_sha256") != registry_hash
                or body_inputs.get("range_manifest_sha256") != range_hash
                or code_initialized_calls.get("inputs", {}).get("registry_sha256") != registry_hash):
            raise CoverageError("SPU code-initialized reports do not join to the pointer/range evidence")
        call_rows = {str(row.get("fingerprint", "")).upper(): row
                     for row in code_initialized_calls.get("images", []) if isinstance(row, dict)}
        body_rows = {str(row.get("fingerprint", "")).upper(): row
                     for row in code_initialized_bodies.get("images", []) if isinstance(row, dict)}
        expected_fps = {str(row.get("fingerprint", "")).upper()
                        for row in pointer_tables.get("images", []) if isinstance(row, dict)}
        if (set(call_rows) != expected_fps or set(body_rows) != expected_fps
                or len(call_rows) != len(code_initialized_calls.get("images", []))
                or len(body_rows) != len(code_initialized_bodies.get("images", []))):
            raise CoverageError("SPU code-initialized reports do not cover the same ELF population")
        pointer_rows = {str(row.get("fingerprint", "")).upper(): row
                        for row in pointer_tables.get("images", []) if isinstance(row, dict)}
        for fp in sorted(expected_fps):
            if (call_rows[fp].get("image_sha256") != pointer_rows[fp].get("image_sha256")
                    or body_rows[fp].get("image_sha256") != pointer_rows[fp].get("image_sha256")):
                raise CoverageError(f"SPU code-initialized image hash mismatch for {fp}")
            candidates = call_rows[fp].get("candidates", [])
            roots: dict[int, list[int]] = {}
            for candidate in candidates:
                if not isinstance(candidate, dict) or not isinstance(candidate.get("target_address"), int):
                    raise CoverageError("SPU code-initialized target row is malformed")
                target = candidate["target_address"]
                consumers = candidate.get("consumers")
                if (target in roots or not isinstance(consumers, list)
                        or not consumers or any(not isinstance(c, dict)
                            or not isinstance(c.get("call_address"), int) for c in consumers)):
                    raise CoverageError("SPU code-initialized target/consumer evidence is malformed")
                roots[target] = sorted(c["call_address"] for c in consumers)
            code_call_roots[fp] = roots
            body_functions = {int(row["entry"]): row for row in body_rows[fp].get("functions", [])
                              if isinstance(row, dict) and isinstance(row.get("entry"), int)
                              and row.get("code_initialized_indirect_call_root") is True}
            if set(body_functions) != set(roots):
                raise CoverageError(f"SPU code-initialized body roots mismatch for {fp}")
            for entry, function in body_functions.items():
                if (function.get("code_initialized_indirect_call_consumers") != roots[entry]
                        or function.get("candidate_body_boundary_checks_pass") is not True
                        or function.get("code_initialized_indirect_call_cfg", {}).get("closed") is not True):
                    continue
                code_roots.setdefault(fp, {})[entry] = roots[entry]
    registry_hashes = [x.get("inputs", {}).get("registry_sha256")
                       for x in (pointer_tables, pointer_bodies, constructor_tails)]
    range_hashes = [x.get("inputs", {}).get("range_manifest_sha256")
                    for x in (pointer_tables, pointer_bodies, constructor_tails)]
    if (report_inputs.get("registry_sha256") != registry_hashes[0]
            or len(set(registry_hashes)) != 1
            or report.get("saved_ghidra_range_manifest_sha256") != range_hashes[0]
            or len(set(range_hashes)) != 1):
        raise CoverageError("SPU candidate CFG-closure registry/range identity does not match boundary reports")
    if (all_roots_cfg.get("schema") != "lbpk.spu-entry-cfg-coverage.v1"
            or report_inputs.get("all_roots_cfg_sha256") != inputs.get("spu_all_roots_cfg")
            or all_roots_cfg.get("inputs", {}).get("registry_sha256") != registry_hashes[0]
            or all_roots_cfg.get("inputs", {}).get("range_manifest_sha256") != range_hashes[0]
            or all_roots_cfg.get("inputs", {}).get("function_pointer_tables_report_sha256")
            != inputs.get("spu_function_pointer_tables")):
        raise CoverageError("all-roots CFG evidence is stale or joined to different source evidence")
    if (code_initialized_calls is not None
            and all_roots_cfg.get("inputs", {}).get("code_initialized_indirect_calls_report_sha256")
            != inputs.get("spu_code_initialized_calls")):
        raise CoverageError("all-roots CFG evidence does not include hash-verified code-initialized roots")

    rows = report.get("candidates")
    partial_rows = report.get("partial_subbodies")
    branch_rows = report.get("branch_target_fragments")
    code_entry_fragment_rows = report.get("code_initialized_entry_fragments", [])
    summary = report.get("summary", {})
    if (not isinstance(rows, list) or not isinstance(partial_rows, list)
            or not isinstance(branch_rows, list) or not isinstance(code_entry_fragment_rows, list)):
        raise CoverageError("SPU candidate CFG-closure rows are malformed")
    count_fields = ("elf_images", "boundary_checked_candidates", "boundary_checked_candidate_bytes",
                    "cfg_closed_candidates", "cfg_closed_candidate_bytes", "cfg_recovered_entry_subbodies",
                    "cfg_recovered_entry_subbody_bytes",
                    "cfg_recovered_branch_target_fragments", "cfg_recovered_branch_target_fragment_bytes",
                    "cfg_recovered_code_initialized_entry_fragments",
                    "cfg_recovered_code_initialized_entry_fragment_bytes",
                    "saved_ghidra_function_body_union_bytes", "scanned_executable_bytes",
                    "saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes",
                    "supplementary_instruction_byte_union_with_code_initialized_entry_fragments",
                    "rejected_candidates",
                    "function_boundaries_promoted")
    if any(not isinstance(summary.get(key), int) or summary[key] < 0 for key in count_fields):
        raise CoverageError("SPU candidate CFG-closure summary has invalid counts")
    if (summary["boundary_checked_candidates"] != len(rows)
            or summary["cfg_closed_candidates"] > len(rows)
            or summary["rejected_candidates"] != len(rows) - summary["cfg_closed_candidates"]
            or summary["cfg_recovered_entry_subbodies"] != len(partial_rows)
            or summary["cfg_recovered_branch_target_fragments"] != len(branch_rows)
            or summary["cfg_recovered_code_initialized_entry_fragments"] != len(code_entry_fragment_rows)
            or summary["function_boundaries_promoted"] != 0):
        raise CoverageError("SPU candidate CFG-closure candidate counts do not reconcile")

    eligible_bytes = closed_bytes = closed_count = 0
    identities: set[tuple[str, int, str]] = set()
    closed_ranges: dict[str, list[tuple[int, int]]] = {}
    source_counts = {"function_pointer_table": {"eligible": 0, "closed": 0, "closed_bytes": 0},
                     "constructor_tail": {"eligible": 0, "closed": 0, "closed_bytes": 0}}
    code_initialized_target_count = sum(len(row.get("candidates", []))
                                        for row in code_initialized_calls.get("images", [])) \
        if code_initialized_calls is not None else 0
    code_initialized_validated_count = sum(len(roots) for roots in code_roots.values())
    if (code_initialized_calls is not None
            or "code_initialized_indirect_call" in summary.get("by_candidate_source", {})):
        source_counts["code_initialized_indirect_call"] = {
            "eligible": 0, "closed": 0, "closed_bytes": 0}
    rejection_reasons: dict[str, int] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU candidate CFG-closure row is malformed")
        fp, entry, source = row.get("fingerprint"), row.get("entry"), row.get("source")
        allowed_sources = {"function_pointer_table", "constructor_tail"}
        if code_initialized_calls is not None:
            allowed_sources.add("code_initialized_indirect_call")
        if (not isinstance(fp, str) or not isinstance(entry, int)
                or source not in allowed_sources
                or (fp, entry, source) in identities):
            raise CoverageError("SPU candidate CFG-closure identity is invalid or duplicated")
        identities.add((fp, entry, source))
        source_counts[source]["eligible"] += 1
        ranges, cfg = row.get("ranges"), row.get("cfg_closure")
        instruction_count = row.get("instruction_count")
        if not isinstance(ranges, list) or not ranges or not isinstance(cfg, dict):
            raise CoverageError("SPU candidate CFG-closure ranges/status are missing")
        if not isinstance(instruction_count, int) or instruction_count < 0:
            raise CoverageError("SPU candidate CFG-closure instruction count is invalid")
        size = 0
        previous_end = -1
        for interval in ranges:
            if (not isinstance(interval, list) or len(interval) != 2
                    or not all(isinstance(value, int) for value in interval)
                    or interval[0] % 4 or interval[1] % 4 or interval[1] <= interval[0]
                    or interval[0] < previous_end):
                raise CoverageError("SPU candidate CFG-closure range is malformed or overlapping")
            previous_end = interval[1]
            size += interval[1] - interval[0]
        if row.get("bytes") != size or instruction_count * 4 != size:
            raise CoverageError("SPU candidate CFG-closure byte and instruction counts disagree")
        eligible_bytes += size
        if cfg.get("closed") is True:
            if (cfg.get("reachable_instructions") != row.get("instruction_count")
                    or not isinstance(cfg.get("exit_count"), int) or cfg["exit_count"] < 1):
                raise CoverageError("CFG-closed SPU candidate lacks full reachability or a proven exit")
            closed_count += 1
            closed_bytes += size
            source_counts[source]["closed"] += 1
            source_counts[source]["closed_bytes"] += size
            closed_ranges.setdefault(fp, []).extend((lo, hi) for lo, hi in ranges)
        elif cfg.get("closed") is not False or not isinstance(cfg.get("reason"), str):
            raise CoverageError("SPU candidate CFG-closure status is not explicit")
        else:
            reason = cfg["reason"]
            rejection_reasons[reason] = rejection_reasons.get(reason, 0) + 1
    for fp, ranges in closed_ranges.items():
        ordered = sorted(ranges)
        if any(left[1] > right[0] for left, right in zip(ordered, ordered[1:])):
            raise CoverageError(f"CFG-closed SPU candidates overlap in image {fp}")

    elf = byte_coverage.get("elf", {})
    saved = summary["saved_ghidra_function_body_union_bytes"]
    scanned = summary["scanned_executable_bytes"]
    partial_bytes = 0
    partial_identities: set[tuple[str, int, str]] = set()
    for row in partial_rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU partial CFG-recovered subbody row is malformed")
        fp, entry, source = row.get("fingerprint"), row.get("entry"), row.get("source")
        identity = (fp, entry, source)
        if (not isinstance(fp, str) or not isinstance(entry, int)
                or source != "function_pointer_table" or identity in partial_identities):
            raise CoverageError("SPU partial CFG-recovered subbody identity is invalid or duplicated")
        partial_identities.add(identity)
        ranges = row.get("ranges")
        instruction_count = row.get("instruction_count")
        row_bytes = row.get("bytes")
        if (not isinstance(ranges, list) or len(ranges) != 1
                or not isinstance(ranges[0], list) or len(ranges[0]) != 2
                or not all(isinstance(value, int) for value in ranges[0])
                or ranges[0][0] != entry or ranges[0][0] % 4 or ranges[0][1] % 4
                or ranges[0][1] <= ranges[0][0]
                or not isinstance(instruction_count, int) or instruction_count <= 0
                or row_bytes != ranges[0][1] - ranges[0][0]
                or row_bytes != instruction_count * 4
                or not isinstance(row.get("branch_target"), int)
                or ranges[0][0] <= row["branch_target"] < ranges[0][1]
                or not isinstance(row.get("excluded_unreachable_body_bytes"), int)
                or row["excluded_unreachable_body_bytes"] <= 0):
            raise CoverageError("SPU partial CFG-recovered subbody range/evidence is invalid")
        rejected_match = any(candidate.get("fingerprint") == fp
                             and candidate.get("entry") == entry
                             and candidate.get("source") == source
                             and candidate.get("cfg_closure", {}).get("reason") == "unreachable_candidate_words"
                             for candidate in rows)
        if not rejected_match:
            raise CoverageError("SPU partial subbody lacks its rejected full-body CFG candidate")
        if any(lo < ranges[0][1] and ranges[0][0] < hi
               for lo, hi in closed_ranges.get(fp, [])):
            raise CoverageError("SPU partial subbody overlaps a CFG-closed candidate")
        partial_bytes += row_bytes
    all_roots_by_fp = {str(row.get("fingerprint", "")).upper(): row
                       for row in all_roots_cfg.get("images", [])}
    pointer_body_by_fp = {str(row.get("fingerprint", "")).upper(): row
                          for row in pointer_bodies.get("images", [])}
    code_body_by_fp = ({str(row.get("fingerprint", "")).upper(): row
                        for row in code_initialized_bodies.get("images", [])}
                       if code_initialized_bodies is not None else {})
    constructor_tail_by_fp = {str(row.get("fingerprint", "")).upper(): row
                              for row in constructor_tails.get("images", [])}
    branch_bytes = 0
    branch_identities: set[tuple[str, int, str]] = set()
    branch_ranges: dict[str, list[tuple[int, int]]] = {}
    for row in branch_rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU branch-target fragment row is malformed")
        fp, entry, source = row.get("fingerprint"), row.get("entry"), row.get("source")
        identity = (fp, entry, source)
        if (not isinstance(fp, str) or not isinstance(entry, int)
                or source not in {"function_pointer_table", "constructor_tail"}
                or identity in branch_identities):
            raise CoverageError("SPU branch-target fragment identity is invalid or duplicated")
        branch_identities.add(identity)
        intervals = row.get("ranges")
        closure = row.get("cfg_closure")
        branch_sources = row.get("decoded_branch_sites")
        if (not isinstance(intervals, list) or len(intervals) != 1
                or not isinstance(intervals[0], list) or len(intervals[0]) != 2
                or not all(isinstance(value, int) for value in intervals[0])
                or intervals[0][0] != entry or entry % 4 or intervals[0][1] % 4
                or intervals[0][1] <= entry
                or row.get("bytes") != intervals[0][1] - entry
                or row.get("instruction_count") * 4 != row.get("bytes")
                or not isinstance(closure, dict) or closure.get("closed") is not True
                or closure.get("reachable_instructions") != row.get("instruction_count")
                or not isinstance(closure.get("exit_count"), int) or closure["exit_count"] < 1
                or not isinstance(branch_sources, list) or not branch_sources
                or any(not isinstance(address, int) or address % 4 for address in branch_sources)
                or branch_sources != sorted(set(branch_sources))
                or "not a promoted function boundary" not in str(row.get("evidence", ""))):
            raise CoverageError("SPU branch-target fragment is not a locally closed, explicitly unpromoted body")
        root_row = all_roots_by_fp.get(fp)
        targets = root_row.get("direct_flow_targets", {}).get("branch", {}).get("outside_body", []) if root_row else []
        if entry not in targets:
            raise CoverageError("SPU branch-target fragment lacks an exact all-roots CFG edge")
        source_entry = row.get("source_candidate_entry")
        if source == "function_pointer_table":
            candidate_report = pointer_body_by_fp.get(fp)
        elif source == "constructor_tail":
            candidate_report = constructor_tail_by_fp.get(fp)
        else:
            candidate_report = None
        if source == "code_initialized_indirect_call":
            if (fp not in code_roots or entry not in code_roots[fp]
                    or not code_roots[fp][entry]):
                raise CoverageError("SPU code-initialized branch fragment lacks validated consumer roots")
            code_functions = {int(candidate["entry"]): candidate
                              for candidate in code_initialized_bodies.get("images", [])
                              if str(candidate.get("fingerprint", "")).upper() == fp
                              for candidate in candidate.get("functions", [])
                              if candidate.get("code_initialized_indirect_call_root") is True
                              and isinstance(candidate.get("entry"), int)}
            source_candidates = [code_functions[entry]] if entry in code_functions else []
        else:
            source_candidates = candidate_report.get("functions", []) if candidate_report else []
        source_candidate = next((candidate for candidate in source_candidates
                                 if candidate.get("entry") == source_entry
                                 and candidate.get("candidate_body_locally_decoded") is True
                                 and candidate.get("candidate_body_no_saved_range_overlap") is True
                                 and candidate.get("saved_body_overlap_bytes") == 0
                                 and any(lo <= entry and intervals[0][1] <= hi
                                         for lo, hi in candidate.get("ranges", []))), None)
        if source_candidate is None:
            raise CoverageError("SPU branch-target fragment is detached from its validated source candidate")
        all_candidate_rows = (pointer_body_by_fp.get(fp, {}).get("functions", [])
                              + constructor_tail_by_fp.get(fp, {}).get("functions", []))
        if code_initialized_bodies is not None:
            all_candidate_rows += [candidate for image in code_initialized_bodies.get("images", [])
                                   if str(image.get("fingerprint", "")).upper() == fp
                                   for candidate in image.get("functions", [])]
        if any(not any(candidate.get("candidate_body_locally_decoded") is True
                       and any(lo <= address < hi for lo, hi in candidate.get("ranges", []))
                       for candidate in all_candidate_rows)
               for address in branch_sources):
            raise CoverageError("SPU decoded branch site is outside local Ghidra candidate bodies")
        if any(lo < intervals[0][1] and entry < hi for lo, hi in closed_ranges.get(fp, [])):
            raise CoverageError("SPU branch-target fragment overlaps a CFG-closed candidate")
        if any(p.get("fingerprint") == fp
               and max(entry, p["ranges"][0][0]) < min(intervals[0][1], p["ranges"][0][1])
               for p in partial_rows):
            raise CoverageError("SPU branch-target fragment overlaps a partial entry subbody")
        for lo, hi in branch_ranges.setdefault(fp, []):
            if max(entry, lo) < min(intervals[0][1], hi):
                raise CoverageError("SPU branch-target fragments overlap")
        branch_ranges[fp].append((entry, intervals[0][1]))
        branch_bytes += row["bytes"]
    code_entry_fragment_bytes = 0
    code_entry_ranges: dict[str, list[tuple[int, int]]] = {}
    code_entry_identities: set[tuple[str, int]] = set()
    for row in code_entry_fragment_rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU code-initialized entry-fragment row is malformed")
        fp, entry = str(row.get("fingerprint", "")).upper(), row.get("entry")
        identity = (fp, entry)
        intervals = row.get("ranges")
        cfg = row.get("cfg_closure")
        consumers = row.get("code_initialized_indirect_call_consumers")
        if (not fp or not isinstance(entry, int) or identity in code_entry_identities
                or not isinstance(intervals, list) or len(intervals) != 1
                or not isinstance(intervals[0], list) or len(intervals[0]) != 2
                or not all(isinstance(value, int) for value in intervals[0])
                or intervals[0][0] != entry or entry % 4 or intervals[0][1] % 4
                or intervals[0][1] <= entry
                or row.get("source") != "code_initialized_indirect_call"
                or row.get("bytes") != intervals[0][1] - entry
                or row.get("instruction_count") * 4 != row.get("bytes")
                or not isinstance(cfg, dict) or cfg.get("closed") is not True
                or cfg.get("reachable_instructions") != row.get("instruction_count")
                or not isinstance(cfg.get("exit_count"), int) or cfg["exit_count"] < 1
                or not isinstance(consumers, list) or not consumers
                or consumers != code_call_roots.get(fp, {}).get(entry)
                or "not a function boundary" not in str(row.get("evidence", ""))):
            raise CoverageError("SPU code-initialized entry-fragment identity/CFG evidence is invalid")
        code_entry_identities.add(identity)
        source_candidate = next((candidate for candidate in code_body_by_fp.get(fp, {}).get("functions", [])
                                 if candidate.get("entry") == entry
                                 and candidate.get("code_initialized_indirect_call_root") is True
                                 and candidate.get("candidate_body_boundary_checks_pass") is not True
                                 and candidate.get("candidate_body_locally_decoded") is True
                                 and candidate.get("candidate_body_no_saved_range_overlap") is True
                                 and candidate.get("saved_body_overlap_bytes") == 0
                                 and candidate.get("code_initialized_indirect_call_consumers") == consumers
                                 and candidate.get("code_initialized_indirect_call_cfg", {}).get("closed") is True
                                 and any(lo <= entry and intervals[0][1] <= hi
                                         for lo, hi in candidate.get("ranges", []))), None)
        if source_candidate is None:
            raise CoverageError("SPU code-initialized fragment lacks a matching locally decoded exact root")
        lo, hi = intervals[0]
        if (any(max(lo, other_lo) < min(hi, other_hi) for other_lo, other_hi in closed_ranges.get(fp, []))
                or any(max(lo, other["ranges"][0][0]) < min(hi, other["ranges"][0][1])
                       for other in partial_rows if str(other.get("fingerprint", "")).upper() == fp)
                or any(max(lo, other_lo) < min(hi, other_hi) for other_lo, other_hi in branch_ranges.get(fp, []))
                or any(max(lo, other_lo) < min(hi, other_hi)
                       for other_lo, other_hi in code_entry_ranges.get(fp, []))):
            raise CoverageError("SPU code-initialized entry fragment overlaps already counted bytes")
        code_entry_ranges.setdefault(fp, []).append((lo, hi))
        code_entry_fragment_bytes += row["bytes"]
    base_combined = saved + closed_bytes + partial_bytes + branch_bytes
    combined = base_combined + code_entry_fragment_bytes
    if (eligible_bytes != summary["boundary_checked_candidate_bytes"]
            or closed_count != summary["cfg_closed_candidates"]
            or closed_bytes != summary["cfg_closed_candidate_bytes"]
            or partial_bytes != summary["cfg_recovered_entry_subbody_bytes"]
            or branch_bytes != summary["cfg_recovered_branch_target_fragment_bytes"]
            or code_entry_fragment_bytes != summary["cfg_recovered_code_initialized_entry_fragment_bytes"]
            or len(code_entry_fragment_rows) != summary["cfg_recovered_code_initialized_entry_fragments"]
            or base_combined != summary["saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes"]
            or combined != summary["supplementary_instruction_byte_union_with_code_initialized_entry_fragments"]
            or saved != elf.get("ghidra_function_body_union_bytes")
            or scanned != elf.get("scanned_bytes") or combined > scanned):
        raise CoverageError("SPU candidate CFG-closure totals disagree with canonical byte evidence")
    declared_sources = summary.get("by_candidate_source")
    declared_reasons = count_map(summary.get("rejection_reasons", {}),
                                 "SPU candidate CFG rejection reasons")
    if (declared_sources != source_counts or declared_reasons != dict(sorted(rejection_reasons.items()))
            or sum(declared_reasons.values()) != summary["rejected_candidates"]):
        raise CoverageError("SPU candidate CFG-closure source or rejection aggregates do not reconcile")
    return {
        "boundary_checked_candidates": len(rows),
        "boundary_checked_candidate_bytes": eligible_bytes,
        "cfg_closed_candidates": closed_count,
        "cfg_closed_candidate_bytes": closed_bytes,
        "cfg_recovered_entry_subbodies": len(partial_rows),
        "cfg_recovered_entry_subbody_bytes": partial_bytes,
        "saved_ghidra_function_body_union_bytes": saved,
        "scanned_executable_bytes": scanned,
        "cfg_recovered_branch_target_fragments": len(branch_rows),
        "cfg_recovered_branch_target_fragment_bytes": branch_bytes,
        "saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes": base_combined,
        "saved_body_union_plus_cfg_closed_partial_and_branch_target_percent_of_scanned_elf_bytes": round(
            100 * base_combined / scanned, 6) if scanned else None,
        "cfg_recovered_code_initialized_entry_fragments": len(code_entry_fragment_rows),
        "cfg_recovered_code_initialized_entry_fragment_bytes": code_entry_fragment_bytes,
        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments": combined,
        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments_percent_of_scanned_elf_bytes": round(
            100 * combined / scanned, 6) if scanned else None,
        "rejected_candidates": summary["rejected_candidates"],
        "rejection_reasons": declared_reasons,
        "by_candidate_source": source_counts,
        "code_initialized_indirect_call_targets": code_initialized_target_count,
        "code_initialized_targets_passing_boundary_and_cfg": code_initialized_validated_count,
        "code_initialized_targets_not_validated": code_initialized_target_count - code_initialized_validated_count,
        "function_boundaries_promoted": 0,
        "interpretation": "Supplementary CFG-closed candidate-body, reachable entry-subbody, and exact-branch-target fragment byte evidence; not promoted to confirmed function boundaries and excluded from canonical saved Ghidra body coverage.",
    }


def summarize_spu_direct_flow_target_bytes(
    report: dict[str, Any], inputs: dict[str, str], byte_coverage: dict[str, Any] | None,
    candidate_cfg_closure: dict[str, Any] | None, all_roots_cfg: dict[str, Any] | None,
) -> dict[str, Any]:
    if report.get("schema") != "lbpk.spu-direct-flow-target-bytes.v1":
        raise CoverageError("unsupported SPU direct-flow target-byte report")
    if byte_coverage is None or candidate_cfg_closure is None or all_roots_cfg is None:
        raise CoverageError("SPU direct-flow target bytes require byte coverage and hash-joined CFG evidence")
    report_inputs = report.get("inputs", {})
    expected_hashes = {
        "all_roots_cfg_sha256": inputs.get("spu_all_roots_cfg"),
        "candidate_cfg_closure_sha256": inputs.get("spu_candidate_cfg_closure"),
        "spu_decoder_sha256": inputs.get("spu_direct_flow_target_bytes_decoder"),
    }


    if any(value is None or report_inputs.get(key) != value for key, value in expected_hashes.items()):
        raise CoverageError("SPU direct-flow target-byte report is stale or joined to different source evidence")
    cfg_registry_sha = all_roots_cfg.get("inputs", {}).get("registry_sha256")
    if (all_roots_cfg.get("schema") != "lbpk.spu-entry-cfg-coverage.v1"
            or candidate_cfg_closure.get("schema") != "lbpk.spu-candidate-body-cfg-closure.v1"
            or candidate_cfg_closure.get("inputs", {}).get("all_roots_cfg_sha256") != inputs.get("spu_all_roots_cfg")
            or candidate_cfg_closure.get("inputs", {}).get("registry_sha256") != cfg_registry_sha
            or report_inputs.get("registry_sha256") != cfg_registry_sha
            or report_inputs.get("range_manifest_sha256")
            != all_roots_cfg.get("inputs", {}).get("range_manifest_sha256")):
        raise CoverageError("SPU direct-flow target-byte report has mismatched registry/CFG identities")
    image_rows, summary = report.get("images"), report.get("summary", {})
    if not isinstance(image_rows, list):
        raise CoverageError("SPU direct-flow target-byte image rows are malformed")
    cfg_rows = all_roots_cfg.get("images", [])
    cfg_by_fp = {row.get("fingerprint"): row for row in cfg_rows if isinstance(row, dict)}
    rows_by_fp = {row.get("fingerprint"): row for row in image_rows if isinstance(row, dict)}
    if len(cfg_by_fp) != len(cfg_rows) or len(rows_by_fp) != len(image_rows):
        raise CoverageError("SPU direct-flow target-byte fingerprints are duplicated or malformed")
    expected_elf = {fp for fp, row in cfg_by_fp.items() if row.get("kind") == "elf"}
    if rows_by_fp.keys() != expected_elf:
        raise CoverageError("SPU direct-flow target-byte report does not exactly cover the CFG ELF population")
    total_targets = total_bytes = overlapping_bytes = new_bytes = 0
    total_unowned = total_unowned_bytes = unowned_overlapping_bytes = unowned_new_bytes = 0
    for fp, row in rows_by_fp.items():
        cfg_row = cfg_by_fp[fp]
        addresses = row.get("new_instruction_addresses")
        unowned_addresses = row.get("new_reachable_unowned_instruction_addresses")
        counts = (row.get("outside_saved_body_direct_flow_target_count"),
                  row.get("validated_decodable_target_bytes"),
                  row.get("already_covered_by_candidate_cfg_ranges_bytes"),
                  row.get("new_supplemental_instruction_bytes"))
        unowned_counts = (row.get("reachable_unowned_instruction_count"),
                          row.get("reachable_unowned_instruction_bytes"),
                          row.get("reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes"),
                          row.get("reachable_unowned_new_supplemental_instruction_bytes"))
        if (row.get("source_sha256") != cfg_row.get("source_sha256")
                or row.get("saved_ghidra_range_sha256") != cfg_row.get("ghidra_range_sha256")
                or not isinstance(addresses, list)
                or not all(isinstance(value, int) and value >= 0 and value % 4 == 0 for value in addresses)
                or len(set(addresses)) != len(addresses)
                or not isinstance(unowned_addresses, list)
                or not all(isinstance(value, int) and value >= 0 and value % 4 == 0
                           for value in unowned_addresses)
                or unowned_addresses != sorted(set(unowned_addresses))
                or not all(isinstance(value, int) and value >= 0 for value in counts)
                or not all(isinstance(value, int) and value >= 0 for value in unowned_counts)
                or counts[1] != counts[0] * 4 or counts[2] + counts[3] != counts[1]
                or counts[3] != len(addresses) * 4
                or unowned_counts[1] != unowned_counts[0] * 4
                or unowned_counts[2] + unowned_counts[3] != unowned_counts[1]
                or unowned_counts[3] != len(unowned_addresses) * 4
                or counts[0] > unowned_counts[0]
                or not set(addresses).issubset(unowned_addresses)
                or row.get("interpretation") != "reachable direct-flow target instruction bytes only; not a function boundary"):
            raise CoverageError(f"invalid or stale SPU direct-flow target-byte row for {fp}")
        total_targets += counts[0]
        total_bytes += counts[1]
        overlapping_bytes += counts[2]
        new_bytes += counts[3]
        total_unowned += unowned_counts[0]
        total_unowned_bytes += unowned_counts[1]
        unowned_overlapping_bytes += unowned_counts[2]
        unowned_new_bytes += unowned_counts[3]
    declared = (summary.get("outside_saved_body_direct_flow_target_instruction_count"),
                summary.get("validated_decodable_target_bytes"),
                summary.get("already_covered_by_candidate_cfg_ranges_bytes"),
                summary.get("new_supplemental_instruction_bytes"))
    if declared != (total_targets, total_bytes, overlapping_bytes, new_bytes):
        raise CoverageError("SPU direct-flow target-byte aggregate disagrees with image rows")
    unowned_declared = (summary.get("reachable_unowned_instruction_count"),
                        summary.get("reachable_unowned_instruction_bytes"),
                        summary.get("reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes"),
                        summary.get("reachable_unowned_new_supplemental_instruction_bytes"))
    if unowned_declared != (total_unowned, total_unowned_bytes,
                            unowned_overlapping_bytes, unowned_new_bytes):
        raise CoverageError("SPU reachable-unowned byte aggregate disagrees with image rows")
    if summary.get("new_function_boundaries_promoted") != 0 or summary.get("raw_jobs_included") != 0:
        raise CoverageError("SPU direct-flow target-byte report violates boundary/raw-job limits")
    canonical = byte_coverage.get("elf", {}).get("ghidra_function_body_union_bytes")
    scanned = byte_coverage.get("elf", {}).get("scanned_bytes")
    candidate_summary = candidate_cfg_closure.get("summary", {})
    candidate_total = candidate_summary.get(
        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments",
        candidate_summary.get("saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes"))
    if (not all(isinstance(value, int) and value >= 0 for value in (canonical, scanned, candidate_total))
            or canonical > candidate_total or candidate_total + unowned_new_bytes > scanned):
        raise CoverageError("SPU direct-flow target-byte union exceeds verified executable-byte population")
    return {
        "outside_saved_body_direct_flow_target_instruction_count": total_targets,
        "validated_decodable_target_bytes": total_bytes,
        "already_covered_by_candidate_cfg_ranges_bytes": overlapping_bytes,
        "new_supplemental_instruction_bytes": new_bytes,
        "candidate_union_before_new_target_words_bytes": candidate_total,
        "reachable_unowned_instruction_count": total_unowned,
        "reachable_unowned_instruction_bytes": total_unowned_bytes,
        "reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes": unowned_overlapping_bytes,
        "reachable_unowned_new_supplemental_instruction_bytes": unowned_new_bytes,
        "candidate_union_plus_new_reachable_unowned_instructions_bytes": candidate_total + unowned_new_bytes,
        "candidate_union_plus_new_reachable_unowned_instructions_percent_of_scanned_elf_bytes": round(
            100 * (candidate_total + unowned_new_bytes) / scanned, 6),
        "function_boundaries_promoted": 0,
        "interpretation": "All reachable ELF instruction bytes outside saved bodies, locally decoded and deduplicated against CFG candidate ranges; direct-flow targets are a separately counted subset; not function coverage.",
    }



def summarize_spu_literal_data(report: dict[str, Any], inputs: dict[str, str],
                               spu_images: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate disjoint SPU LQR literal-read windows as non-code evidence."""
    if report.get("schema") != "lbpk.spu-literal-data-audit.v1":
        raise CoverageError("unsupported SPU LQR literal-data audit report")
    report_inputs = report.get("inputs", {})
    expected = {
        "registry_sha256": inputs.get("spu_registry"),
        "raw_unknown_word_audit_sha256": inputs.get("spu_raw_unknown_audit"),
        "spu_disassembler_sha256": inputs.get("spu_literal_data_decoder"),
        "audit_script_sha256": inputs.get("spu_literal_data_validator"),
    }
    if any(value is None or report_inputs.get(key) != value for key, value in expected.items()):
        raise CoverageError("SPU LQR literal-data report is stale or joined to different source evidence")

    export_dir = report_inputs.get("ghidra_export_directory")
    ranges_dir = report_inputs.get("saved_ranges_directory")
    for label, value in (("Ghidra export directory", export_dir), ("saved ranges directory", ranges_dir)):
        if not isinstance(value, str) or Path(value).is_absolute() or ".." in Path(value).parts:
            raise CoverageError(f"SPU LQR report has an invalid {label}")
        resolved = (ROOT / value).resolve()
        try:
            resolved.relative_to((ROOT / "build/private").resolve())
        except ValueError as exc:
            raise CoverageError(f"SPU LQR {label} must remain under build/private") from exc

    raw_inventory: dict[str, dict[str, Any]] = {}
    for image in spu_images:
        if image.get("kind") != "raw_job":
            continue
        fingerprint = str(image.get("fingerprint", "")).upper()
        if not fingerprint or fingerprint in raw_inventory:
            raise CoverageError("SPU inventory contains a duplicate or empty raw-job fingerprint")
        raw_inventory[fingerprint] = image

    rows = report.get("images")
    if not isinstance(rows, list):
        raise CoverageError("SPU LQR report has no per-image rows")
    report_by_fp: dict[str, dict[str, Any]] = {}
    aggregate = {
        "raw_job_images": len(rows),
        "raw_jobs_with_lqr_references": 0,
        "lqr_instruction_references": 0,
        "unique_literal_quadwords_per_image": 0,
        "literal_read_window_bytes_per_image": 0,
        "saved_body_overlap_bytes": 0,
        "saved_ghidra_instruction_overlap_bytes": 0,
        "direct_branch_target_overlap_bytes": 0,
        "unresolved_indirect_branch_sites_in_saved_bodies": 0,
        "literal_data_read_bytes_outside_saved_code_evidence": 0,
    }
    for row in rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU LQR report contains a malformed image row")
        fingerprint = str(row.get("fingerprint", "")).upper()
        image = raw_inventory.get(fingerprint)
        if image is None or fingerprint in report_by_fp:
            raise CoverageError("SPU LQR report fingerprint set is duplicated or absent from inventory")
        artifact = image.get("observed_artifact", {})
        if (row.get("size_bytes") != artifact.get("size_bytes")
                or row.get("source_sha256") != artifact.get("sha256")
                or row.get("image_id") != image.get("image_id")):
            raise CoverageError("SPU LQR row identity disagrees with the verified raw-job inventory")
        windows = row.get("literal_windows")
        if not isinstance(windows, list):
            raise CoverageError("SPU LQR image row lacks literal window evidence")
        seen_addresses: set[int] = set()
        literal_bytes = outside_code_bytes = accepted_count = 0
        body_overlap = instruction_overlap = branch_overlap = 0
        for window in windows:
            if not isinstance(window, dict):
                raise CoverageError("SPU LQR literal window is malformed")
            try:
                start = int(str(window["address"]), 0)
                end = int(str(window["end_exclusive"]), 0)
                width = window["width_bytes"]
                reads = window["read_instruction_count"]
            except (KeyError, TypeError, ValueError) as exc:
                raise CoverageError("SPU LQR literal window is malformed") from exc
            reasons = window.get("rejection_reasons")
            accepted = window.get("counted_as_literal_read_bytes_outside_saved_code_evidence")
            overlap_values = [window.get(key) for key in (
                "saved_body_overlap_bytes", "saved_ghidra_instruction_overlap_bytes",
                "direct_branch_target_overlap_bytes")]
            if (not isinstance(width, int) or isinstance(width, bool)
                    or not isinstance(reads, int) or isinstance(reads, bool) or reads < 1
                    or any(not isinstance(value, int) or isinstance(value, bool) or value < 0
                           for value in overlap_values)
                    or start % 16 or end - start != 16 or width != 16
                    or end > row["size_bytes"] or start in seen_addresses
                    or not isinstance(reasons, list) or accepted is not (not reasons)):
                raise CoverageError("SPU LQR literal window violates alignment, size, uniqueness, or rejection rules")
            seen_addresses.add(start)
            literal_bytes += end - start
            body_overlap += overlap_values[0]
            instruction_overlap += overlap_values[1]
            branch_overlap += overlap_values[2]
            if accepted:
                accepted_count += 1
                outside_code_bytes += end - start
                if any(overlap_values):
                    raise CoverageError("accepted SPU LQR window overlaps known saved code evidence")
        observed = {
            "lqr_instruction_references": row.get("lqr_instruction_references"),
            "unique_literal_quadwords": row.get("unique_literal_quadwords"),
            "literal_read_window_bytes": row.get("literal_read_window_bytes"),
            "accepted_literal_windows": row.get("accepted_literal_windows"),
            "saved_body_overlap_bytes": row.get("saved_body_overlap_bytes"),
            "saved_ghidra_instruction_overlap_bytes": row.get("saved_ghidra_instruction_overlap_bytes"),
            "direct_branch_target_overlap_bytes": row.get("direct_branch_target_overlap_bytes"),
            "unresolved_indirect_branch_sites_in_saved_bodies": row.get("unresolved_indirect_branch_sites_in_saved_bodies"),
            "literal_data_read_bytes_outside_saved_code_evidence": row.get("literal_data_read_bytes_outside_saved_code_evidence"),
        }
        expected_row = {
            "unique_literal_quadwords": len(seen_addresses),
            "literal_read_window_bytes": literal_bytes,
            "accepted_literal_windows": accepted_count,
            "saved_body_overlap_bytes": body_overlap,
            "saved_ghidra_instruction_overlap_bytes": instruction_overlap,
            "direct_branch_target_overlap_bytes": branch_overlap,
            "literal_data_read_bytes_outside_saved_code_evidence": outside_code_bytes,
        }
        if any(observed.get(key) != value for key, value in expected_row.items()):
            raise CoverageError("SPU LQR image aggregates do not reconcile with literal windows")
        for key in aggregate:
            if key == "raw_job_images":
                continue
            if key == "raw_jobs_with_lqr_references":
                aggregate[key] += observed["lqr_instruction_references"] > 0
            elif key == "lqr_instruction_references":
                aggregate[key] += observed[key]
            elif key == "unique_literal_quadwords_per_image":
                aggregate[key] += observed["unique_literal_quadwords"]
            elif key == "literal_read_window_bytes_per_image":
                aggregate[key] += observed["literal_read_window_bytes"]
            else:
                aggregate[key] += observed[key]
        report_by_fp[fingerprint] = row
    if report_by_fp.keys() != raw_inventory.keys():
        raise CoverageError("SPU LQR report does not cover the exact raw-job inventory")
    if report.get("summary") != aggregate:
        raise CoverageError("SPU LQR aggregate totals do not reconcile with image rows")
    return {
        "raw_job_images": aggregate["raw_job_images"],
        "raw_jobs_with_lqr_references": aggregate["raw_jobs_with_lqr_references"],
        "lqr_instruction_references": aggregate["lqr_instruction_references"],
        "unique_literal_quadwords": aggregate["unique_literal_quadwords_per_image"],
        "literal_read_window_bytes": aggregate["literal_read_window_bytes_per_image"],
        "literal_data_read_bytes_outside_saved_code_evidence": aggregate[
            "literal_data_read_bytes_outside_saved_code_evidence"],
        "literal_data_read_percent_of_raw_job_bytes": round(
            100 * aggregate["literal_data_read_bytes_outside_saved_code_evidence"]
            / sum(int(row["size_bytes"]) for row in rows), 6),
        "saved_body_overlap_bytes": aggregate["saved_body_overlap_bytes"],
        "saved_ghidra_instruction_overlap_bytes": aggregate["saved_ghidra_instruction_overlap_bytes"],
        "direct_branch_target_overlap_bytes": aggregate["direct_branch_target_overlap_bytes"],
        "unresolved_indirect_branch_sites_in_saved_bodies": aggregate[
            "unresolved_indirect_branch_sites_in_saved_bodies"],
        "function_boundaries_promoted": 0,
        "exclusive_data_or_code_free_classification": False,
        "interpretation": "Exact LQR reads to 16-byte windows outside saved Ghidra body/instruction and resolved direct-branch evidence. This is separate read evidence, not code coverage or proof against unresolved indirect execution.",
    }


def summarize_spu_all_roots_unowned(report: dict[str, Any], inputs: dict[str, str],
                                    spu_images: list[dict[str, Any]],
                                    byte_coverage: dict[str, Any] | None) -> dict[str, Any]:
    """Validate byte-checked CFG fragments without promoting functions."""
    if report.get("schema") != "lbpk.spu-all-roots-unowned-instruction-audit.v1":
        raise CoverageError("unsupported SPU all-roots unowned-instruction audit")
    report_inputs = report.get("inputs", {})
    expected = {
        "all_roots_cfg_sha256": inputs.get("spu_all_roots_cfg"),
        "registry_sha256": inputs.get("spu_registry"),
        "candidate_cfg_closure_sha256": inputs.get("spu_candidate_cfg_closure"),
        "direct_flow_target_bytes_sha256": inputs.get("spu_direct_flow_target_bytes"),
        "validator_sha256": inputs.get("spu_all_roots_unowned_validator"),
    }
    if any(value is None or report_inputs.get(key) != value for key, value in expected.items()):
        raise CoverageError("SPU all-roots unowned audit is stale or joined to different source evidence")
    elf_images = {str(row.get("fingerprint", "")).upper(): row for row in spu_images
                  if row.get("kind") == "elf"}
    rows = report.get("images")
    if not isinstance(rows, list):
        raise CoverageError("SPU all-roots unowned audit has no image rows")
    seen: set[str] = set()
    counts = {key: 0 for key in (
        "reachable_unowned_instruction_count", "reachable_unowned_instruction_bytes",
        "direct_flow_target_count_in_unowned", "unowned_instruction_words_byte_verified")}
    extra_counts = {key: 0 for key in (
        "unowned_instructions_overlapping_candidate_cfg_count",
        "new_unowned_instructions_beyond_candidate_cfg_count",
        "new_unowned_instruction_bytes_beyond_candidate_cfg")}
    for row in rows:
        if not isinstance(row, dict):
            raise CoverageError("SPU all-roots unowned image row is malformed")
        fingerprint = str(row.get("fingerprint", "")).upper()
        image = elf_images.get(fingerprint)
        if image is None or fingerprint in seen:
            raise CoverageError("SPU all-roots unowned audit has duplicate or unknown ELF identity")
        artifact = image.get("observed_artifact", {})
        if (row.get("image_id") != image.get("image_id")
                or row.get("source_sha256") != artifact.get("sha256")):
            raise CoverageError("SPU all-roots unowned audit ELF identity is stale")
        count, size, direct, checked = (row.get(key) for key in (
            "reachable_unowned_instruction_count", "reachable_unowned_instruction_bytes",
            "direct_flow_target_count_in_unowned", "unowned_instruction_words_byte_verified"))
        overlap, new_count, new_bytes = (row.get(key) for key in (
            "unowned_instructions_overlapping_candidate_cfg_count",
            "new_unowned_instructions_beyond_candidate_cfg_count",
            "new_unowned_instruction_bytes_beyond_candidate_cfg"))
        if (not all(isinstance(value, int) and not isinstance(value, bool) and value >= 0
                    for value in (count, size, direct, checked, overlap, new_count, new_bytes))
                or size != count * 4 or checked != count or direct > count
                or overlap + new_count != count or new_bytes != new_count * 4):
            raise CoverageError("SPU all-roots unowned instruction counts do not reconcile")
        seen.add(fingerprint)
        for key in counts:
            counts[key] += row[key]
        for key in extra_counts:
            extra_counts[key] += row[key]
    declared = report.get("summary", {})
    if (seen != elf_images.keys() or declared.get("elf_images") != len(rows)
            or any(declared.get(key) != value for key, value in counts.items())
            or any(declared.get(key) != value for key, value in extra_counts.items())
            or declared.get("function_boundaries_promoted") != 0):
        raise CoverageError("SPU all-roots unowned image set or aggregate totals do not reconcile")
    scanned = (byte_coverage or {}).get("elf", {}).get("scanned_bytes", 0)
    if not isinstance(scanned, int) or scanned < 1:
        raise CoverageError("SPU all-roots evidence requires verified ELF byte-scan coverage")
    if counts["reachable_unowned_instruction_bytes"] > scanned:
        raise CoverageError("SPU all-roots unowned instruction evidence exceeds ELF scan scope")
    candidate_union = declared.get("candidate_cfg_instruction_union_bytes")
    combined_union = declared.get("candidate_cfg_plus_all_roots_new_instruction_bytes")
    if (not isinstance(candidate_union, int) or not isinstance(combined_union, int)
            or combined_union != candidate_union + extra_counts["new_unowned_instruction_bytes_beyond_candidate_cfg"]
            or combined_union > scanned):
        raise CoverageError("SPU CFG instruction-evidence union does not reconcile")
    return {
        "elf_images": len(rows),
        **counts,
        **extra_counts,
        "candidate_cfg_instruction_union_bytes": candidate_union,
        "candidate_cfg_plus_all_roots_new_instruction_bytes": combined_union,
        "percent_of_spu_elf_executable_bytes": round(
            100 * counts["reachable_unowned_instruction_bytes"] / scanned, 6) if scanned else None,
        "combined_union_percent_of_spu_elf_executable_bytes": round(100 * combined_union / scanned, 6),
        "function_boundaries_promoted": 0,
        "semantic_code_data_classification": False,
        "interpretation": report.get("interpretation"),
    }


def summarize_spu_ila_indirect_branch_fragments(
    report: dict[str, Any], inputs: dict[str, str], spu: dict[str, Any],
    byte_coverage: dict[str, Any] | None, all_roots_cfg: dict[str, Any] | None,
    candidate_cfg: dict[str, Any] | None, direct_flow: dict[str, Any] | None,
    linear_bodies: dict[str, Any] | None, additional_bodies: dict[str, Any] | None,
    entry_fragments: dict[str, Any] | None, code_initialized_bodies: dict[str, Any] | None,
    pointer_root_boundaries: dict[str, Any] | None, prior_union_bytes: int | None,
) -> dict[str, Any]:
    """Validate disjoint, exact SPU ``ila``-resolved indirect-branch bytes."""
    if report.get("schema") != "lbpk.spu-ila-indirect-branch-fragments.v1":
        raise CoverageError("unsupported SPU ila indirect-branch fragment report")
    if any(value is None for value in (byte_coverage, all_roots_cfg, candidate_cfg, direct_flow)):
        raise CoverageError("SPU ila fragments require hash-joined CFG/body/direct-flow evidence")
    report_inputs = report.get("inputs", {})
    expected = {
        "registry_sha256": inputs.get("spu_registry"),
        "all_roots_cfg_sha256": inputs.get("spu_all_roots_cfg"),
        "range_manifest_sha256": candidate_cfg.get("saved_ghidra_range_manifest_sha256"),
        "spu_decoder_sha256": inputs.get("spu_ila_indirect_branch_fragments_decoder"),
        "range_reader_sha256": inputs.get("spu_ila_indirect_branch_fragments_range_reader"),
        "audit_script_sha256": inputs.get("spu_ila_indirect_branch_fragments_validator"),
    }
    if any(value is None or report_inputs.get(key) != value for key, value in expected.items()):
        raise CoverageError("SPU ila fragment report is stale or joined to different source evidence")
    if (all_roots_cfg.get("schema") != "lbpk.spu-entry-cfg-coverage.v1"
            or candidate_cfg.get("schema") != "lbpk.spu-candidate-body-cfg-closure.v1"
            or direct_flow.get("schema") != "lbpk.spu-direct-flow-target-bytes.v1"
            or candidate_cfg.get("inputs", {}).get("all_roots_cfg_sha256") != inputs.get("spu_all_roots_cfg")
            or direct_flow.get("inputs", {}).get("all_roots_cfg_sha256") != inputs.get("spu_all_roots_cfg")
            or direct_flow.get("inputs", {}).get("candidate_cfg_closure_sha256")
            != inputs.get("spu_candidate_cfg_closure")):
        raise CoverageError("SPU ila fragments are not joined to the current CFG/direct-flow reports")

    occupied: dict[str, set[int]] = {}

    def add_ranges(doc: dict[str, Any] | None, collection: str) -> None:
        if doc is None:
            return
        rows = doc.get(collection, [])
        if not isinstance(rows, list):
            raise CoverageError("malformed supplementary SPU range rows")
        for row in rows:
            fp = str(row.get("fingerprint", "")).upper()
            for lo, hi in row.get("ranges", []):
                if (not isinstance(lo, int) or not isinstance(hi, int) or lo < 0
                        or hi <= lo or lo % 4 or hi % 4):
                    raise CoverageError("invalid supplementary SPU instruction range")
                occupied.setdefault(fp, set()).update(range(lo, hi, 4))

    for collection in ("candidates", "partial_subbodies", "branch_target_fragments",
                       "code_initialized_entry_fragments"):
        add_ranges(candidate_cfg, collection)
    for image in direct_flow.get("images", []):
        fp = str(image.get("fingerprint", "")).upper()
        for field in ("new_instruction_addresses", "new_reachable_unowned_instruction_addresses"):
            addresses = image.get(field, [])
            if not isinstance(addresses, list) or any(not isinstance(a, int) or a < 0 or a % 4 for a in addresses):
                raise CoverageError("malformed existing SPU direct-flow address list")
            occupied.setdefault(fp, set()).update(addresses)
    for doc in (linear_bodies, additional_bodies, code_initialized_bodies):
        if doc is None:
            continue
        for image in doc.get("images", []):
            fp = str(image.get("fingerprint", "")).upper()
            for function in image.get("functions", []):
                if function.get("supplementary_bytes_counted", 0) <= 0:
                    continue
                for lo, hi in function.get("ranges", []):
                    occupied.setdefault(fp, set()).update(range(int(lo), int(hi), 4))
    add_ranges(entry_fragments, "fragments")
    add_ranges(pointer_root_boundaries, "candidates")

    inventory = {str(row.get("fingerprint", "")).upper(): row
                 for row in spu.get("images", []) if row.get("kind") == "elf"}
    cfg_rows = {str(row.get("fingerprint", "")).upper(): row
                 for row in all_roots_cfg.get("images", []) if row.get("kind") == "elf"}
    rows = report.get("images")
    if not isinstance(rows, list):
        raise CoverageError("SPU ila fragment image rows are malformed")
    by_fp = {str(row.get("fingerprint", "")).upper(): row for row in rows}
    if len(by_fp) != len(rows) or by_fp.keys() != inventory.keys() or by_fp.keys() != cfg_rows.keys():
        raise CoverageError("SPU ila fragment report does not cover the ELF registry exactly")
    total_addresses: set[tuple[str, int]] = set()
    total_sites = total_roots = closed_roots = 0
    for fp, image in by_fp.items():
        if image.get("source_sha256") != inventory[fp].get("sha256") or image.get("source_sha256") != cfg_rows[fp].get("source_sha256"):
            raise CoverageError(f"SPU ila fragment ELF identity mismatch for {fp}")
        addresses = image.get("unique_reachable_unowned_instruction_addresses")
        roots = image.get("roots")
        sites = image.get("sites")
        if (not isinstance(addresses, list)
                or any(not isinstance(a, int) or a < 0 or a % 4 for a in addresses)
                or addresses != sorted(set(addresses))
                or image.get("unique_reachable_unowned_instruction_bytes") != len(addresses) * 4
                or not isinstance(roots, list) or not isinstance(sites, list)
                or image.get("function_boundaries_promoted") != 0):
            raise CoverageError(f"invalid SPU ila fragment accounting for {fp}")
        root_union: set[int] = set()
        root_targets: set[int] = set()
        for row in roots:
            counted = row.get("counted_reachable_unowned_instruction_addresses", [])
            if (not isinstance(counted, list)
                    or any(not isinstance(a, int) or a < 0 or a % 4 for a in counted)
                    or counted != sorted(set(counted))
                    or row.get("counted_bytes") != len(counted) * 4
                    or (counted and row.get("closed") is not True)):
                raise CoverageError(f"invalid SPU ila root fragment for {fp}")
            root_union.update(counted)
            target = row.get("target")
            if not isinstance(target, int) or target < 0 or target % 4:
                raise CoverageError(f"invalid SPU ila fragment root target for {fp}")
            root_targets.add(target)
            closed_roots += int(row.get("closed") is True)
        for site in sites:
            if (not isinstance(site, dict) or site.get("target") not in root_targets
                    or not isinstance(site.get("branch"), int)
                    or site.get("kind") not in {"bi", "bid", "bihz", "bihnz"}):
                raise CoverageError(f"invalid SPU ila indirect-branch site for {fp}")
        total_sites += len(sites)
        total_roots += len(roots)
        if root_union != set(addresses):
            raise CoverageError(f"SPU ila root/image address unions disagree for {fp}")
        if root_union & occupied.get(fp, set()):
            raise CoverageError(f"SPU ila fragments overlap previously counted evidence for {fp}")
        total_addresses.update((fp, address) for address in root_union)

    new_bytes = len(total_addresses) * 4
    declared = report.get("summary", {})
    if (declared.get("exact_ila_indirect_branch_sites") != total_sites
            or declared.get("unique_unowned_roots") != total_roots
            or declared.get("closed_root_fragments") != closed_roots
            or declared.get("reachable_unowned_instruction_count") != len(total_addresses)
            or declared.get("reachable_unowned_instruction_bytes") != new_bytes
            or declared.get("function_boundaries_promoted") != 0
            or declared.get("raw_jobs_included") != 0):
        raise CoverageError("SPU ila fragment summary disagrees with image rows or violates limits")
    scanned = byte_coverage.get("elf", {}).get("scanned_bytes")
    if (not isinstance(scanned, int) or not isinstance(prior_union_bytes, int)
            or prior_union_bytes < 0 or prior_union_bytes + new_bytes > scanned):
        raise CoverageError("SPU ila fragment union exceeds scanned executable bytes")
    return {
        "exact_ila_indirect_branch_sites": declared.get("exact_ila_indirect_branch_sites"),
        "unique_unowned_roots": declared.get("unique_unowned_roots"),
        "closed_root_fragments": declared.get("closed_root_fragments"),
        "reachable_unowned_instruction_bytes": new_bytes,
        "prior_supplementary_instruction_evidence_union_bytes": prior_union_bytes,
        "supplementary_instruction_evidence_union_with_ila_fragments_bytes": prior_union_bytes + new_bytes,
        "supplementary_instruction_evidence_union_with_ila_fragments_percent_of_scanned_elf_bytes": round(
            100 * (prior_union_bytes + new_bytes) / scanned, 6),
        "function_boundaries_promoted": 0,
        "interpretation": "New reachable instruction fragments from exact adjacent ila/indirect-branch pairs, deduplicated against prior CFG, direct-flow, recovered-body, entry-fragment, and pointer-root evidence; no function boundary is promoted.",
    }


def summarize_spu_linear_flow_bodies(
    report: dict[str, Any], inputs: dict[str, str],
    spu_inventory: dict[str, Any],
    byte_coverage: dict[str, Any] | None,
    candidate_cfg_closure: dict[str, Any] | None,
    direct_flow_target_bytes: dict[str, Any] | None,
) -> dict[str, Any]:
    """Report independently validated bodies without promoting canonical boundaries.

    These Ghidra-recovered bodies come from provisional roots. Keep
    their byte count separate from confirmed function-body coverage, and reject
    overlap with any previously reported CFG or direct-flow instruction bytes.
    """
    if (report.get("schema") != "lbpk.spu-linear-flow-bodies.v1"
            or byte_coverage is None or candidate_cfg_closure is None
            or direct_flow_target_bytes is None):
        raise CoverageError("SPU linear-flow bodies require hash-joined ELF and supplementary evidence")
    report_inputs = report.get("inputs", {})
    if (report_inputs.get("registry_sha256") != inputs.get("spu_registry")
            or report_inputs.get("candidate_cfg_closure_sha256") != inputs.get("spu_candidate_cfg_closure")
            or report_inputs.get("root_candidate_report_sha256",
                                 report_inputs.get("linear_flow_root_report_sha256"))
            != inputs.get("spu_linear_flow_roots")
            or report_inputs.get("body_audit_script_sha256") != inputs.get("spu_linear_flow_bodies_validator")
            or candidate_cfg_closure.get("schema") != "lbpk.spu-candidate-body-cfg-closure.v1"
            or report_inputs.get("range_manifest_sha256") != candidate_cfg_closure.get(
                "saved_ghidra_range_manifest_sha256")
            or direct_flow_target_bytes.get("schema") != "lbpk.spu-direct-flow-target-bytes.v1"
            or direct_flow_target_bytes.get("inputs", {}).get("candidate_cfg_closure_sha256")
            != inputs.get("spu_candidate_cfg_closure")
            or direct_flow_target_bytes.get("inputs", {}).get("range_manifest_sha256")
            != report_inputs.get("range_manifest_sha256")
            or direct_flow_target_bytes.get("inputs", {}).get("all_roots_cfg_sha256")
            != inputs.get("spu_all_roots_cfg")):
        raise CoverageError("SPU linear-flow body report is stale or joined to different source evidence")

    candidates_by_image: dict[str, list[list[int]]] = {}
    for candidate in candidate_cfg_closure.get("candidates", []):
        fingerprint = str(candidate.get("fingerprint", "")).upper()
        candidates_by_image.setdefault(fingerprint, []).extend(candidate.get("ranges", []))
    direct_addresses: dict[str, set[int]] = {}
    for image in direct_flow_target_bytes.get("images", []):
        fingerprint = str(image.get("fingerprint", "")).upper()
        direct_addresses.setdefault(fingerprint, set()).update(
            int(address) for field in ("new_instruction_addresses", "new_reachable_unowned_instruction_addresses")
            for address in image.get(field, []))

    inventory_by_image = {str(row.get("fingerprint", "")).upper(): row
                           for row in spu_inventory.get("images", [])
                           if row.get("kind") == "elf"}
    saved_by_image = {str(row.get("fingerprint", "")).upper(): row
                      for row in report.get("images", [])}
    total_bytes = total_functions = confirmed_boundaries = confirmed_boundary_bytes = 0
    seen_ranges: dict[str, list[list[int]]] = {}
    for fingerprint, image in saved_by_image.items():
        inventory_row = inventory_by_image.get(fingerprint)
        if (not isinstance(image.get("image_sha256"), str) or inventory_row is None
                or inventory_row.get("sha256") != image.get("image_sha256")):
            raise CoverageError(f"SPU linear-flow image hash does not match the inventory: {fingerprint}")
        for function in image.get("functions", []):
            counted = function.get("supplementary_bytes_counted", 0)
            if not isinstance(counted, int) or counted < 0:
                raise CoverageError("SPU linear-flow body byte count is invalid")
            if not counted:
                continue
            ranges = function.get("ranges", [])
            entry = function.get("entry")
            body_bytes = sum(int(hi) - int(lo) for lo, hi in ranges)
            if (not isinstance(entry, int) or not ranges or entry != ranges[0][0]
                    or body_bytes != counted or function.get("boundary_checks_pass") is not True
                    or function.get("cfg_closure", {}).get("closed") is not True
                    or function.get("ghidra_cfg_body_complete") is not True
                    or function.get("saved_body_overlap_bytes") != 0
                    or function.get("body_starts_at_entry") is not True
                    or function.get("body_contains_pre_entry_bytes") is not False
                    or function.get("overlap_with_other_recovered_candidate") is True):
                raise CoverageError("counted SPU linear-flow body failed its recorded boundary/CFG checks")
            internal_calls = function.get("recursive_call_sources_in_body", [])
            root_evidence = function.get("root_evidence", {})
            if (not isinstance(internal_calls, list)
                    or internal_calls != sorted(set(internal_calls))
                    or any(not isinstance(source, int)
                           or not any(int(lo) <= source < int(hi) for lo, hi in ranges)
                           for source in internal_calls)
                    or root_evidence.get("address") != entry):
                raise CoverageError("SPU recursive-call boundary evidence is malformed")
            should_confirm = bool(internal_calls)
            if function.get("self_recursive_function_boundary_confirmed") is not should_confirm:
                raise CoverageError("SPU recursive-call boundary status disagrees with callsite evidence")
            if should_confirm:
                edge_sources = {edge.get("source") for edge in root_evidence.get("incoming_edges", [])
                                if edge.get("source_mnemonic") in {"brsl", "brasl"}
                                and edge.get("root_prologue_offset_bytes", 99) <= 4}
                if not set(internal_calls).issubset(edge_sources):
                    raise CoverageError("SPU recursive-call boundary lacks a direct call edge at the entry")
                confirmed_boundaries += 1
                confirmed_boundary_bytes += body_bytes
            old_ranges = candidates_by_image.get(fingerprint, []) + seen_ranges.setdefault(fingerprint, [])
            if any(max(int(lo), int(old_lo)) < min(int(hi), int(old_hi))
                   for lo, hi in ranges for old_lo, old_hi in old_ranges):
                raise CoverageError("SPU linear-flow bodies overlap previously counted CFG candidates")
            if any(int(lo) <= address < int(hi)
                   for lo, hi in ranges for address in direct_addresses.get(fingerprint, set())):
                raise CoverageError("SPU linear-flow bodies overlap previously counted direct-flow bytes")
            seen_ranges[fingerprint].extend(ranges)
            total_bytes += counted
            total_functions += 1

    declared = report.get("summary", {})
    if (declared.get("supplementary_function_body_bytes") != total_bytes
            or declared.get("functions_passing_boundary_and_cfg_checks") != total_functions
            or declared.get("supplementary_function_boundaries_confirmed_by_in_body_call") != confirmed_boundaries
            or declared.get("supplementary_bytes_with_confirmed_function_boundary") != confirmed_boundary_bytes
            or declared.get("canonical_function_boundaries_promoted") != 0
            or declared.get("canonical_function_body_bytes_added") != 0):
        raise CoverageError("SPU linear-flow body summary disagrees with validated image rows")
    scanned = byte_coverage.get("elf", {}).get("scanned_bytes")
    canonical = byte_coverage.get("elf", {}).get("ghidra_function_body_union_bytes")
    candidate_union = candidate_cfg_closure.get("summary", {}).get(
        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments")
    direct_new_bytes = 0
    for image in direct_flow_target_bytes.get("images", []):
        addresses = image.get("new_reachable_unowned_instruction_addresses", [])
        if (not isinstance(addresses, list)
                or not all(isinstance(address, int) and address >= 0 and address % 4 == 0
                           for address in addresses)
                or len(addresses) != len(set(addresses))):
            raise CoverageError("SPU direct-flow supplementary address set is malformed")
        direct_new_bytes += 4 * len(addresses)
    if (not isinstance(scanned, int) or not isinstance(canonical, int)
            or not isinstance(candidate_union, int) or candidate_union < canonical
            or candidate_union + direct_new_bytes + total_bytes > scanned):
        raise CoverageError("SPU linear-flow body bytes exceed executable ELF bytes")
    combined_evidence_bytes = candidate_union + direct_new_bytes + total_bytes
    return {
        "validated_supplementary_function_bodies": total_functions,
        "validated_supplementary_function_body_bytes": total_bytes,
        "supplementary_function_boundaries_confirmed_by_in_body_call": confirmed_boundaries,
        "supplementary_function_body_bytes_with_confirmed_boundary": confirmed_boundary_bytes,
        "separate_from_canonical_ghidra_function_body_union_bytes": canonical,
        "canonical_function_boundaries_promoted": 0,
        "canonical_function_body_bytes_added": 0,
        "percent_of_scanned_elf_bytes_if_counted_as_bodies": round(100 * total_bytes / scanned, 6),
        "disjoint_supplementary_instruction_evidence_union_bytes": combined_evidence_bytes,
        "disjoint_supplementary_instruction_evidence_union_percent_of_scanned_elf_bytes": round(
            100 * combined_evidence_bytes / scanned, 6),
        "interpretation": "Ghidra-recovered bodies from provisional linear-flow or initializer-table roots, boundary/CFG checked and disjoint from existing supplementary CFG and direct-flow evidence; reported separately and excluded from canonical function coverage.",
    }


def summarize_spu_linear_flow_entry_fragments(
    report: dict[str, Any], inputs: dict[str, str],
    primary_cfg: dict[str, Any] | None,
    primary_direct: dict[str, Any] | None,
    body_summary: dict[str, Any] | None,
    byte_coverage: dict[str, Any] | None,
) -> dict[str, Any]:
    """Validate disjoint, hash-pinned SPU entry instruction fragments."""
    if (report.get("schema") != "lbpk.spu-linear-flow-entry-fragments.v1"
            or primary_cfg is None or primary_direct is None or body_summary is None
            or byte_coverage is None):
        raise CoverageError("SPU entry fragments require their body, CFG, direct-flow, and ELF evidence")
    report_inputs = report.get("inputs", {})
    expected = {
        "prior_ghidra_body_report_sha256": inputs.get("spu_linear_flow_bodies"),
        "root_report_sha256": inputs.get("spu_linear_flow_roots"),
        "inventory_sha256": inputs.get("spu"),
        "primary_cfg_sha256": inputs.get("spu_candidate_cfg_closure"),
        "primary_direct_flow_sha256": inputs.get("spu_direct_flow_target_bytes"),
        "validator_sha256": inputs.get("spu_linear_flow_entry_fragments_validator"),
    }
    if any(value is None or report_inputs.get(key) != value
           for key, value in expected.items()):
        raise CoverageError("SPU entry-fragment report is stale or joined to different evidence")
    if report.get("summary", {}).get("function_boundaries_promoted") != 0:
        raise CoverageError("SPU entry-fragment report must not promote function boundaries")

    primary_ranges: dict[str, list[tuple[int, int]]] = {}
    for collection in ("candidates", "partial_subbodies", "branch_target_fragments",
                       "code_initialized_entry_fragments"):
        for row in primary_cfg.get(collection, []):
            fp = str(row.get("fingerprint", "")).upper()
            for lo, hi in row.get("ranges", []):
                primary_ranges.setdefault(fp, []).append((int(lo), int(hi)))
    primary_words: dict[str, set[int]] = {}
    for image in primary_direct.get("images", []):
        fp = str(image.get("fingerprint", "")).upper()
        primary_words.setdefault(fp, set()).update(
            int(address) for field in ("new_instruction_addresses",
                                       "new_reachable_unowned_instruction_addresses")
            for address in image.get(field, []))

    fragments = report.get("fragments")
    if not isinstance(fragments, list):
        raise CoverageError("SPU entry-fragment rows are missing")
    seen: dict[str, list[tuple[int, int]]] = {}
    total_bytes = total_instructions = 0
    for row in fragments:
        fp, entry = str(row.get("fingerprint", "")).upper(), row.get("entry")
        ranges = row.get("ranges")
        if (not fp or not isinstance(entry, int) or not isinstance(ranges, list)
                or len(ranges) != 1 or not isinstance(ranges[0], list)
                or len(ranges[0]) != 2 or not all(isinstance(value, int) for value in ranges[0])):
            raise CoverageError("SPU entry-fragment identity or range is malformed")
        lo, hi = ranges[0]
        size = hi - lo
        if (lo != entry or lo < 0 or lo % 4 or hi % 4 or size <= 0
                or row.get("bytes") != size or row.get("instruction_count") != size // 4
                or row.get("ghidra_cfg_body_complete") is not True
                or row.get("full_body_local_cfg", {}).get("closed") is not True
                or row.get("evidence_limit") != "instruction bytes only; does not establish a function boundary"):
            raise CoverageError("SPU entry-fragment evidence or byte count is invalid")
        branch = row.get("incoming_branch", {})
        if (branch.get("mnemonic") != "br" or branch.get("target") != entry
                or not isinstance(branch.get("source"), int)
                or not isinstance(branch.get("word_be"), str)):
            raise CoverageError("SPU entry-fragment lacks its exact unconditional branch evidence")
        full_ranges = row.get("full_body_ranges", [])
        if not any(int(body_lo) <= lo and hi <= int(body_hi)
                   for body_lo, body_hi in full_ranges):
            raise CoverageError("SPU entry fragment is outside its saved Ghidra body")
        interval = (lo, hi)
        if any(intervals_overlap(interval, prior) for prior in primary_ranges.get(fp, [])):
            raise CoverageError("SPU entry fragment overlaps primary CFG evidence")
        if any(lo <= address < hi for address in primary_words.get(fp, set())):
            raise CoverageError("SPU entry fragment overlaps primary direct-flow evidence")
        if any(intervals_overlap(interval, prior) for prior in seen.get(fp, [])):
            raise CoverageError("SPU entry fragments overlap one another")
        seen.setdefault(fp, []).append(interval)
        total_bytes += size
        total_instructions += size // 4

    summary = report.get("summary", {})
    if (summary.get("fragment_count") != len(fragments)
            or summary.get("instruction_count") != total_instructions
            or summary.get("instruction_bytes") != total_bytes):
        raise CoverageError("SPU entry-fragment report summary does not reconcile")
    scanned = byte_coverage.get("elf", {}).get("scanned_bytes")
    union = body_summary.get("disjoint_supplementary_instruction_evidence_union_bytes")
    if (not isinstance(scanned, int) or not isinstance(union, int)
            or union + total_bytes > scanned):
        raise CoverageError("SPU entry fragments exceed scanned ELF instruction bytes")
    return {
        "validated_instruction_fragments": len(fragments),
        "validated_instruction_fragment_instructions": total_instructions,
        "validated_instruction_fragment_bytes": total_bytes,
        "function_boundaries_promoted": 0,
        "disjoint_supplementary_instruction_evidence_union_bytes": union + total_bytes,
        "disjoint_supplementary_instruction_evidence_union_percent_of_scanned_elf_bytes": round(
            100 * (union + total_bytes) / scanned, 6),
    }


def summarize_spu_pointer_root_boundaries(
    report: dict[str, Any], inputs: dict[str, str],
    primary_cfg: dict[str, Any] | None,
    primary_direct: dict[str, Any] | None,
) -> dict[str, Any]:
    """Report exact .ctors/.dtors roots with complete local CFG body evidence."""
    if (report.get("schema") != "lbpk.spu-pointer-root-boundaries.v1"
            or primary_cfg is None or primary_direct is None):
        raise CoverageError("SPU pointer-root boundaries require primary CFG and direct-flow evidence")
    hashes = report.get("inputs", {})
    expected = {
        "inventory_sha256": inputs.get("spu"),
        "pointer_tables_sha256": inputs.get("spu_function_pointer_tables"),
        "pointer_bodies_sha256": inputs.get("spu_function_pointer_bodies"),
        "primary_cfg_sha256": inputs.get("spu_candidate_cfg_closure"),
        "primary_direct_flow_sha256": inputs.get("spu_direct_flow_target_bytes"),
        "validator_sha256": inputs.get("spu_pointer_root_boundaries_validator"),
    }
    if any(value is None or hashes.get(key) != value for key, value in expected.items()):
        raise CoverageError("SPU pointer-root boundary report is stale or joined to different source evidence")
    summary = report.get("summary", {})
    if summary.get("canonical_function_boundaries_promoted") != 0:
        raise CoverageError("SPU pointer-root boundaries must remain supplementary")

    cfg_ranges: dict[str, list[tuple[int, int]]] = {}
    for collection in ("candidates", "partial_subbodies", "branch_target_fragments",
                       "code_initialized_entry_fragments"):
        for row in primary_cfg.get(collection, []):
            cfg_ranges.setdefault(str(row.get("fingerprint", "")).upper(), []).extend(
                (int(lo), int(hi)) for lo, hi in row.get("ranges", []))
    direct_words: dict[str, set[int]] = {}
    for image in primary_direct.get("images", []):
        direct_words.setdefault(str(image.get("fingerprint", "")).upper(), set()).update(
            int(address) for field in ("new_instruction_addresses",
                                       "new_reachable_unowned_instruction_addresses")
            for address in image.get(field, []))

    candidates = report.get("candidates")
    if not isinstance(candidates, list):
        raise CoverageError("SPU pointer-root boundary candidates are missing")
    seen: dict[str, list[tuple[int, int]]] = {}
    body_bytes = instruction_bytes = new_bytes = 0
    for row in candidates:
        fp, entry = str(row.get("fingerprint", "")).upper(), row.get("entry")
        ranges = row.get("ranges")
        if (not fp or not isinstance(entry, int) or not isinstance(ranges, list) or not ranges
                or not isinstance(row.get("ghidra_function_name"), str)
                or row.get("body_contains_pre_entry_bytes") is not True
                or row.get("saved_body_overlap_bytes") != 0):
            raise CoverageError("SPU pointer-root boundary identity or Ghidra body evidence is invalid")
        normalized: list[tuple[int, int]] = []
        for interval in ranges:
            if (not isinstance(interval, list) or len(interval) != 2
                    or not all(isinstance(value, int) for value in interval)):
                raise CoverageError("SPU pointer-root body range is malformed")
            lo, hi = interval
            if lo < 0 or lo % 4 or hi % 4 or hi <= lo:
                raise CoverageError("SPU pointer-root body range is not aligned and nonempty")
            normalized.append((lo, hi))
        if any(left[1] > right[0] for left, right in zip(normalized, normalized[1:])):
            raise CoverageError("SPU pointer-root body ranges overlap or are unsorted")
        total = sum(hi - lo for lo, hi in normalized)
        if (not any(lo <= entry < hi for lo, hi in normalized)
                or row.get("body_bytes") != total
                or row.get("instruction_count") != total // 4
                or row.get("body_cfg", {}).get("closed") is not True
                or row.get("body_cfg", {}).get("reachable_instructions") != total // 4
                or row.get("evidence") != "exact ELF constructor/destructor pointer, exact Ghidra-recovered entry body, all body words locally decoded and CFG-reachable from the table root; supplementary boundary only"):
            raise CoverageError("SPU pointer-root body lacks a full closed CFG or exact count")
        sites = row.get("table_roots")
        if (not isinstance(sites, list) or not sites
                or any(site.get("section") not in {".ctors", ".dtors", ".init_array",
                                                     ".fini_array", ".preinit_array"}
                       or not isinstance(site.get("slot_address"), int)
                       or site["slot_address"] % 4 for site in sites)):
            raise CoverageError("SPU pointer-root boundary lacks an exact constructor/destructor slot")
        if any(max(interval[0], prior[0]) < min(interval[1], prior[1])
               for interval in normalized for prior in seen.get(fp, [])):
            raise CoverageError("SPU pointer-root function bodies overlap")
        seen.setdefault(fp, []).extend(normalized)
        actual_cfg_overlap = sum(
            4 for address in (a for lo, hi in normalized for a in range(lo, hi, 4))
            if any(lo <= address < hi for lo, hi in cfg_ranges.get(fp, [])))
        actual_direct_overlap = 4 * sum(
            address in direct_words.get(fp, set())
            for lo, hi in normalized for address in range(lo, hi, 4))
        actual_new = total - len({address for lo, hi in normalized for address in range(lo, hi, 4)
                                  if any(lo2 <= address < hi2 for lo2, hi2 in cfg_ranges.get(fp, []))
                                  or address in direct_words.get(fp, set())}) * 4
        if (row.get("primary_cfg_overlap_bytes") != actual_cfg_overlap
                or row.get("primary_direct_flow_overlap_bytes") != actual_direct_overlap
                or row.get("new_disjoint_instruction_bytes") != actual_new):
            raise CoverageError("SPU pointer-root overlap totals disagree with the primary evidence union")
        body_bytes += total
        instruction_bytes += total // 4
        new_bytes += actual_new

    if (summary.get("validated_supplementary_function_boundaries") != len(candidates)
            or summary.get("validated_supplementary_function_body_bytes") != body_bytes
            or summary.get("new_disjoint_instruction_bytes") != new_bytes
            or summary.get("pre_entry_bodies_with_closed_local_cfg") < len(candidates)):
        raise CoverageError("SPU pointer-root boundary aggregates do not reconcile")
    return {
        "validated_supplementary_function_boundaries": len(candidates),
        "validated_supplementary_function_body_bytes": body_bytes,
        "validated_supplementary_function_body_instructions": instruction_bytes,
        "new_disjoint_instruction_bytes": new_bytes,
        "canonical_function_boundaries_promoted": 0,
        "interpretation": "Exact .ctors/.dtors pointer roots with complete locally decoded, CFG-closed Ghidra bodies; supplementary boundaries only. No canonical Ghidra boundary is promoted.",
    }


def combine_supplementary_spu_body_summaries(
    primary_summary: dict[str, Any], primary_report: dict[str, Any],
    additional_summary: dict[str, Any], additional_report: dict[str, Any],
    scanned_bytes: int,
) -> dict[str, Any]:
    """Union independently validated SPU body reports without double counting."""
    primary_ranges: dict[str, list[list[int]]] = {}
    for report, destination in ((primary_report, primary_ranges),
                                (additional_report, {})):
        ranges_by_image = destination
        for image in report.get("images", []):
            fp = str(image.get("fingerprint", "")).upper()
            for fn in image.get("functions", []):
                if fn.get("supplementary_bytes_counted", 0):
                    ranges_by_image.setdefault(fp, []).extend(fn.get("ranges", []))
        if destination is primary_ranges:
            continue
        for fp, ranges in ranges_by_image.items():
            for lo, hi in ranges:
                if any(max(int(lo), int(old_lo)) < min(int(hi), int(old_hi))
                       for old_lo, old_hi in primary_ranges.get(fp, [])):
                    raise CoverageError("SPU supplementary function body reports overlap")
    primary_bytes = primary_summary["validated_supplementary_function_body_bytes"]
    additional_bytes = additional_summary["validated_supplementary_function_body_bytes"]
    primary_base = primary_summary["disjoint_supplementary_instruction_evidence_union_bytes"] - primary_bytes
    additional_base = additional_summary["disjoint_supplementary_instruction_evidence_union_bytes"] - additional_bytes
    if primary_base != additional_base:
        raise CoverageError("SPU supplementary body reports use different base evidence unions")
    total_bytes = primary_bytes + additional_bytes
    total_union = primary_base + total_bytes
    if total_union > scanned_bytes:
        raise CoverageError("combined SPU supplementary bodies exceed scanned executable bytes")
    combined = dict(primary_summary)
    combined["validated_supplementary_function_bodies"] += additional_summary[
        "validated_supplementary_function_bodies"]
    combined["validated_supplementary_function_body_bytes"] = total_bytes
    combined["supplementary_function_boundaries_confirmed_by_in_body_call"] += additional_summary[
        "supplementary_function_boundaries_confirmed_by_in_body_call"]
    combined["supplementary_function_body_bytes_with_confirmed_boundary"] += additional_summary[
        "supplementary_function_body_bytes_with_confirmed_boundary"]
    combined["percent_of_scanned_elf_bytes_if_counted_as_bodies"] = round(
        100 * total_bytes / scanned_bytes, 6)
    combined["disjoint_supplementary_instruction_evidence_union_bytes"] = total_union
    combined["disjoint_supplementary_instruction_evidence_union_percent_of_scanned_elf_bytes"] = round(
        100 * total_union / scanned_bytes, 6)
    combined["validated_body_report_count"] = 2
    return combined


def add_spu_bodies_to_primary_evidence_union(
    body_report: dict[str, Any], body_summary: dict[str, Any],
    primary_cfg: dict[str, Any], primary_direct: dict[str, Any],
    primary_union_bytes: int, scanned_bytes: int,
) -> dict[str, Any]:
    """Join separately hash-validated SPU bodies to a newer evidence union.

    The body's own provenance CFG can be older/different from the primary CFG
    as long as it was independently validated first. Recheck its ranges against
    every primary CFG fragment and direct-flow word before extending the union.
    """
    primary_ranges: dict[str, list[tuple[int, int]]] = {}
    for collection in ("candidates", "partial_subbodies", "branch_target_fragments",
                       "code_initialized_entry_fragments"):
        for row in primary_cfg.get(collection, []):
            fp = str(row.get("fingerprint", "")).upper()
            for interval in row.get("ranges", []):
                if (not isinstance(interval, list) or len(interval) != 2
                        or not all(isinstance(value, int) for value in interval)):
                    raise CoverageError("primary SPU CFG has malformed candidate ranges")
                lo, hi = interval
                if lo < 0 or lo % 4 or hi <= lo or hi % 4:
                    raise CoverageError("primary SPU CFG has invalid candidate ranges")
                primary_ranges.setdefault(fp, []).append((lo, hi))
    direct_addresses: dict[str, set[int]] = {}
    for image in primary_direct.get("images", []):
        fp = str(image.get("fingerprint", "")).upper()
        words = direct_addresses.setdefault(fp, set())
        for field in ("new_instruction_addresses", "new_reachable_unowned_instruction_addresses"):
            values = image.get(field, [])
            if not isinstance(values, list) or any(
                    not isinstance(value, int) or value < 0 or value % 4 for value in values):
                raise CoverageError("primary SPU direct-flow report has malformed word addresses")
            words.update(values)

    body_bytes = body_summary.get("validated_supplementary_function_body_bytes")
    if not isinstance(body_bytes, int) or body_bytes < 0:
        raise CoverageError("validated SPU supplementary body byte count is invalid")
    for image in body_report.get("images", []):
        fp = str(image.get("fingerprint", "")).upper()
        for function in image.get("functions", []):
            if function.get("supplementary_bytes_counted", 0) <= 0:
                continue
            for interval in function.get("ranges", []):
                lo, hi = interval
                if any(max(lo, old_lo) < min(hi, old_hi)
                       for old_lo, old_hi in primary_ranges.get(fp, [])):
                    raise CoverageError("SPU supplementary body overlaps the primary CFG evidence union")
                if any(lo <= address < hi for address in direct_addresses.get(fp, set())):
                    raise CoverageError("SPU supplementary body overlaps primary direct-flow evidence")
    union_bytes = primary_union_bytes + body_bytes
    if union_bytes > scanned_bytes:
        raise CoverageError("SPU supplementary bodies exceed scanned executable bytes")
    combined = dict(body_summary)
    combined["disjoint_supplementary_instruction_evidence_union_bytes"] = union_bytes
    combined["disjoint_supplementary_instruction_evidence_union_percent_of_scanned_elf_bytes"] = round(
        100 * union_bytes / scanned_bytes, 6)
    combined["joined_to_primary_evidence_union"] = True
    return combined

def summarize_ppu_reachable_indirect_switches(
    report: dict[str, Any], inputs: dict[str, str], listing: dict[str, Any],
    ppu_structural_gaps: dict[str, Any] | None,
    ppu_generated_unclassified_cfg: dict[str, Any] | None,
    ppu_bounded_switch_reachability: dict[str, Any] | None,
) -> dict[str, Any]:
    """Validate byte evidence extended from already-reachable PPU bctr sites."""
    if (ppu_structural_gaps is None or ppu_generated_unclassified_cfg is None
            or ppu_bounded_switch_reachability is None):
        raise CoverageError("reachable PPU indirect switches require the gap, primary CFG, and bounded-switch reports")
    if report.get("schema") != "lbpk.ppu-reachable-indirect-switches.v1":
        raise CoverageError("unsupported reachable PPU indirect-switch report")
    hashes = report.get("inputs", {})
    expected_hashes = {
        "elf_sha256": ppu_structural_gaps.get("input_hashes", {}).get("elf_sha256"),
        "primary_cfg_sha256": inputs.get("ppu_generated_unclassified_cfg"),
        "prior_switch_sha256": inputs.get("ppu_bounded_switch_reachability"),
        "ghidra_listing_sha256": inputs.get("ghidra_listing"),
        "ghidra_functions_sha256": inputs.get("ghidra"),
        "validator_sha256": inputs.get("ppu_reachable_indirect_switches_validator"),
        "bounded_switch_validator_sha256": inputs.get("ppu_bounded_switch_validator"),
        "rizin_binary_sha256": inputs.get("ppu_rizin_binary"),
    }
    if any(value is None or hashes.get(key) != value for key, value in expected_hashes.items()):
        raise CoverageError("reachable PPU indirect-switch report is stale or joined to different source evidence")

    summary = report.get("summary", {})
    if summary.get("canonical_function_boundaries_promoted") != 0:
        raise CoverageError("reachable PPU indirect-switch report must not promote function boundaries")
    primary_cfg = ppu_generated_unclassified_cfg.get("summary", {}).get(
        "all_three_decoder_addresses", [])
    prior_switch = ppu_bounded_switch_reachability
    primary_addresses = {int(value, 16) if isinstance(value, str) else value
                         for value in primary_cfg}
    prior_addresses = {int(value, 16) for value in prior_switch.get(
        "all_three_decoder_addresses", [])}
    prior_table_addresses = {int(value, 16) for value in prior_switch.get(
        "table_data_addresses", [])}
    reachable_roots = report.get("reachable_dispatch_sites")
    nested_roots = report.get("nested_dispatch_sites")
    if (not isinstance(reachable_roots, list) or not isinstance(nested_roots, list)
            or reachable_roots != sorted(set(reachable_roots))
            or nested_roots != sorted(set(nested_roots))):
        raise CoverageError("reachable PPU switch root sets are malformed")
    reachable_root_set = {int(value, 16) for value in reachable_roots}
    nested_root_set = {int(value, 16) for value in nested_roots}
    accepted_candidates = {
        int(row["dispatch_pc"], 16) for row in report.get("dispatch_candidates", [])
        if row.get("status") == "accepted"
    }
    if (not reachable_root_set <= primary_addresses
            or accepted_candidates != reachable_root_set):
        raise CoverageError("indirect-switch roots are not grounded in prior CFG paths")

    tables = report.get("switch_tables")
    if not isinstance(tables, list):
        raise CoverageError("reachable PPU indirect-switch table list is missing")
    table_pcs = [int(table["dispatch_pc"], 16) for table in tables]
    if len(table_pcs) != len(set(table_pcs)):
        raise CoverageError("reachable PPU indirect-switch table dispatches are duplicated")
    table_data: set[int] = set()
    target_addresses: set[int] = set()
    for table in tables:
        try:
            entries = table["entries"]
            declared_count = table["entry_count"]
            slot_addresses = {int(value, 16) for value in table["table_data_addresses"]}
        except (KeyError, TypeError, ValueError) as exc:
            raise CoverageError("malformed reachable PPU switch table") from exc
        if (declared_count != len(entries) or len(slot_addresses) != len(entries)
                or any(int(entry["index"]) != index for index, entry in enumerate(entries))):
            raise CoverageError("reachable PPU switch table entry counts do not reconcile")
        table_data.update(slot_addresses)
        target_addresses.update(int(entry["target"], 16) for entry in entries)
    if (summary.get("accepted_reachable_bounded_switches") != len(reachable_root_set)
            or summary.get("nested_bounded_switches") != len(nested_root_set)
            or summary.get("validated_switch_tables_total") != len(tables)
            or summary.get("validated_switch_target_instruction_count") != len(target_addresses)):
        raise CoverageError("reachable PPU switch table aggregates do not reconcile")
    if report.get("new_table_data_addresses") != [f"0x{x:08X}" for x in sorted(table_data - prior_table_addresses)]:
        raise CoverageError("reachable PPU switch table data does not reconcile with the prior table union")

    instructions = report.get("new_instruction_addresses")
    if (not isinstance(instructions, list)
            or instructions != sorted(set(instructions))
            or any(not re.fullmatch(r"0x[0-9A-F]{8}", value) for value in instructions)):
        raise CoverageError("reachable PPU indirect-switch instruction addresses are malformed")
    instruction_set = {int(value, 16) for value in instructions}
    if (instruction_set & (primary_addresses | prior_addresses)
            or instruction_set & table_data):
        raise CoverageError("reachable PPU indirect-switch instructions overlap prior evidence or table data")
    if not nested_root_set <= (instruction_set | primary_addresses | prior_addresses):
        raise CoverageError("nested switch dispatch is not reached through verified instruction evidence")
    if (summary.get("new_disjoint_instruction_count") != len(instruction_set)
            or summary.get("new_disjoint_instruction_bytes") != 4 * len(instruction_set)
            or summary.get("new_disjoint_unclassified_table_data_bytes")
            != 4 * len(table_data - prior_table_addresses)):
        raise CoverageError("reachable PPU indirect-switch byte counts do not reconcile")

    unclassified = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                          for row in listing.get("ranges", {}).get("unclassified", []))
    defined_data = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                          for row in listing.get("ranges", {}).get("defined_data", []))
    saved_instructions = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                                for row in listing.get("ranges", {}).get("instructions", []))
    for pc in instruction_set:
        if not any(lo <= pc and pc + 4 <= hi for lo, hi in unclassified):
            raise CoverageError("new indirect-switch instruction is outside unclassified PPU bytes")
    newly_classified_table_data = 0
    for pc in table_data - prior_table_addresses:
        if any(lo <= pc < hi and pc + 4 > lo for lo, hi in saved_instructions):
            raise CoverageError("indirect-switch table overlaps saved Ghidra instruction bytes")
        if any(lo <= pc and pc + 4 <= hi for lo, hi in defined_data):
            continue
        if not any(lo <= pc and pc + 4 <= hi for lo, hi in unclassified):
            raise CoverageError("indirect-switch table word is neither defined data nor unclassified")
        newly_classified_table_data += 4

    ranges = report.get("new_instruction_ranges", [])
    flattened: list[int] = []
    for row in ranges:
        start, end = int(row["start"], 16), int(row["end_exclusive"], 16)
        if (start % 4 or end <= start or end % 4
                or row.get("instruction_count") != (end - start) // 4
                or row.get("byte_count") != end - start):
            raise CoverageError("reachable PPU indirect-switch instruction range is malformed")
        flattened.extend(range(start, end, 4))
    if flattened != sorted(instruction_set):
        raise CoverageError("reachable PPU indirect-switch ranges do not match exact addresses")

    rizin = report.get("rizin_crosscheck", {})
    if (summary.get("rizin_verified_new_and_target_words") != rizin.get("candidate_instructions")
            or summary.get("capstone_verified_new_and_target_words")
            != summary.get("rizin_verified_new_and_target_words")
            or rizin.get("verified_bytes") != 4 * len(instruction_set | target_addresses)):
        raise CoverageError("indirect-switch independent decoder counts do not reconcile")
    return {
        "reachable_bounded_switch_count": len(reachable_root_set),
        "nested_bounded_switch_count": len(nested_root_set),
        "validated_switch_table_count": len(tables),
        "new_disjoint_instruction_count": len(instruction_set),
        "new_disjoint_instruction_bytes": len(instruction_set) * 4,
        "rizin_verified_new_and_target_words": summary.get(
            "rizin_verified_new_and_target_words"),
        "newly_classified_unclassified_table_data_bytes": newly_classified_table_data,
        "canonical_function_boundaries_promoted": 0,
        "interpretation": report.get("interpretation_limit"),
    }


def summarize_ppu_supplementary_boundaries(
    report: dict[str, Any], inputs: dict[str, str], listing: dict[str, Any],
    ghidra: dict[str, Any], ppu_structural_gaps: dict[str, Any] | None,
    ppu_generated_unclassified_cfg: dict[str, Any] | None,
    ppu_bounded_switch_reachability: dict[str, Any] | None,
    generated_starts: set[int],
) -> dict[str, Any]:
    """Validate separately reported PPU body candidates and their CFG evidence."""
    if ppu_structural_gaps is None or ppu_generated_unclassified_cfg is None \
            or ppu_bounded_switch_reachability is None:
        raise CoverageError("supplementary PPU boundaries require the hash-joined gap, generated-CFG, and bounded-switch reports")
    if report.get("schema") != "lbpk.ppu-supplementary-function-boundaries.v1":
        raise CoverageError("unsupported supplementary PPU function-boundary report")
    hashes = report.get("input_hashes", {})
    expected_hashes = {
        "elf_sha256": ppu_structural_gaps.get("input_hashes", {}).get("elf_sha256"),
        "ghidra_function_inventory_sha256": inputs.get("ghidra"),
        "ghidra_listing_ranges_sha256": inputs.get("ghidra_listing"),
        "bounded_switch_report_sha256": inputs.get("ppu_bounded_switch_reachability"),
        "detector_candidates_sha256": inputs.get("ppu_detector_candidates"),
        "project_decoder_sha256": ppu_structural_gaps.get("input_hashes", {}).get(
            "project_ppu_decoder_sha256"),
        "switch_audit_sha256": inputs.get("ppu_bounded_switch_validator"),
        "boundary_audit_sha256": inputs.get("ppu_supplementary_boundaries_validator"),
        "rizin_binary_sha256": inputs.get("ppu_rizin_binary"),
    }
    if any(value is None or hashes.get(key) != value for key, value in expected_hashes.items()):
        raise CoverageError("supplementary PPU boundary report is stale or joined to different source evidence")
    summary = report.get("summary", {})
    categories = report.get("supplementary_function_boundaries", {})
    if (report.get("canonical_function_boundary_promotions") != 0
            or summary.get("canonical_inventory_changed") is not False
            or not isinstance(categories, dict)):
        raise CoverageError("supplementary PPU boundary report promotes canonical inventory changes")
    unclassified = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                          for row in listing.get("ranges", {}).get("unclassified", []))
    bodies = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                    for row in listing.get("ranges", {}).get("function_bodies", []))
    instructions = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                          for row in listing.get("ranges", {}).get("instructions", []))
    ghidra_entries = {int(row["addr"], 0) for row in ghidra.get("functions", [])}
    switch_calls: set[tuple[int, int, int]] = set()
    for root in ppu_bounded_switch_reachability.get("roots", []):
        root_entry = int(root["entry"], 0)
        for call in root.get("reached_callsites", []):
            switch_calls.add((int(call["pc"], 0), int(call["target"], 0), root_entry))
    cfg_addresses = {int(value, 16) if isinstance(value, str) else value
                     for value in ppu_generated_unclassified_cfg.get("summary", {}).get(
                         "all_three_decoder_addresses", [])}
    cfg_addresses.update(int(value, 16) for value in
                         ppu_bounded_switch_reachability.get("all_three_decoder_addresses", []))

    accepted: list[tuple[int, int, str]] = []
    accepted_starts: set[int] = set()
    body_addresses: set[int] = set()
    callsite_count = 0
    by_tier: dict[str, dict[str, int]] = {}
    for tier in ("prologue_backed", "leaf_entry_backed"):
        rows = categories.get(tier)
        if not isinstance(rows, list):
            raise CoverageError(f"supplementary PPU boundary tier is missing: {tier}")
        tier_bytes = 0
        for row in rows:
            try:
                entry, end = int(row["entry"], 0), int(row["end_exclusive"], 0)
                size = row["size_bytes"]
                cfg = row["cfg"]
                decoder = row["decoder_evidence"]
            except (KeyError, TypeError, ValueError) as exc:
                raise CoverageError("malformed supplementary PPU boundary row") from exc
            if (end <= entry or entry % 4 or end % 4 or size != end - entry
                    or size % 4 or row.get("confidence_tier") != tier
                    or row.get("has_exact_ghidra_start") is not False
                    or row.get("overlaps_ghidra_function_body") is not False
                    or row.get("candidate_extent_wholly_ghidra_unclassified") is not True
                    or row.get("canonical_ghidra_inventory_changed") is not False
                    or row.get("external_interior_edges") != []
                    or not isinstance(cfg, dict) or cfg.get("closed") is not True
                    or cfg.get("candidate_instruction_count") != size // 4
                    or cfg.get("reachable_instruction_count") != size // 4
                    or cfg.get("bad_edges") != [] or cfg.get("unreachable_addresses") != []
                    or not isinstance(decoder, dict)
                    or any(decoder.get(key) != size // 4 for key in (
                        "instruction_count", "project_decoder_count", "capstone_count", "rizin_count"))
                    or decoder.get("byte_count") != size
                    or decoder.get("rizin_verified_bytes") != size):
                raise CoverageError("supplementary PPU body lacks closed CFG, decoder, or noncanonical-boundary evidence")
            if entry in ghidra_entries:
                raise CoverageError("supplementary PPU start duplicates a canonical Ghidra entry")
            if entry in accepted_starts:
                raise CoverageError("supplementary PPU function starts are duplicated")
            for ranges in (unclassified,):
                if not any(lo <= entry and end <= hi for lo, hi in ranges):
                    raise CoverageError("supplementary PPU body is not wholly within Ghidra-unclassified memory")
            if any(max(entry, lo) < min(end, hi) for lo, hi in bodies + instructions):
                raise CoverageError("supplementary PPU body overlaps saved Ghidra body/instruction bytes")
            for previous_start, previous_end, _previous_tier in accepted:
                if max(entry, previous_start) < min(end, previous_end):
                    raise CoverageError("supplementary PPU body candidates overlap")
            calls = row.get("verified_call_sites")
            direct_calls = row.get("verified_direct_call_sites")
            if isinstance(calls, list) and calls and direct_calls is None:
                for call in calls:
                    try:
                        key = (int(call["pc"], 0), entry, int(call["root"], 0))
                    except (KeyError, TypeError, ValueError) as exc:
                        raise CoverageError("malformed supplementary PPU callsite provenance") from exc
                    if key not in switch_calls:
                        raise CoverageError("supplementary PPU callsite is absent from bounded-switch reachability")
                    callsite_count += 1
            elif isinstance(direct_calls, list) and direct_calls and calls is None:
                direct_pcs: set[int] = set()
                for call in direct_calls:
                    try:
                        pc, target = int(call["pc"], 0), int(call["target"], 0)
                    except (KeyError, TypeError, ValueError) as exc:
                        raise CoverageError("malformed supplementary PPU direct-call provenance") from exc
                    if pc % 4 or target != entry or pc in direct_pcs:
                        raise CoverageError("supplementary PPU direct callsite is unaligned, duplicated, or targets another entry")
                    direct_pcs.add(pc)
                    callsite_count += 1
            else:
                raise CoverageError("supplementary PPU body must have exactly one nonempty callsite provenance set")
            accepted.append((entry, end, tier))
            accepted_starts.add(entry)
            tier_bytes += size
            body_addresses.update(range(entry, end, 4))
        by_tier[tier] = {"functions": len(rows), "bytes": tier_bytes}
    total_bytes = sum(end - start for start, end, _tier in accepted)
    if (len(accepted) != summary.get("accepted_target_count")
            or total_bytes != summary.get("accepted_body_bytes")
            or by_tier["prologue_backed"]["functions"] != summary.get("prologue_backed_count")
            or by_tier["leaf_entry_backed"]["functions"] != summary.get("leaf_entry_backed_count")
            or len(report.get("rejected_candidates", [])) != summary.get("rejected_target_count")):
        raise CoverageError("supplementary PPU boundary aggregates do not reconcile")
    overlap_bytes = len(body_addresses & cfg_addresses) * 4
    inventory_start_matches = accepted_starts & generated_starts
    return {
        "accepted_supplementary_function_boundaries": len(accepted),
        "accepted_generated_inventory_starts": len(inventory_start_matches),
        "accepted_starts_outside_generated_inventory": len(accepted_starts - generated_starts),
        "accepted_supplementary_body_bytes": total_bytes,
        "by_confidence_tier": by_tier,
        "verified_callsite_count": callsite_count,
        "body_bytes_already_in_verified_cfg_instruction_union": overlap_bytes,
        "new_disjoint_instruction_bytes": total_bytes - overlap_bytes,
        "canonical_function_boundaries_promoted": 0,
        "rejected_candidates": summary.get("rejected_target_count"),
        "interpretation": "Supplementary function-body boundary evidence from exact switch-reachable or raw direct calls, closed CFGs, prologue/leaf checks, and three-decoder ELF byte validation; not merged into canonical Ghidra function ranges.",
    }


def summarize_ppu_hle_stub_boundaries(
    report: dict[str, Any], inputs: dict[str, str], hle: dict[str, Any],
    inventory: dict[str, Any], ghidra: dict[str, Any], listing: dict[str, Any],
    ppu_generated_unclassified_cfg: dict[str, Any] | None,
    ppu_supplementary_boundaries: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate supplementary boundaries for exact ELF HLE-import stubs."""
    if ppu_generated_unclassified_cfg is None:
        raise CoverageError("HLE stub boundaries require the hash-joined generated-root CFG report")
    if report.get("schema") != "lbpk.ppu-hle-stub-boundaries.v1":
        raise CoverageError("unsupported PPU HLE stub-boundary report")
    expected_hashes = {
        "hle_report_sha256": inputs.get("hle"),
        "ppu_inventory_sha256": inputs.get("inventory"),
        "ghidra_function_inventory_sha256": inputs.get("ghidra"),
        "ghidra_listing_sha256": inputs.get("ghidra_listing"),
        "generated_cfg_sha256": inputs.get("ppu_generated_unclassified_cfg"),
        "elf_parser_sha256": inputs.get("ppu_hle_stub_boundaries_elf_parser"),
        "audit_tool_sha256": inputs.get("ppu_hle_stub_boundaries_validator"),
    }
    hashes = report.get("input_hashes", {})
    if any(value is None or hashes.get(key) != value for key, value in expected_hashes.items()):
        raise CoverageError("PPU HLE stub-boundary report is stale or joined to different source evidence")
    if report.get("elf_sha256") != hle.get("sources", {}).get("elf_sha256"):
        raise CoverageError("PPU HLE stub-boundary report and HLE table describe different ELFs")
    if ppu_generated_unclassified_cfg.get("inputs", {}).get("elf_sha256") != report.get("elf_sha256"):
        raise CoverageError("PPU HLE stub-boundary CFG belongs to a different ELF")
    ghidra_starts = {int(row["addr"], 0) for row in ghidra.get("functions", [])}
    generated_starts = address_set(
        [row for row in inventory.get("ppu_functions", [])
         if row.get("generated_definition") is True], "address", "generated PPU functions")
    import_rows = hle.get("import_functions")
    if not isinstance(import_rows, list):
        raise CoverageError("HLE report has no exact import-function rows")
    expected = {int(row["address"], 0): row for row in import_rows
                if row.get("ghidra_exact") is False}
    rows = report.get("boundaries")
    if not isinstance(rows, list) or set(expected) != {
            int(row["address"], 0) for row in rows if isinstance(row, dict) and "address" in row}:
        raise CoverageError("PPU HLE stub report does not cover exactly the non-Ghidra import starts")
    ranges = listing.get("ranges", {})
    def intervals(key: str) -> list[tuple[int, int]]:
        return [(int(row["start"], 0), int(row["end"], 0) + 1)
                for row in ranges.get(key, [])]
    bodies = intervals("function_bodies")
    instructions = intervals("instructions")
    unclassified = intervals("unclassified")
    memory = intervals("memory_executable")
    cfg_addresses = {int(value) for value in ppu_generated_unclassified_cfg.get(
        "summary", {}).get("all_three_decoder_addresses", [])}
    seen: set[int] = set()
    instruction_bytes = unclassified_bytes = cfg_bytes = 0
    body_ranges: list[tuple[int, int]] = []
    for row in rows:
        try:
            entry = int(row["address"], 0)
            end = int(row["end_exclusive"], 0)
            size = row["size_bytes"]
            imported = expected[entry]
        except (KeyError, TypeError, ValueError) as exc:
            raise CoverageError("malformed PPU HLE stub-boundary row") from exc
        if (entry in seen or end - entry != 0x38 or size != 0x38 or entry % 4
                or row.get("module") != imported.get("module")
                or int(row.get("nid", "-1"), 0) != int(imported["nid"], 0)
                or row.get("generated_definition") is not True
                or row.get("exact_elf_import_tuple") is not True
                or row.get("stub_template_instruction_count") != 14
                or row.get("canonical_ghidra_boundary_promoted") is not False
                or entry in ghidra_starts or entry not in generated_starts):
            raise CoverageError("PPU HLE stub boundary lacks exact import, template, or inventory evidence")
        if not any(lo <= entry and end <= hi for lo, hi in memory):
            raise CoverageError("PPU HLE stub is outside saved executable memory")
        if any(max(entry, lo) < min(end, hi) for lo, hi in bodies):
            raise CoverageError("PPU HLE stub overlaps a saved Ghidra function body")
        insn = sum(max(0, min(end, hi) - max(entry, lo)) for lo, hi in instructions)
        unc = sum(max(0, min(end, hi) - max(entry, lo)) for lo, hi in unclassified)
        if (insn + unc != size or insn != row.get("saved_ghidra_instruction_bytes")
                or unc != row.get("saved_ghidra_unclassified_bytes")):
            raise CoverageError("PPU HLE stub listing-byte accounting does not reconcile")
        reachable_unc = sum(4 for pc in range(entry, end, 4)
                            if pc in cfg_addresses
                            and not any(lo <= pc and pc + 4 <= hi for lo, hi in instructions))
        if reachable_unc != row.get("generated_cfg_covered_unclassified_bytes"):
            raise CoverageError("PPU HLE stub CFG overlap does not match the saved CFG address set")
        seen.add(entry)
        body_ranges.append((entry, end))
        instruction_bytes += insn
        unclassified_bytes += unc
        cfg_bytes += reachable_unc
    for left, right in zip(sorted(body_ranges), sorted(body_ranges)[1:]):
        if left[1] > right[0]:
            raise CoverageError("PPU HLE stub body ranges overlap")
    previous_supplementary_starts: set[int] = set()
    if ppu_supplementary_boundaries is not None:
        categories = ppu_supplementary_boundaries.get("supplementary_function_boundaries", {})
        for tier in ("prologue_backed", "leaf_entry_backed"):
            for row in categories.get(tier, []):
                previous_supplementary_starts.add(int(row["entry"], 0))
    if previous_supplementary_starts & seen:
        raise CoverageError("PPU HLE stub boundaries overlap another supplementary boundary audit")
    summary = report.get("summary", {})
    derived = {
        "elf_import_stub_count": len(import_rows),
        "template_verified_stub_count": len(import_rows),
        "canonical_ghidra_import_function_starts": sum(
            row.get("ghidra_exact") is True for row in import_rows),
        "supplementary_import_stub_function_boundaries": len(rows),
        "supplementary_import_stub_body_bytes": len(rows) * 0x38,
        "supplementary_stub_bytes_already_classified_as_instructions": instruction_bytes,
        "supplementary_stub_bytes_in_saved_unclassified_ranges": unclassified_bytes,
        "supplementary_stub_bytes_already_reachable_in_generated_cfg": cfg_bytes,
        "canonical_ghidra_boundary_promotions": 0,
        "new_instruction_bytes_claimed": 0,
    }
    if any(summary.get(key) != value for key, value in derived.items()):
        raise CoverageError("PPU HLE stub-boundary summary does not reconcile with its rows")
    return {
        "validated_supplementary_function_boundaries": len(rows),
        "disjoint_from_other_supplementary_boundary_audits": True,
        "validated_import_stub_body_bytes": len(rows) * 0x38,
        "body_bytes_already_in_ghidra_instruction_ranges": instruction_bytes,
        "body_bytes_in_ghidra_unclassified_ranges": unclassified_bytes,
        "unclassified_body_bytes_already_reachable_in_generated_cfg": cfg_bytes,
        "new_instruction_bytes": 0,
        "canonical_function_boundaries_promoted": 0,
        "interpretation": "Supplementary HLE function starts proved by exact ELF import tuples and 14-word stub bodies; all stub bytes are already present in prior instruction or CFG evidence, and canonical Ghidra ranges are unchanged.",
    }


def summarize_ppu_generated_opd_call_crosscheck(
    report: dict[str, Any], inputs: dict[str, str],
    ppu_structural_gaps: dict[str, Any] | None,
    listing: dict[str, Any], ppu_generated_unclassified_cfg: dict[str, Any] | None,
) -> dict[str, Any]:
    """Hash-join OPD call evidence and keep unvalidated trampoline refs separate."""
    if ppu_structural_gaps is None:
        raise CoverageError("generated OPD call crosscheck requires the PPU structural-gap report")
    if ppu_generated_unclassified_cfg is None:
        raise CoverageError("generated OPD call crosscheck requires the hash-joined generated-root CFG report")
    if report.get("schema") != "lbpk.ppu-generated-opd-call-crosscheck.v1":
        raise CoverageError("unsupported generated OPD call crosscheck report")
    expected_hashes = {
        "elf_sha256": ppu_structural_gaps.get("input_hashes", {}).get("elf_sha256"),
        "inventory_sha256": inputs.get("inventory"),
        "ghidra_functions_sha256": inputs.get("ghidra"),
        "opd_functions_sha256": inputs.get("opd"),
    }
    report_hashes = report.get("input_hashes", {})
    if any(value is None or report_hashes.get(key) != value
           for key, value in expected_hashes.items()):
        raise CoverageError("generated OPD call report is stale or joined to different source evidence")
    coverage = report.get("coverage", {})
    scan = report.get("generated_source_scan", {})
    verified = scan.get("verified_generated_only_calls")
    trampoline_targets = scan.get("opd_branch_trampoline_targets_generated_only_private")
    if (not isinstance(verified, list) or not isinstance(trampoline_targets, list)
            or len(verified) != scan.get("machine_validated_opd_call_sites_whose_target_is_generated_only")
            or len(set(trampoline_targets)) != len(trampoline_targets)
            or len(trampoline_targets) != scan.get("opd_branch_trampoline_targets_generated_only")
            or coverage.get("generated_starts_without_ghidra_range")
            != ppu_structural_gaps.get("coverage", {}).get("inventory_starts_without_ghidra_range")):
        raise CoverageError("generated OPD call report aggregates do not reconcile with PPU structural gaps")
    targets = {int(value, 16) for value in trampoline_targets}
    if len(targets) != len(trampoline_targets):
        raise CoverageError("generated OPD trampoline target addresses are duplicated")

    def make_ranges(kind: str) -> tuple[list[tuple[int, int]], list[int]]:
        rows = listing.get("ranges", {}).get(kind)
        if not isinstance(rows, list):
            raise CoverageError(f"Ghidra listing omits PPU {kind} ranges")
        ranges = sorted((int(row["start"], 0), int(row["end"], 0) + 1) for row in rows)
        return ranges, [start for start, _end in ranges]

    def in_ranges(address: int, ranges: list[tuple[int, int]], starts: list[int]) -> bool:
        index = bisect_right(starts, address) - 1
        return index >= 0 and ranges[index][0] <= address < ranges[index][1]

    body_ranges, body_starts = make_ranges("function_bodies")
    data_ranges, data_starts = make_ranges("defined_data")
    unclassified_ranges, unclassified_starts = make_ranges("unclassified")
    categories = {"function_body": 0, "defined_data": 0, "unclassified": 0, "other": 0}
    for address in targets:
        matches = [name for name, ranges, starts in (
            ("function_body", body_ranges, body_starts),
            ("defined_data", data_ranges, data_starts),
            ("unclassified", unclassified_ranges, unclassified_starts),
        ) if in_ranges(address, ranges, starts)]
        if len(matches) > 1:
            raise CoverageError("generated OPD trampoline target overlaps incompatible Ghidra ranges")
        categories[matches[0] if matches else "other"] += 1
    cfg_addresses = {int(value, 16) if isinstance(value, str) else value
                     for value in ppu_generated_unclassified_cfg.get("summary", {}).get(
                         "all_three_decoder_addresses", [])}
    cfg_target_count = len(targets & cfg_addresses)
    if cfg_target_count > categories["unclassified"]:
        raise CoverageError("verified generated-root CFG includes trampoline targets outside unclassified ranges")
    return {
        "machine_validated_opd_call_sites": scan.get("machine_validated_opd_call_sites"),
        "machine_validated_opd_unique_targets": scan.get("machine_validated_unique_targets"),
        "machine_validated_calls_to_generated_only_starts": len(verified),
        "generated_only_trampoline_reference_occurrences": scan.get(
            "opd_branch_trampoline_reference_occurrences"),
        "generated_only_trampoline_reference_targets": len(trampoline_targets),
        "trampoline_target_locations_by_ghidra_range": categories,
        "trampoline_targets_already_in_verified_cfg_instruction_union": cfg_target_count,
        "unclassified_trampoline_targets_outside_verified_cfg": categories["unclassified"] - cfg_target_count,
        "unvalidated_trampoline_targets_are_not_coverage": True,
        "interpretation": "OPD-wrapper linked calls were checked against raw ELF instructions and saved Ghidra bodies. Trampoline assignments are textual references only and remain uncounted as function boundaries or code bytes.",
    }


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
    spu_candidate_cfg_closure: dict[str, Any] | None = None,
    spu_all_roots_cfg: dict[str, Any] | None = None,
    spu_direct_flow_target_bytes: dict[str, Any] | None = None,
    ppu_bounded_switch_reachability: dict[str, Any] | None = None,
    spu_code_initialized_calls: dict[str, Any] | None = None,
    spu_code_initialized_bodies: dict[str, Any] | None = None,
    ppu_supplementary_boundaries: dict[str, Any] | None = None,
    ppu_generated_opd_call_crosscheck: dict[str, Any] | None = None,
    spu_linear_flow_bodies: dict[str, Any] | None = None,
    spu_additional_root_bodies: dict[str, Any] | None = None,
    spu_linear_flow_evidence_cfg_closure: dict[str, Any] | None = None,
    spu_linear_flow_evidence_all_roots_cfg: dict[str, Any] | None = None,
    spu_linear_flow_evidence_direct_flow_bytes: dict[str, Any] | None = None,
    spu_linear_flow_entry_fragments: dict[str, Any] | None = None,
    spu_pointer_root_boundaries: dict[str, Any] | None = None,
    ppu_reachable_indirect_switches: dict[str, Any] | None = None,
    spu_ila_indirect_branch_fragments: dict[str, Any] | None = None,
    ppu_hle_stub_boundaries: dict[str, Any] | None = None,
    spu_literal_data: dict[str, Any] | None = None,
    spu_all_roots_unowned: dict[str, Any] | None = None,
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
        if "ppu_cell_vmx_reachability" in inputs:
            report_inputs = cell_vmx_reachability.get("inputs", {})
            expected_inputs = {
                "ghidra_function_inventory_sha256": inputs.get("ghidra"),
                "ghidra_ranges_sha256": inputs.get("ghidra_listing"),
                "ppu_decoder_sha256": sha256(ROOT / "ps3recomp/tools/ppu_disasm.py"),
            }
            if any(value is None or report_inputs.get(key) != value
                   for key, value in expected_inputs.items()):
                raise CoverageError(
                    "Cell VMX reachability report is stale against Ghidra ranges, inventory, or decoder"
                )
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
    spu_literal_data_summary = None
    if spu_literal_data is not None:
        spu_literal_data_summary = summarize_spu_literal_data(spu_literal_data, inputs, spu_images)
    spu_all_roots_unowned_summary = None
    if spu_all_roots_unowned is not None:
        spu_all_roots_unowned_summary = summarize_spu_all_roots_unowned(
            spu_all_roots_unowned, inputs, spu_images, spu_byte_coverage)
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
            if any(row["reachable_bytes_outside_saved_function_bodies"]
                   != 4 * row["reachable_unowned_instruction_count"] for row in rows):
                raise CoverageError(f"SPU CFG reachable-unowned bytes disagree with instruction counts: {kind}")
            byte_row = (spu_byte_coverage or {}).get(kind)
            body_union = byte_row.get("ghidra_function_body_union_bytes") if byte_row else None
            scanned = byte_row.get("scanned_bytes") if byte_row else None
            inside_body = (totals["reachable_instruction_bytes"]
                           - totals["reachable_bytes_outside_saved_function_bodies"])
            if inside_body < 0 or (body_union is not None and inside_body > body_union):
                raise CoverageError(f"SPU CFG reachable bytes exceed saved body union: {kind}")
            root_policies = sorted({str(row.get("root_policy", "verified_image_entry")) for row in rows})
            totals.update({
                "images": len(rows),
                "root_policies": root_policies,
                "saved_function_body_union_bytes": body_union,
                "reachable_bytes_inside_saved_function_bodies": inside_body,
                "scanned_bytes": scanned,
                "reachable_percent_of_saved_function_body_union": round(
                    100 * inside_body / body_union, 6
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

    spu_candidate_cfg_summary = None
    if spu_candidate_cfg_closure is not None:
        spu_candidate_cfg_summary = summarize_spu_candidate_cfg_closure(
            spu_candidate_cfg_closure, inputs, spu_byte_coverage, spu_pointer_tables,
            spu_pointer_bodies, spu_constructor_tail_bodies, spu_all_roots_cfg,
            spu_code_initialized_calls, spu_code_initialized_bodies)

    spu_direct_flow_target_byte_summary = None
    if spu_direct_flow_target_bytes is not None:
        spu_direct_flow_target_byte_summary = summarize_spu_direct_flow_target_bytes(
            spu_direct_flow_target_bytes, inputs, spu_byte_coverage,
            spu_candidate_cfg_closure, spu_all_roots_cfg)

    spu_linear_flow_body_summary = None
    if spu_linear_flow_bodies is not None:
        evidence_reports = (spu_linear_flow_evidence_cfg_closure,
                            spu_linear_flow_evidence_all_roots_cfg,
                            spu_linear_flow_evidence_direct_flow_bytes)
        if any(report is not None for report in evidence_reports) and not all(
                report is not None for report in evidence_reports):
            raise CoverageError("separate SPU linear-flow evidence requires its CFG, all-roots, and direct-flow reports")
        body_inputs = dict(inputs)
        body_cfg = spu_candidate_cfg_closure
        body_direct = spu_direct_flow_target_bytes
        if all(report is not None for report in evidence_reports):
            body_cfg = spu_linear_flow_evidence_cfg_closure
            body_direct = spu_linear_flow_evidence_direct_flow_bytes
            body_inputs["spu_candidate_cfg_closure"] = inputs.get(
                "spu_linear_flow_evidence_cfg_closure", "")
            body_inputs["spu_all_roots_cfg"] = inputs.get(
                "spu_linear_flow_evidence_all_roots_cfg", "")
            body_inputs["spu_direct_flow_target_bytes"] = inputs.get(
                "spu_linear_flow_evidence_direct_flow_bytes", "")
        spu_linear_flow_body_summary = summarize_spu_linear_flow_bodies(
            spu_linear_flow_bodies, body_inputs, spu, spu_byte_coverage,
            body_cfg, body_direct)
        if body_cfg is not spu_candidate_cfg_closure:
            if spu_candidate_cfg_summary is None or spu_direct_flow_target_byte_summary is None:
                raise CoverageError("separate SPU linear-flow evidence requires the primary CFG and direct-flow summaries")
            spu_linear_flow_body_summary = add_spu_bodies_to_primary_evidence_union(
                spu_linear_flow_bodies, spu_linear_flow_body_summary,
                spu_candidate_cfg_closure, spu_direct_flow_target_bytes,
                spu_direct_flow_target_byte_summary[
                    "candidate_union_plus_new_reachable_unowned_instructions_bytes"],
                int((spu_byte_coverage or {}).get("elf", {}).get("scanned_bytes", 0)))
    if spu_additional_root_bodies is not None:
        if spu_linear_flow_bodies is None or spu_linear_flow_body_summary is None:
            raise CoverageError("additional SPU root bodies require --spu-linear-flow-bodies")
        extra_inputs = dict(inputs)
        extra_inputs["spu_linear_flow_roots"] = inputs.get("spu_additional_root_report", "")
        additional_summary = summarize_spu_linear_flow_bodies(
            spu_additional_root_bodies, extra_inputs, spu, spu_byte_coverage,
            spu_candidate_cfg_closure, spu_direct_flow_target_bytes)
        spu_linear_flow_body_summary = combine_supplementary_spu_body_summaries(
            spu_linear_flow_body_summary, spu_linear_flow_bodies,
            additional_summary, spu_additional_root_bodies,
            int((spu_byte_coverage or {}).get("elf", {}).get("scanned_bytes", 0)))
    spu_linear_flow_fragment_summary = None
    if spu_linear_flow_entry_fragments is not None:
        if (spu_linear_flow_body_summary is None or spu_candidate_cfg_closure is None
                or spu_direct_flow_target_bytes is None):
            raise CoverageError("SPU entry fragments require the primary CFG/direct-flow reports and linear-flow body report")
        spu_linear_flow_fragment_summary = summarize_spu_linear_flow_entry_fragments(
            spu_linear_flow_entry_fragments, inputs, spu_candidate_cfg_closure,
            spu_direct_flow_target_bytes, spu_linear_flow_body_summary, spu_byte_coverage)
    spu_pointer_root_boundary_summary = None
    if spu_pointer_root_boundaries is not None:
        if (spu_pointer_tables is None or spu_pointer_bodies is None
                or spu_candidate_cfg_closure is None or spu_direct_flow_target_bytes is None):
            raise CoverageError("SPU pointer-root boundaries require pointer tables/bodies and primary CFG/direct-flow reports")
        spu_pointer_root_boundary_summary = summarize_spu_pointer_root_boundaries(
            spu_pointer_root_boundaries, inputs, spu_candidate_cfg_closure,
            spu_direct_flow_target_bytes)

    spu_ila_indirect_branch_summary = None
    if spu_ila_indirect_branch_fragments is not None:
        prior_union = None
        if spu_linear_flow_fragment_summary is not None:
            prior_union = spu_linear_flow_fragment_summary.get(
                "disjoint_supplementary_instruction_evidence_union_bytes")
        elif spu_linear_flow_body_summary is not None:
            prior_union = spu_linear_flow_body_summary.get(
                "disjoint_supplementary_instruction_evidence_union_bytes")
        elif spu_direct_flow_target_byte_summary is not None:
            prior_union = spu_direct_flow_target_byte_summary.get(
                "candidate_union_plus_new_reachable_unowned_instructions_bytes")
        elif spu_candidate_cfg_summary is not None:
            prior_union = spu_candidate_cfg_summary.get(
                "supplementary_instruction_byte_union_with_code_initialized_entry_fragments",
                spu_candidate_cfg_summary.get(
                    "saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes"))
        spu_ila_indirect_branch_summary = summarize_spu_ila_indirect_branch_fragments(
            spu_ila_indirect_branch_fragments, inputs, spu, spu_byte_coverage,
            spu_all_roots_cfg, spu_candidate_cfg_closure, spu_direct_flow_target_bytes,
            spu_linear_flow_bodies, spu_additional_root_bodies,
            spu_linear_flow_entry_fragments, spu_code_initialized_bodies,
            spu_pointer_root_boundaries, prior_union)

    ppu_gap_summary = None
    if ppu_structural_gaps is not None:
        if ppu_structural_gaps.get("schema") != "lbpk.ppu-structural-gap-audit.v2":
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
                             "defined_data_membership", "unclassified_membership",
                             "executable_memory_membership", "direct_call_target",
                             "direct_branch_target", "entry_word_class", "count"}
            for bucket in buckets:
                if (not isinstance(bucket, dict) or set(bucket) != required_keys
                        or bucket["instruction_membership"] not in ("instruction", "not_instruction")
                        or bucket["function_body_membership"] not in ("inside_body", "outside_body")
                        or bucket["defined_data_membership"] not in ("defined_data", "not_defined_data")
                        or bucket["unclassified_membership"] not in ("unclassified", "not_unclassified")
                        or bucket["executable_memory_membership"] not in (
                            "executable_memory", "outside_executable_memory")
                        or not isinstance(bucket["direct_call_target"], bool)
                        or not isinstance(bucket["direct_branch_target"], bool)
                        or bucket["entry_word_class"] not in ("zero", "capstone_decodable",
                                                                 "nonzero_undecoded", "unavailable")
                        or not isinstance(bucket["count"], int) or bucket["count"] <= 0):
                    raise CoverageError("malformed PPU Ghidra-listing evidence bucket")
                bucket_total += bucket["count"]
                key = (f"{bucket['entry_word_class']}_{bucket['instruction_membership']}_"
                       f"{bucket['function_body_membership']}_{bucket['defined_data_membership']}_"
                       f"{bucket['unclassified_membership']}_{bucket['executable_memory_membership']}_"
                       f"call{int(bucket['direct_call_target'])}_branch{int(bucket['direct_branch_target'])}")
                bucket_counts[key] = bucket["count"]
            if bucket_total != missing_starts:
                raise CoverageError("PPU Ghidra-listing evidence buckets do not partition missing starts")
            listing_crosscheck_summary = {
                "candidate_count": missing_starts,
                "evidence_bucket_count": len(buckets),
                "entry_word_class_and_listing_membership_counts": dict(sorted(bucket_counts.items())),
                "generated_only_starts_inside_saved_ghidra_bodies": sum(
                    b["count"] for b in buckets if b["function_body_membership"] == "inside_body"),
                "generated_only_starts_outside_saved_ghidra_bodies": sum(
                    b["count"] for b in buckets if b["function_body_membership"] == "outside_body"),
                "generated_only_starts_in_saved_instruction_ranges": sum(
                    b["count"] for b in buckets if b["instruction_membership"] == "instruction"),
                "generated_only_starts_in_saved_defined_data_ranges": sum(
                    b["count"] for b in buckets if b["defined_data_membership"] == "defined_data"),
                "generated_only_starts_in_saved_unclassified_ranges": sum(
                    b["count"] for b in buckets if b["unclassified_membership"] == "unclassified"),
                "generated_only_starts_outside_saved_executable_memory": sum(
                    b["count"] for b in buckets
                    if b["executable_memory_membership"] == "outside_executable_memory"),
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

    if ppu_bounded_switch_reachability is not None:
        if ppu_gap_summary is None or ppu_structural_gaps is None or ppu_generated_unclassified_cfg is None:
            raise CoverageError("bounded PPU switch CFG requires structural gaps and generated-entry CFG")
        switch = ppu_bounded_switch_reachability
        if switch.get("schema") != "lbpk.ppu-bounded-switch-reachability.v1":
            raise CoverageError("unsupported bounded PPU switch CFG report")
        switch_inputs = switch.get("input_hashes", {})
        prior_cfg_hash = inputs.get("ppu_generated_unclassified_cfg")
        if (switch.get("elf_sha256") != ppu_structural_gaps.get("input_hashes", {}).get("elf_sha256")
                or switch_inputs.get("elf") != switch.get("elf_sha256")
                or switch_inputs.get("ghidra_function_inventory") != inputs.get("ghidra")
                or switch_inputs.get("ghidra_listing_ranges",
                                     switch_inputs.get("ghidra_listing_coverage_with_ranges"))
                != inputs.get("ghidra_listing")
                or switch_inputs.get("prior_generated_cfg") != prior_cfg_hash):
            raise CoverageError("bounded PPU switch CFG is stale or joined to different source evidence")
        switch_summary = switch.get("summary", {})
        switch_addresses = switch.get("additional_unclassified_addresses")
        all_three_addresses = switch.get("all_three_decoder_addresses")
        table_data_addresses = switch.get("table_data_addresses")
        rizin_summary = switch.get("rizin_crosscheck", {})
        if (not isinstance(switch_addresses, list)
                or any(not isinstance(value, str) or not re.fullmatch(r"0x[0-9A-Fa-f]{8}", value)
                       for value in switch_addresses)
                or switch_addresses != sorted(set(switch_addresses))
                or switch_summary.get("unclassified_reachable_instruction_count") != len(switch_addresses)
                or switch_summary.get("unclassified_reachable_bytes") != 4 * len(switch_addresses)
                or not isinstance(all_three_addresses, list)
                or len(all_three_addresses) != len(set(all_three_addresses))
                or set(switch_addresses) != set(all_three_addresses)
                or not isinstance(table_data_addresses, list)
                or table_data_addresses != sorted(set(table_data_addresses))
                or switch_summary.get("switch_table_data_bytes") != 4 * len(table_data_addresses)
                or switch_summary.get("all_three_decoder_instruction_count") != len(all_three_addresses)
                or switch_summary.get("all_three_decoder_bytes") != 4 * len(all_three_addresses)
                or switch_summary.get("capstone_verified_instruction_count") != switch_summary.get("trace_instruction_count")
                or switch_summary.get("rizin_instruction_count") != switch_summary.get("trace_instruction_count")
                or switch_summary.get("all_three_decoder_overlap_instruction_count") != 0
                or switch_summary.get("rizin_verified_instruction_bytes") != rizin_summary.get("verified_bytes")
                or rizin_summary.get("verified_bytes") != switch_summary.get("trace_instruction_bytes")
                or switch.get("boundary_claims", {}).get("function_boundaries_promoted") != []):
            raise CoverageError("bounded PPU switch CFG counts, uniqueness, or boundary policy is invalid")
        existing_cfg = ppu_generated_unclassified_cfg["summary"].get("all_three_decoder_addresses", [])
        if set(switch_addresses) & {f"0x{value:08X}" for value in existing_cfg}:
            raise CoverageError("bounded PPU switch CFG overlaps the existing generated-entry CFG union")
        unclassified_rows = listing.get("ranges", {}).get("unclassified", [])
        defined_data_rows = listing.get("ranges", {}).get("defined_data", [])
        instruction_rows = listing.get("ranges", {}).get("instructions", [])
        unclassified_ranges = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                                     for row in unclassified_rows)
        defined_data_ranges = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                                     for row in defined_data_rows)
        instruction_ranges = sorted((int(row["start"], 0), int(row["end"], 0) + 1)
                                    for row in instruction_rows)
        unclassified_starts = [lo for lo, _ in unclassified_ranges]
        for value in switch_addresses:
            address = int(value, 16)
            index = bisect_right(unclassified_starts, address) - 1
            if index < 0 or address + 4 > unclassified_ranges[index][1]:
                raise CoverageError("bounded PPU switch CFG word is outside Ghidra-unclassified bytes")
        data_unclassified_count = 0
        for value in table_data_addresses:
            address = int(value, 16)
            if any(start <= address < end and address + 4 > start for start, end in instruction_ranges):
                raise CoverageError("resolved PPU switch table overlaps saved Ghidra instruction bytes")
            if any(start <= address < end and address + 4 <= end for start, end in defined_data_ranges):
                continue
            index = bisect_right(unclassified_starts, address) - 1
            if index < 0 or address + 4 > unclassified_ranges[index][1]:
                raise CoverageError("resolved PPU switch table word is neither defined data nor unclassified")
            data_unclassified_count += 1

        bounded_bytes = 4 * len(switch_addresses)
        previous_bytes = ppu_gap_summary["generated_entry_cfg_reachability"]["reachable_all_three_decoder_bytes"]
        combined_bytes = previous_bytes + bounded_bytes
        if combined_bytes > unclassified_bytes:
            raise CoverageError("PPU CFG byte union exceeds Ghidra-unclassified bytes")
        ppu_gap_summary["bounded_switch_table_reachability"] = {
            "roots": len(switch.get("roots", [])),
            "resolved_switch_table_count": switch_summary.get("switch_table_count"),
            "resolved_switch_table_data_bytes": switch_summary.get("switch_table_data_bytes"),
            "newly_classified_unclassified_table_data_bytes": data_unclassified_count * 4,
            "newly_reachable_instruction_bytes": bounded_bytes,
            "rizin_verified_instruction_bytes": switch_summary["rizin_verified_instruction_bytes"],
            "prior_cfg_overlap_instruction_count": 0,
            "function_boundaries_promoted": 0,
            "interpretation": "Exact Ghidra-entry CFG paths through bounded, ELF-backed relative switch tables; counted words are supplementary instruction evidence and do not promote function boundaries.",
        }
        generated_cfg_summary = ppu_gap_summary["generated_entry_cfg_reachability"]
        generated_cfg_summary["instruction_evidence_bytes_including_reachable_cfg"] = instruction_bytes + combined_bytes
        generated_cfg_summary["percent_of_ghidra_executable_blocks_including_reachable_cfg"] = round(
            100 * (instruction_bytes + combined_bytes) / listing_executable_bytes, 6
        ) if listing_executable_bytes else None
        generated_cfg_summary["remaining_ghidra_unclassified_bytes_after_cfg"] = unclassified_bytes - combined_bytes
        generated_cfg_summary["remaining_ghidra_unclassified_bytes_after_cfg_and_switch_data"] = (
            unclassified_bytes - combined_bytes - data_unclassified_count * 4)
        generated_cfg_summary["additional_bounded_switch_cfg_bytes"] = bounded_bytes
        generated_cfg_summary["combined_reachable_cfg_bytes"] = combined_bytes
        generated_cfg_summary["interpretation"] = (
            "Union of multi-source generated-entry CFG and exact-Ghidra-entry paths through bounded, "
            "ELF-backed switch tables; words are verified by the project decoder, Capstone, Rizin, "
            "and raw ELF bytes. No function boundaries are promoted.")

    ppu_supplementary_boundary_summary = None
    if ppu_supplementary_boundaries is not None:
        ppu_supplementary_boundary_summary = summarize_ppu_supplementary_boundaries(
            ppu_supplementary_boundaries, inputs, listing, ghidra,
            ppu_structural_gaps, ppu_generated_unclassified_cfg,
            ppu_bounded_switch_reachability, generated_starts)
    ppu_reachable_indirect_switch_summary = None
    if ppu_reachable_indirect_switches is not None:
        ppu_reachable_indirect_switch_summary = summarize_ppu_reachable_indirect_switches(
            ppu_reachable_indirect_switches, inputs, listing, ppu_structural_gaps,
            ppu_generated_unclassified_cfg, ppu_bounded_switch_reachability)
        if ppu_gap_summary is None:
            raise CoverageError("reachable PPU indirect switches require joined PPU byte evidence")
        cfg_summary = ppu_gap_summary["generated_entry_cfg_reachability"]
        previous = cfg_summary.get("combined_reachable_cfg_bytes")
        if not isinstance(previous, int):
            raise CoverageError("reachable PPU indirect switches require the bounded-switch union")
        additional = ppu_reachable_indirect_switch_summary["new_disjoint_instruction_bytes"]
        combined = previous + additional
        if combined > unclassified_bytes:
            raise CoverageError("reachable PPU indirect-switch bytes exceed unclassified PPU bytes")
        cfg_summary["reachable_indirect_switch_bytes"] = additional
        cfg_summary["combined_reachable_cfg_bytes"] = combined
        cfg_summary["instruction_evidence_bytes_including_reachable_cfg"] = instruction_bytes + combined
        cfg_summary["percent_of_ghidra_executable_blocks_including_reachable_cfg"] = round(
            100 * (instruction_bytes + combined) / listing_executable_bytes, 6
        ) if listing_executable_bytes else None
        cfg_summary["remaining_ghidra_unclassified_bytes_after_cfg"] = unclassified_bytes - combined
        cfg_summary["remaining_ghidra_unclassified_bytes_after_cfg_and_switch_data"] = (
            unclassified_bytes - combined
            - ppu_gap_summary["bounded_switch_table_reachability"][
                "newly_classified_unclassified_table_data_bytes"]
            - ppu_reachable_indirect_switch_summary[
                "newly_classified_unclassified_table_data_bytes"])
        cfg_summary["interpretation"] = (
            "Union of generated-entry CFG, bounded switch-table paths, and further bounded "
            "indirect switches reachable from the verified CFG. All added instructions are "
            "validated by the project decoder, Capstone, Rizin, and raw ELF bytes; no function "
            "boundaries are promoted.")
    ppu_generated_opd_call_summary = None
    if ppu_generated_opd_call_crosscheck is not None:
        ppu_generated_opd_call_summary = summarize_ppu_generated_opd_call_crosscheck(
            ppu_generated_opd_call_crosscheck, inputs, ppu_structural_gaps,
            listing, ppu_generated_unclassified_cfg)
    ppu_hle_stub_boundary_summary = None
    if ppu_hle_stub_boundaries is not None:
        ppu_hle_stub_boundary_summary = summarize_ppu_hle_stub_boundaries(
            ppu_hle_stub_boundaries, inputs, hle, inventory, ghidra, listing,
            ppu_generated_unclassified_cfg, ppu_supplementary_boundaries)
        existing_boundary_count = (ppu_supplementary_boundary_summary or {}).get(
            "accepted_supplementary_function_boundaries", 0)
        # Both sets are checked disjoint above; count only the verified subsets.
        ppu_hle_stub_boundary_summary["combined_disjoint_supplementary_boundaries"] = (
            existing_boundary_count + ppu_hle_stub_boundary_summary.get(
                "validated_supplementary_function_boundaries", 0))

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
                "generated_only_hle_import_stubs_with_verified_template": (
                    ppu_hle_stub_boundary_summary.get("validated_supplementary_function_boundaries", 0)
                    if ppu_hle_stub_boundary_summary else 0),
                "generated_only_candidates_with_supplementary_boundary_proof": (
                    ppu_hle_stub_boundary_summary.get("combined_disjoint_supplementary_boundaries", 0)
                    if ppu_hle_stub_boundary_summary else (
                        ppu_supplementary_boundary_summary.get(
                            "accepted_supplementary_function_boundaries", 0)
                        if ppu_supplementary_boundary_summary else 0)),
                "generated_only_candidates_remaining_unconfirmed_after_supplementary_boundaries": (
                    len(generated_only) - (
                        ppu_hle_stub_boundary_summary.get("combined_disjoint_supplementary_boundaries", 0)
                        if ppu_hle_stub_boundary_summary else (
                            ppu_supplementary_boundary_summary.get(
                                "accepted_supplementary_function_boundaries", 0)
                            if ppu_supplementary_boundary_summary else 0))),
                "generated_only_other_unconfirmed_candidates": len(generated_only) - len(generated_only_hle_imports),
                "hle_import_starts_missing_exact_ghidra_boundary": import_count - exact_ghidra_imports,
                "ghidra_only_anomaly_count_excluded": len(ghidra_only),
                "ghidra_only_anomaly_addresses_private": [f"0x{x:08X}" for x in sorted(ghidra_only)],
                "opd_unique_start_count": len(opd_starts),
            },
            "generated_only_candidate_triage": candidate_triage_summary,
            "generated_only_start_entry_word_checks": ppu_gap_summary,
            "supplementary_function_boundary_candidates": ppu_supplementary_boundary_summary,
            "supplementary_hle_stub_function_boundaries": ppu_hle_stub_boundary_summary,
            "reachable_indirect_switches": ppu_reachable_indirect_switch_summary,
            "generated_opd_call_crosscheck": ppu_generated_opd_call_summary,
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
            "candidate_body_cfg_closure": spu_candidate_cfg_summary,
            "direct_flow_target_instruction_bytes": spu_direct_flow_target_byte_summary,
            "linear_flow_function_body_candidates": spu_linear_flow_body_summary,
            "linear_flow_entry_instruction_fragments": spu_linear_flow_fragment_summary,
            "pointer_root_supplementary_boundaries": spu_pointer_root_boundary_summary,
            "ila_indirect_branch_reachability": spu_ila_indirect_branch_summary,
            "literal_read_evidence": spu_literal_data_summary,
            "all_roots_unowned_instruction_evidence": spu_all_roots_unowned_summary,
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
    parser.add_argument("--ppu-bounded-switch-reachability", type=Path,
                        help="optional hash-joined CFG report for bounded raw-ELF PPU switch tables")
    parser.add_argument("--ppu-reachable-indirect-switches", type=Path,
                        help="optional bounded indirect switches rooted at the verified generated-entry CFG")
    parser.add_argument("--ppu-supplementary-boundaries", type=Path,
                        help="optional hash-joined supplementary PPU function-body boundary report")
    parser.add_argument("--ppu-hle-stub-boundaries", type=Path,
                        help="optional exact ELF import-table and instruction-template validation for missing Ghidra HLE stub starts")
    parser.add_argument("--ppu-detector-candidates", type=Path,
                        help="detector candidate report used by the supplementary PPU boundary audit")
    parser.add_argument("--ppu-generated-opd-calls", type=Path,
                        help="optional hash-joined OPD wrapper callsite and trampoline-reference audit")
    parser.add_argument("--spu-candidate-cfg-closure", type=Path,
                        help="optional hash-joined CFG closure audit for boundary-checked SPU body candidates")
    parser.add_argument("--spu-all-roots-cfg", type=Path,
                        help="optional CFG traversal from saved Ghidra entries plus validated SPU pointer-table roots")
    parser.add_argument("--spu-direct-flow-target-bytes", type=Path,
                        help="optional byte-verified SPU ELF instruction words at Ghidra direct-flow targets")
    parser.add_argument("--spu-linear-flow-bodies", type=Path,
                        help="optional boundary/CFG-validated bodies recovered from provisional SPU linear-flow roots")
    parser.add_argument("--spu-linear-flow-roots", type=Path,
                        help="SPU root-candidate report consumed by --spu-linear-flow-bodies")
    parser.add_argument("--spu-linear-flow-evidence-cfg-closure", type=Path,
                        help="provenance CFG used to validate a linear-flow body report separately from the primary CFG union")
    parser.add_argument("--spu-linear-flow-evidence-all-roots-cfg", type=Path,
                        help="all-roots CFG joined to the separate linear-flow provenance reports")
    parser.add_argument("--spu-linear-flow-evidence-direct-flow-bytes", type=Path,
                        help="direct-flow byte report joined to the separate linear-flow provenance reports")
    parser.add_argument("--spu-linear-flow-entry-fragments", type=Path,
                        help="optional hash-pinned unowned instruction prefixes from recovered SPU bodies")
    parser.add_argument("--spu-pointer-root-boundaries", type=Path,
                        help="optional CFG-closed supplementary boundaries from exact SPU constructor/destructor pointers")
    parser.add_argument("--spu-ila-indirect-branch-fragments", type=Path,
                        help="optional hash-joined reachable SPU instruction fragments from exact adjacent ila/indirect-branch pairs")
    parser.add_argument("--spu-literal-data", type=Path,
                        help="optional hash-joined SPU LQR literal-read windows, separate from code coverage")
    parser.add_argument("--spu-all-roots-unowned", type=Path,
                        help="optional byte-verified SPU ELF all-roots CFG fragments outside saved function bodies")
    parser.add_argument("--spu-additional-root-bodies", type=Path,
                        help="optional second body report, unioned after cross-report overlap checks")
    parser.add_argument("--spu-additional-root-report", type=Path,
                        help="root-candidate report consumed by --spu-additional-root-bodies")
    parser.add_argument("--spu-code-initialized-calls", type=Path,
                        help="optional hash-pinned SPU code-initialized indirect-call targets")
    parser.add_argument("--spu-code-initialized-bodies", type=Path,
                        help="optional Ghidra boundary/CFG validation for code-initialized indirect-call targets")
    parser.add_argument("--output", type=Path, default=ROOT / "build/analysis/module_coverage_summary.json")
    args = parser.parse_args()
    root = ROOT.resolve()
    output = args.output.resolve()
    if not output.is_relative_to(root / "build"):
        parser.error("report must be written under ROOT/build/ (ignored local outputs)")
    paths = {"inventory": args.inventory.resolve(), "ghidra": args.ghidra.resolve(),
             "hle": args.hle.resolve(), "spu": args.spu.resolve(), "mapping": args.mapping.resolve(),
             "spu_registry": (ROOT / "registry/spu.json").resolve(),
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
    if args.ppu_bounded_switch_reachability is not None:
        paths["ppu_bounded_switch_reachability"] = args.ppu_bounded_switch_reachability.resolve()
    if args.ppu_reachable_indirect_switches is not None:
        if (args.ppu_structural_gaps is None or args.ppu_generated_unclassified_cfg is None
                or args.ppu_bounded_switch_reachability is None):
            parser.error("--ppu-reachable-indirect-switches requires structural gaps, generated CFG, and bounded-switch evidence")
        paths["ppu_reachable_indirect_switches"] = args.ppu_reachable_indirect_switches.resolve()
        paths["ppu_reachable_indirect_switches_validator"] = (
            ROOT / "tools/audit_ppu_reachable_indirect_switches.py").resolve()
        paths["ppu_bounded_switch_validator"] = (
            ROOT / "tools/audit_ppu_bounded_switch_reachability.py").resolve()
        rizin_path = shutil.which("rizin")
        if rizin_path is None:
            parser.error("Rizin is required to hash-verify reachable PPU indirect switches")
        paths["ppu_rizin_binary"] = Path(rizin_path).resolve()
    if args.ppu_generated_opd_calls is not None:
        if args.ppu_structural_gaps is None or args.ppu_generated_unclassified_cfg is None:
            parser.error("--ppu-generated-opd-calls requires --ppu-structural-gaps and --ppu-generated-unclassified-cfg")
        paths["ppu_generated_opd_calls"] = args.ppu_generated_opd_calls.resolve()
    if args.ppu_supplementary_boundaries is not None:
        if (args.ppu_detector_candidates is None or args.ppu_structural_gaps is None
                or args.ppu_generated_unclassified_cfg is None
                or args.ppu_bounded_switch_reachability is None):
            parser.error("--ppu-supplementary-boundaries requires structural gaps, generated CFG, bounded switch CFG, and --ppu-detector-candidates")
        paths["ppu_supplementary_boundaries"] = args.ppu_supplementary_boundaries.resolve()
        paths["ppu_detector_candidates"] = args.ppu_detector_candidates.resolve()
        paths["ppu_supplementary_boundaries_validator"] = (ROOT / "tools/audit_ppu_supplementary_boundaries.py").resolve()
        paths["ppu_bounded_switch_validator"] = (ROOT / "tools/audit_ppu_bounded_switch_reachability.py").resolve()
        rizin_path = shutil.which("rizin")
        if rizin_path is None:
            parser.error("Rizin is required to hash-verify supplementary PPU boundaries")
    if args.ppu_hle_stub_boundaries is not None:
        if args.ppu_generated_unclassified_cfg is None:
            parser.error("--ppu-hle-stub-boundaries requires --ppu-generated-unclassified-cfg")
        paths["ppu_hle_stub_boundaries"] = args.ppu_hle_stub_boundaries.resolve()
        paths["ppu_hle_stub_boundaries_validator"] = (
            ROOT / "tools/audit_ppu_hle_stub_boundaries.py").resolve()
        paths["ppu_hle_stub_boundaries_elf_parser"] = (
            ROOT / "ps3recomp/tools/elf_parser.py").resolve()
        paths["ppu_rizin_binary"] = Path(rizin_path).resolve()
    if args.spu_candidate_cfg_closure is not None:
        paths["spu_candidate_cfg_closure"] = args.spu_candidate_cfg_closure.resolve()
        paths["spu_candidate_cfg_closure_lifter"] = (ROOT / "ps3recomp/tools/spu_lifter.py").resolve()
        paths["spu_candidate_cfg_closure_ghidra_script"] = (ROOT / "tools/ghidra_spu_cfg/RecoverSpuPointerFunctions.java").resolve()
        paths["spu_candidate_cfg_closure_validator"] = (ROOT / "tools/audit_spu_candidate_cfg_closure.py").resolve()
        paths["spu_candidate_cfg_closure_decoder"] = (ROOT / "ps3recomp/tools/spu_disasm.py").resolve()
    if args.spu_all_roots_cfg is not None:
        paths["spu_all_roots_cfg"] = args.spu_all_roots_cfg.resolve()
    if args.spu_direct_flow_target_bytes is not None:
        paths["spu_direct_flow_target_bytes"] = args.spu_direct_flow_target_bytes.resolve()
        paths["spu_direct_flow_target_bytes_decoder"] = (ROOT / "ps3recomp/tools/spu_disasm.py").resolve()
    if args.spu_linear_flow_bodies is not None:
        if (args.spu_candidate_cfg_closure is None or args.spu_direct_flow_target_bytes is None
                or args.spu_linear_flow_roots is None):
            parser.error("--spu-linear-flow-bodies requires --spu-candidate-cfg-closure, --spu-direct-flow-target-bytes, and --spu-linear-flow-roots")
        paths["spu_linear_flow_bodies"] = args.spu_linear_flow_bodies.resolve()
        paths["spu_linear_flow_roots"] = args.spu_linear_flow_roots.resolve()
        paths["spu_linear_flow_bodies_validator"] = (ROOT / "tools/audit_spu_linear_flow_bodies.py").resolve()
    if args.spu_linear_flow_entry_fragments is not None:
        if (args.spu_linear_flow_bodies is None or args.spu_linear_flow_roots is None
                or args.spu_candidate_cfg_closure is None or args.spu_direct_flow_target_bytes is None):
            parser.error("--spu-linear-flow-entry-fragments requires linear-flow bodies/roots and primary CFG/direct-flow reports")
        paths["spu_linear_flow_entry_fragments"] = args.spu_linear_flow_entry_fragments.resolve()
        paths["spu_linear_flow_entry_fragments_validator"] = (
            ROOT / "tools/audit_spu_linear_flow_entry_fragments.py").resolve()
    if args.spu_pointer_root_boundaries is not None:
        if (args.spu_function_pointer_tables is None or args.spu_function_pointer_bodies is None
                or args.spu_candidate_cfg_closure is None or args.spu_direct_flow_target_bytes is None):
            parser.error("--spu-pointer-root-boundaries requires SPU pointer table/body and primary CFG/direct-flow reports")
        paths["spu_pointer_root_boundaries"] = args.spu_pointer_root_boundaries.resolve()
        paths["spu_pointer_root_boundaries_validator"] = (
            ROOT / "tools/audit_spu_pointer_root_boundaries.py").resolve()
    if args.spu_ila_indirect_branch_fragments is not None:
        if (args.spu_candidate_cfg_closure is None or args.spu_all_roots_cfg is None
                or args.spu_direct_flow_target_bytes is None):
            parser.error("--spu-ila-indirect-branch-fragments requires the primary SPU CFG, candidate closure, and direct-flow byte reports")
        paths["spu_ila_indirect_branch_fragments"] = args.spu_ila_indirect_branch_fragments.resolve()
        paths["spu_ila_indirect_branch_fragments_validator"] = (
            ROOT / "tools/audit_spu_ila_indirect_branch_fragments.py").resolve()
        paths["spu_ila_indirect_branch_fragments_decoder"] = (
            ROOT / "ps3recomp/tools/spu_disasm.py").resolve()
        paths["spu_ila_indirect_branch_fragments_range_reader"] = (
            ROOT / "tools/audit_spu_entry_cfg.py").resolve()
    if args.spu_literal_data is not None:
        paths["spu_literal_data"] = args.spu_literal_data.resolve()
        paths["spu_literal_data_validator"] = (ROOT / "tools/audit_spu_literal_data.py").resolve()
        paths["spu_literal_data_decoder"] = (ROOT / "ps3recomp/tools/spu_disasm.py").resolve()
        paths["spu_raw_unknown_audit"] = (ROOT / "build/private/spu_raw_unknown_word_audit.json").resolve()
    if args.spu_all_roots_unowned is not None:
        if args.spu_all_roots_cfg is None:
            parser.error("--spu-all-roots-unowned requires --spu-all-roots-cfg")
        paths["spu_all_roots_unowned"] = args.spu_all_roots_unowned.resolve()
        paths["spu_all_roots_unowned_validator"] = (ROOT / "tools/audit_spu_all_roots_unowned.py").resolve()
    evidence_linear_paths = (args.spu_linear_flow_evidence_cfg_closure,
                             args.spu_linear_flow_evidence_all_roots_cfg,
                             args.spu_linear_flow_evidence_direct_flow_bytes)
    if any(path is not None for path in evidence_linear_paths):
        if args.spu_linear_flow_bodies is None or any(path is None for path in evidence_linear_paths):
            parser.error("separate SPU linear-flow evidence requires --spu-linear-flow-bodies and all three evidence reports")
        paths["spu_linear_flow_evidence_cfg_closure"] = args.spu_linear_flow_evidence_cfg_closure.resolve()
        paths["spu_linear_flow_evidence_all_roots_cfg"] = args.spu_linear_flow_evidence_all_roots_cfg.resolve()
        paths["spu_linear_flow_evidence_direct_flow_bytes"] = args.spu_linear_flow_evidence_direct_flow_bytes.resolve()
    if args.spu_additional_root_bodies is not None:
        if (args.spu_linear_flow_bodies is None or args.spu_additional_root_report is None):
            parser.error("--spu-additional-root-bodies requires --spu-linear-flow-bodies and --spu-additional-root-report")
        paths["spu_additional_root_bodies"] = args.spu_additional_root_bodies.resolve()
        paths["spu_additional_root_report"] = args.spu_additional_root_report.resolve()
    elif args.spu_additional_root_report is not None:
        parser.error("--spu-additional-root-report requires --spu-additional-root-bodies")
    if (args.spu_code_initialized_calls is None) != (args.spu_code_initialized_bodies is None):
        parser.error("--spu-code-initialized-calls and --spu-code-initialized-bodies must be supplied together")
    if args.spu_code_initialized_calls is not None:
        paths["spu_code_initialized_calls"] = args.spu_code_initialized_calls.resolve()
        paths["spu_code_initialized_bodies"] = args.spu_code_initialized_bodies.resolve()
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
                           if "ppu_generated_unclassified_cfg" in paths else None,
                           load_json(paths["spu_candidate_cfg_closure"])
                           if "spu_candidate_cfg_closure" in paths else None,
                           load_json(paths["spu_all_roots_cfg"])
                           if "spu_all_roots_cfg" in paths else None,
                           load_json(paths["spu_direct_flow_target_bytes"])
                           if "spu_direct_flow_target_bytes" in paths else None,
                           load_json(paths["ppu_bounded_switch_reachability"])
                           if "ppu_bounded_switch_reachability" in paths else None,
                           load_json(paths["spu_code_initialized_calls"])
                           if "spu_code_initialized_calls" in paths else None,
                           load_json(paths["spu_code_initialized_bodies"])
                           if "spu_code_initialized_bodies" in paths else None,
                           load_json(paths["ppu_supplementary_boundaries"])
                           if "ppu_supplementary_boundaries" in paths else None,
                           load_json(paths["ppu_generated_opd_calls"])
                           if "ppu_generated_opd_calls" in paths else None,
                           load_json(paths["spu_linear_flow_bodies"])
                           if "spu_linear_flow_bodies" in paths else None,
                           load_json(paths["spu_additional_root_bodies"])
                           if "spu_additional_root_bodies" in paths else None,
                           load_json(paths["spu_linear_flow_evidence_cfg_closure"])
                           if "spu_linear_flow_evidence_cfg_closure" in paths else None,
                           load_json(paths["spu_linear_flow_evidence_all_roots_cfg"])
                           if "spu_linear_flow_evidence_all_roots_cfg" in paths else None,
                           load_json(paths["spu_linear_flow_evidence_direct_flow_bytes"])
                           if "spu_linear_flow_evidence_direct_flow_bytes" in paths else None,
                           load_json(paths["spu_linear_flow_entry_fragments"])
                           if "spu_linear_flow_entry_fragments" in paths else None,
                           load_json(paths["spu_pointer_root_boundaries"])
                           if "spu_pointer_root_boundaries" in paths else None,
                           load_json(paths["ppu_reachable_indirect_switches"])
                           if "ppu_reachable_indirect_switches" in paths else None,
                           load_json(paths["spu_ila_indirect_branch_fragments"])
                           if "spu_ila_indirect_branch_fragments" in paths else None,
                           load_json(paths["ppu_hle_stub_boundaries"])
                           if "ppu_hle_stub_boundaries" in paths else None,
                           load_json(paths["spu_literal_data"]) if "spu_literal_data" in paths else None,
                           load_json(paths["spu_all_roots_unowned"])
                           if "spu_all_roots_unowned" in paths else None)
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
