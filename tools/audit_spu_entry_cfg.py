#!/usr/bin/env python3
"""Measure SPU CFG instructions reachable from hash-verified image entrypoints.

The Ghidra Java script traverses direct branches/calls and ordinary fallthrough
from the verified ELF e_entry or registry raw-job entry. It never creates or
widens functions. Reachable instructions outside saved Ghidra function bodies
remain unowned reachable-code evidence, not promoted functions. Raw scans have
no verified code/data boundary, so their entry-rooted traversal is explicitly
an over-approximation.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
JAVA_SCRIPT = ROOT / "tools/ghidra_spu_cfg/SpuEntryCFG.java"
SCHEMA = "lbpk.spu-entry-cfg-coverage.v1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if start < 0 or end <= start:
            raise ValueError("ranges must be nonempty and nonnegative")
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def range_size(ranges: Iterable[tuple[int, int]]) -> int:
    return sum(end - start for start, end in merge_ranges(ranges))


def contains(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(lo <= start and end <= hi for lo, hi in ranges)


def read_function_ranges(path: Path) -> tuple[list[tuple[int, int]], set[int]]:
    bodies: list[tuple[int, int]] = []
    entries: set[int] = set()
    with path.open(newline="", encoding="utf-8") as stream:
        rows = csv.DictReader(stream, delimiter="\t")
        required = {"entry", "entry_exec", "range_min", "range_max"}
        if not rows.fieldnames or not required.issubset(rows.fieldnames):
            raise ValueError(f"Ghidra range export lacks columns {sorted(required)}")
        for row in rows:
            if row["entry_exec"] != "1":
                continue
            entry = int(row["entry"], 16)
            lo, hi = int(row["range_min"], 16), int(row["range_max"], 16) + 1
            if hi <= lo:
                raise ValueError("invalid Ghidra function range")
            entries.add(entry)
            bodies.append((lo, hi))
    return merge_ranges(bodies), entries


def summarize_reachability(instructions: list[dict[str, Any]], edges: list[dict[str, Any]],
                           bodies: list[tuple[int, int]], entries: set[int],
                           entry_offset: int, kind: str,
                           ghidra_stats: dict[str, Any] | None = None) -> dict[str, Any]:
    unique: dict[int, tuple[int, str]] = {}
    for row in instructions:
        start, length = row.get("address"), row.get("length")
        if not isinstance(start, int) or start % 4 or not isinstance(length, int) or length != 4:
            raise ValueError("invalid reachable instruction")
        if start in unique and unique[start] != (length, row.get("flow_kind", "flow")):
            raise ValueError("conflicting instruction records at one address")
        unique[start] = (length, row.get("flow_kind", "flow"))
    body_union = merge_ranges(bodies)
    owned = [(start, start + length) for start, (length, _) in unique.items()
             if contains(body_union, start, start + length)]
    unowned = [(start, start + length) for start, (length, _) in unique.items()
               if not contains(body_union, start, start + length)]
    edge_counts: Counter[str] = Counter()
    targets: dict[str, set[int]] = {"call_exact_entry": set(), "call_inside_body_nonentry": set(),
                                    "call_outside_body": set(), "branch_exact_entry": set(),
                                    "branch_inside_body_nonentry": set(), "branch_outside_body": set()}
    for edge in edges:
        kind_edge, target = edge.get("kind"), edge.get("target")
        if kind_edge not in {"call", "branch", "flow"} or not isinstance(target, int):
            raise ValueError("invalid direct-flow edge")
        edge_counts[kind_edge] += 1
        if kind_edge not in {"call", "branch"}:
            continue
        prefix = kind_edge + "_"
        if target in entries:
            targets[prefix + "exact_entry"].add(target)
        elif any(lo <= target < hi for lo, hi in body_union):
            targets[prefix + "inside_body_nonentry"].add(target)
        else:
            targets[prefix + "outside_body"].add(target)
    scanned_bytes = range_size((start, start + length) for start, (length, _) in unique.items())
    ghidra_stats = ghidra_stats or {}
    if ghidra_stats.get("visited", len(unique)) != len(unique):
        raise ValueError("Ghidra visited instruction count disagrees with CFG output")
    if ghidra_stats.get("edges", len(edges)) != len(edges):
        raise ValueError("Ghidra direct edge count disagrees with CFG output")
    return {
        "kind": kind,
        "entry_offset": entry_offset,
        "entry_exact_saved_ghidra_function": entry_offset in entries,
        "entry_inside_saved_ghidra_body": any(lo <= entry_offset < hi for lo, hi in body_union),
        "reachable_instruction_count": len(unique),
        "reachable_instruction_bytes": scanned_bytes,
        "reachable_bytes_inside_saved_function_bodies": range_size(owned),
        "reachable_bytes_outside_saved_function_bodies": range_size(unowned),
        "reachable_unowned_instruction_count": sum(not contains(body_union, start, start + length)
                                                    for start, (length, _) in unique.items()),
        "direct_flow_edge_counts": dict(sorted(edge_counts.items())),
        "direct_call_target_classes": {k.removeprefix("call_"): len(v) for k, v in targets.items() if k.startswith("call_")},
        "direct_branch_target_classes": {k.removeprefix("branch_"): len(v) for k, v in targets.items() if k.startswith("branch_")},
        "direct_flow_targets": {
            flow_kind: {
                target_class: sorted(targets[f"{flow_kind}_{target_class}"])
                for target_class in ("exact_entry", "inside_body_nonentry", "outside_body")
            }
            for flow_kind in ("call", "branch")
        },
        "target_class_count_unit": "unique target addresses, not edge count",
        "unresolved_or_indirect_flow_count": ghidra_stats.get("indirect", 0),
        "missing_instruction_count": ghidra_stats.get("missing", 0),
        "out_of_scope_target_count": ghidra_stats.get("out_of_scope", 0),
        "instruction_cap_reached": ghidra_stats.get("capped", False),
        "raw_scope_warning": "Entry-rooted fallthrough may traverse data; no code/data boundary is proven." if kind == "raw_job" else None,
    }


def parse_cfg_tsv(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    instructions, edges = [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if parts[0] == "I" and len(parts) == 4:
            instructions.append({"address": int(parts[1], 16), "length": int(parts[2]),
                                 "flow_kind": parts[3]})
        elif parts[0] == "E" and len(parts) == 4:
            edges.append({"source": int(parts[1], 16), "target": int(parts[2], 16),
                          "kind": parts[3]})
        elif parts[0] == "O" and len(parts) == 3:
            # Scope failures are exposed separately by parse_scope_failures.
            continue
        elif parts[0] == "U" and len(parts) == 4:
            # Indirect flow sites are exposed separately by parse_unresolved_flow_sites.
            continue
        else:
            raise ValueError("malformed Ghidra CFG output")
    return instructions, edges


def parse_scope_failures(path: Path) -> list[dict[str, Any]]:
    failures = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if parts[0] == "O" and len(parts) == 3:
            failures.append({"address": int(parts[1], 16), "reason": parts[2]})
    return failures


def parse_unresolved_flow_sites(path: Path) -> list[dict[str, Any]]:
    sites = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("\t", 3)
        if parts[0] == "U" and len(parts) == 4:
            sites.append({"address": int(parts[1], 16), "flow_kind": parts[2],
                          "instruction": parts[3]})
    return sites


def _entry(row: dict[str, Any], data: bytes, kind: str) -> int:
    if kind == "elf":
        if len(data) < 28 or data[:6] != b"\x7fELF\x01\x02":
            raise ValueError("SPU ELF header is not ELF32 big-endian")
        from verify_spu_decode import parse_elf32_be_exec_sections
        parse_elf32_be_exec_sections(data)  # validates machine and section layout
        import struct
        return struct.unpack_from(">I", data, 24)[0]
    value = row.get("entry")
    if not isinstance(value, int) or value < 0:
        raise ValueError("raw-job registry entry is missing or invalid")
    return value


def _run_ghidra(image: Path, fp: str, kind: str, entry: int, output: Path,
                workspace: Path, ghidra_dir: Path, java_home: Path, timeout: int) -> dict[str, Any]:
    headless = ghidra_dir / "support/analyzeHeadless"
    if not headless.is_file() or not (ghidra_dir / "Ghidra/Processors/GhidraSPU").is_dir():
        raise ValueError("Ghidra installation must include the Ghidra-Rare Cell SPU processor")
    env = os.environ.copy()
    env["GHIDRA_INSTALL_DIR"] = str(ghidra_dir)
    env["JAVA_HOME"] = str(java_home)
    workspace.mkdir(parents=True, exist_ok=True)
    script_dir = workspace / "scripts"
    script_dir.mkdir(parents=True, exist_ok=True)
    # Ghidra compiles script sources in place. Give each parallel importer an
    # isolated copy to avoid concurrent .class writes to the shared source tree.
    script_copy = script_dir / JAVA_SCRIPT.name
    shutil.copy2(JAVA_SCRIPT, script_copy)
    project = workspace / "projects"
    project.mkdir(parents=True, exist_ok=True)
    command = [str(headless), str(project), f"spu_{fp}", "-import", str(image)]
    if kind == "raw_job":
        command.extend(["-loader", "BinaryLoader", "-processor", "SPU:BE:32:default"])
    roots_path = workspace / "roots.txt"
    command.extend(["-noanalysis", "-scriptPath", str(script_dir),
                    "-postScript", JAVA_SCRIPT.name, str(output), f"{entry:x}",
                    str(image.stat().st_size), str(kind == "raw_job").lower()])
    if roots_path.is_file():
        command.append(str(roots_path))
    command.extend(["-max-cpu", "1"])
    log = workspace / f"{fp}.log"
    with log.open("w", encoding="utf-8") as stream:
        proc = subprocess.run(command, cwd=workspace, env=env, stdout=stream,
                              stderr=subprocess.STDOUT, timeout=timeout, check=False)
    content = log.read_text(encoding="utf-8", errors="replace")
    if proc.returncode != 0 or JAVA_SCRIPT.name not in content:
        raise RuntimeError(f"Ghidra CFG export failed for {fp}: {content[-1600:]}")
    if not output.is_file():
        raise RuntimeError(f"Ghidra CFG export produced no output for {fp}: {content[-1600:]}")
    match = re.search(r"visited=(\d+) edges=(\d+) indirect=(\d+) missing=(\d+) out_of_scope=(\d+) capped=(true|false)", content)
    if not match:
        raise RuntimeError(f"Ghidra CFG statistics are missing for {fp}")
    return {"visited": int(match.group(1)), "edges": int(match.group(2)),
            "indirect": int(match.group(3)), "missing": int(match.group(4)),
            "out_of_scope": int(match.group(5)), "capped": match.group(6) == "true"}


def build_report(root: Path, registry_path: Path, range_manifest_path: Path,
                 ghidra_dir: Path, java_home: Path, workers: int = 4,
                 timeout_seconds: int = 180,
                 all_function_roots: bool = False,
                 function_pointer_tables_path: Path | None = None,
                 all_raw_function_roots: bool = False) -> dict[str, Any]:
    from verify_spu_decode import analyze
    from inventory_spu import fnv1a64
    root, registry_path, range_manifest_path = root.resolve(), registry_path.resolve(), range_manifest_path.resolve()
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    manifest = json.loads(range_manifest_path.read_text(encoding="utf-8"))
    registry_hash = sha256_file(registry_path)
    range_manifest_hash = sha256_file(range_manifest_path)
    if manifest.get("registry_sha256") != registry_hash:
        raise ValueError("Ghidra range manifest registry SHA-256 mismatch")
    records, exported = registry.get("programs"), manifest.get("results")
    if not isinstance(records, list) or not isinstance(exported, list):
        raise ValueError("registry or Ghidra range manifest is malformed")
    by_fp = {str(row.get("fingerprint", "")).upper(): row for row in exported}
    registry_fps = [str(row.get("fingerprint", "")).upper() for row in records]
    if len(by_fp) != len(exported) or len(set(registry_fps)) != len(registry_fps) or set(by_fp) != set(registry_fps):
        raise ValueError("Ghidra range manifest does not exactly cover registry fingerprints")
    function_pointer_roots: dict[str, set[int]] = {}
    function_pointer_report_hash = None
    if function_pointer_tables_path is not None:
        from audit_spu_function_pointer_tables import analyze_image as audit_pointer_tables
        function_pointer_tables_path = function_pointer_tables_path.resolve()
        function_pointer_report = json.loads(function_pointer_tables_path.read_text(encoding="utf-8"))
        inputs = function_pointer_report.get("inputs", {})
        if inputs.get("registry_sha256") != registry_hash:
            raise ValueError("function-pointer report registry SHA-256 mismatch")
        if inputs.get("range_manifest_sha256") != range_manifest_hash:
            raise ValueError("function-pointer report Ghidra range-manifest SHA-256 mismatch")
        if function_pointer_report.get("schema") != "lbpk.spu-function-pointer-tables.v1":
            raise ValueError("unsupported function-pointer report schema")
        function_pointer_report_hash = sha256_file(function_pointer_tables_path)
        pointer_image_rows = function_pointer_report.get("images", [])
        expected_elf_fps = {str(row.get("fingerprint", "")).upper()
                            for row in records if row.get("kind") == "elf"}
        pointer_image_fps = {str(row.get("fingerprint", "")).upper()
                             for row in pointer_image_rows}
        if pointer_image_fps != expected_elf_fps or len(pointer_image_rows) != len(pointer_image_fps):
            raise ValueError("function-pointer report does not exactly cover registered ELF images")
        for image_row in pointer_image_rows:
            fp = str(image_row.get("fingerprint", "")).upper()
            if fp not in by_fp or image_row.get("kind") != "elf":
                raise ValueError(f"function-pointer report contains unknown/non-ELF image {fp}")
            if image_row.get("ghidra_range_sha256") != sha256_file(Path(by_fp[fp]["ranges"]).resolve()):
                raise ValueError(f"function-pointer report range TSV mismatch for {fp}")
            rows = image_row.get("candidates")
            if not isinstance(rows, list) or image_row.get("invalid_pointer_candidate_count") != 0:
                raise ValueError(f"function-pointer report has invalid candidates for {fp}")
            image_record = next(row for row in records if str(row.get("fingerprint", "")).upper() == fp)
            image_path = (root.resolve() / image_record["source"]).resolve()
            if image_row.get("image_sha256") != sha256_file(image_path):
                raise ValueError(f"function-pointer report image SHA-256 mismatch for {fp}")
            recomputed = audit_pointer_tables(image_record, image_path,
                                              Path(by_fp[fp]["ranges"]).resolve())
            expected_candidates = sorted((int(row["target_address"]), row["table_section"],
                                          int(row["table_slot_address"])) for row in recomputed["candidates"])
            supplied_candidates = sorted((int(row["target_address"]), row["table_section"],
                                           int(row["table_slot_address"])) for row in rows)
            if supplied_candidates != expected_candidates:
                raise ValueError(f"function-pointer report candidate set mismatch for {fp}")
            roots = set()
            for candidate in recomputed["candidates"]:
                if (candidate.get("target_aligned") is not True
                        or candidate.get("target_in_executable_section") is not True
                        or candidate.get("target_instruction_decoded") is not True):
                    raise ValueError(f"unvalidated function-pointer candidate for {fp}")
                roots.add(int(candidate["target_address"]))
            function_pointer_roots[fp] = roots
    workers = max(1, min(int(workers), 6))
    results = []
    with tempfile.TemporaryDirectory(prefix="lbpk-spu-entry-cfg-") as temp:
        workspace = Path(temp)
        # Ghidra is memory-heavy; a bounded executor avoids project races and oversubscription.
        from concurrent.futures import ThreadPoolExecutor, as_completed
        def run_one(record: dict[str, Any]) -> dict[str, Any]:
            fp = str(record["fingerprint"]).upper()
            kind = str(record["kind"])
            if kind not in {"elf", "raw_job"}:
                raise ValueError(f"unsupported SPU kind for {fp}")
            image = (root / record["source"]).resolve()
            if not image.is_relative_to(root) or not image.is_file():
                raise ValueError(f"missing/out-of-root SPU source for {fp}")
            data = image.read_bytes()
            digest = sha256_bytes(data)
            if len(data) != record.get("size") or fnv1a64(data) != fp or record.get("sha256", "").lower() != digest:
                raise ValueError(f"SPU image identity mismatch for {fp}")
            entry = _entry(record, data, kind)
            range_row = by_fp[fp]
            if range_row.get("status") != "ok":
                raise ValueError(f"Ghidra saved function range missing for {fp}")
            range_path = Path(range_row["ranges"]).resolve()
            if not range_path.is_file():
                raise ValueError(f"Ghidra exact range TSV missing for {fp}")
            bodies, entries = read_function_ranges(range_path)
            roots_path = workspace / fp / "roots.txt"
            root_addresses = {entry}
            if all_function_roots and kind == "elf":
                root_addresses.update(entries)
            if all_raw_function_roots and kind == "raw_job":
                root_addresses.update(entries)
            if function_pointer_roots.get(fp):
                root_addresses.update(function_pointer_roots[fp])
            if len(root_addresses) > 1:
                roots_path.parent.mkdir(parents=True, exist_ok=True)
                roots_path.write_text("".join(f"{address:x}\n" for address in sorted(root_addresses)),
                                      encoding="ascii")
            cfg_output = workspace / f"{fp}.tsv"
            stats = _run_ghidra(image, fp, kind, entry, cfg_output, workspace / fp,
                                ghidra_dir.resolve(), java_home.resolve(), timeout_seconds)
            instructions, edges = parse_cfg_tsv(cfg_output)
            summary = summarize_reachability(instructions, edges, bodies, entries, entry, kind, stats)
            scope_failures = parse_scope_failures(cfg_output)
            if len(scope_failures) != stats["out_of_scope"]:
                raise ValueError(f"Ghidra scope-failure records disagree with CFG stats for {fp}")
            summary["out_of_scope_target_details"] = scope_failures
            unresolved_sites = parse_unresolved_flow_sites(cfg_output)
            if len(unresolved_sites) != stats["indirect"]:
                raise ValueError(f"Ghidra unresolved-flow records disagree with CFG stats for {fp}")
            summary["unresolved_flow_sites"] = unresolved_sites
            decode = analyze(data, fp, digest, scan_raw_blob=(kind == "raw_job"))
            unknown = [(int(r["address"]), int(r["address"]) + int(r["size_bytes"]))
                       for sec in decode["sections"] for r in sec["undecoded_ranges"]
                       if int(r["size_bytes"]) >= 4]
            reached_unknown = [row for row in instructions if any(lo <= row["address"] < hi for lo, hi in unknown)]
            summary["local_decoder_unknown_reachable_instruction_count"] = len(reached_unknown)
            summary["fingerprint"] = fp
            policies = ["verified_image_entry"]
            if all_function_roots and kind == "elf":
                policies.append("all_saved_ghidra_function_entries")
            if all_raw_function_roots and kind == "raw_job":
                policies.append("all_saved_ghidra_raw_function_entries_overapproximation")
            if function_pointer_roots.get(fp):
                policies.append("validated_elf_function_pointer_table_entries")
            summary["root_policy"] = "+".join(policies)
            summary["root_count"] = len(root_addresses)
            summary["function_pointer_table_root_count"] = len(function_pointer_roots.get(fp, set()))
            summary["image_id"] = record.get("image_id")
            summary["source_sha256"] = digest
            summary["ghidra_range_sha256"] = sha256_file(range_path)
            return summary
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(run_one, row): row for row in records}
            for future in as_completed(futures):
                results.append(future.result())
    results.sort(key=lambda row: (row["kind"], row["source_sha256"]))
    by_kind = {}
    for kind in ("elf", "raw_job"):
        group = [row for row in results if row["kind"] == kind]
        by_kind[kind] = {
            "images": len(group),
            "reachable_instruction_count": sum(row["reachable_instruction_count"] for row in group),
            "reachable_instruction_bytes": sum(row["reachable_instruction_bytes"] for row in group),
            "reachable_bytes_outside_saved_function_bodies": sum(row["reachable_bytes_outside_saved_function_bodies"] for row in group),
            "reachable_unowned_instruction_count": sum(row["reachable_unowned_instruction_count"] for row in group),
            "indirect_or_unresolved_flows": sum(row["unresolved_or_indirect_flow_count"] for row in group),
            "missing_instruction_count": sum(row["missing_instruction_count"] for row in group),
            "out_of_scope_target_count": sum(row["out_of_scope_target_count"] for row in group),
            "local_decoder_unknown_reachable_instruction_count": sum(
                row["local_decoder_unknown_reachable_instruction_count"] for row in group),
            "instruction_cap_images": sum(row["instruction_cap_reached"] for row in group),
        }
    call_class_names = sorted({key for row in results for key in row["direct_call_target_classes"]})
    branch_class_names = sorted({key for row in results for key in row["direct_branch_target_classes"]})
    return {
        "schema": SCHEMA,
        "tool": "tools/audit_spu_entry_cfg.py",
        "inputs": {"registry_sha256": registry_hash,
                   "range_manifest_sha256": sha256_file(range_manifest_path),
                   "function_pointer_tables_report_sha256": function_pointer_report_hash,
                   "ghidra_script_sha256": sha256_file(JAVA_SCRIPT)},
        "settings": {"workers": workers, "timeout_seconds": timeout_seconds,
                     "analysis_mode": "Ghidra -noanalysis; disassemble from verified image entries or saved Ghidra function entries; do not create functions",
                     "all_function_roots": all_function_roots,
                     "all_raw_function_roots_overapproximation": all_raw_function_roots,
                     "function_pointer_table_roots": function_pointer_tables_path is not None},
        "summary": {
            "images": len(results),
            "elf_images": sum(row["kind"] == "elf" for row in results),
            "raw_job_images": sum(row["kind"] == "raw_job" for row in results),
            "reachable_instruction_count": sum(row["reachable_instruction_count"] for row in results),
            "reachable_instruction_bytes": sum(row["reachable_instruction_bytes"] for row in results),
            "reachable_bytes_outside_saved_function_bodies": sum(row["reachable_bytes_outside_saved_function_bodies"] for row in results),
            "reachable_unowned_instruction_count": sum(row["reachable_unowned_instruction_count"] for row in results),
            "direct_call_target_classes": {k: sum(row["direct_call_target_classes"].get(k, 0) for row in results) for k in call_class_names},
            "direct_branch_target_classes": {k: sum(row["direct_branch_target_classes"].get(k, 0) for row in results) for k in branch_class_names},
            "local_decoder_unknown_reachable_instruction_count": sum(row["local_decoder_unknown_reachable_instruction_count"] for row in results),
            "indirect_or_unresolved_flows": sum(row["unresolved_or_indirect_flow_count"] for row in results),
            "missing_instruction_count": sum(row["missing_instruction_count"] for row in results),
            "out_of_scope_target_count": sum(row["out_of_scope_target_count"] for row in results),
            "instruction_cap_images": sum(row["instruction_cap_reached"] for row in results),
            "by_kind": by_kind,
        },
        "images": results,
        "limitations": [
            "CFG traversal starts only at the hash-verified ELF e_entry or registry raw entry and follows Ghidra direct flows plus fallthrough.",
            "Indirect branches and computed call targets are not resolved.",
            "Reachable instructions outside saved Ghidra function bodies are not promoted to functions.",
            "Raw jobs have no proven code/data boundary; entry-rooted fallthrough may traverse data and remains candidate evidence.",
            "All-saved-function-root traversal for raw jobs is an over-approximation and may decode data as code.",
            "Ghidra decoding of a reachable word is not a semantic correctness or runtime reachability proof.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--range-manifest", type=Path, required=True)
    parser.add_argument("--ghidra-dir", type=Path,
                        default=Path(os.environ["GHIDRA_INSTALL_DIR"]) if os.environ.get("GHIDRA_INSTALL_DIR") else None)
    parser.add_argument("--java-home", type=Path,
                        default=Path(os.environ["JAVA_HOME"]) if os.environ.get("JAVA_HOME") else None)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--all-function-roots", action="store_true",
                        help="For ELF images, traverse CFGs from every saved Ghidra function entry; raw jobs remain entry-rooted.")
    parser.add_argument("--all-raw-function-roots", action="store_true",
                        help="Traverse from every saved Ghidra raw-job function entry; may include data and is over-approximate.")
    parser.add_argument("--function-pointer-tables-report", type=Path,
                        help="Add hash-verified ELF .ctors/.dtors/init-array targets as extra CFG roots; requires a matching audit report.")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/spu_entry_cfg_coverage.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(args.root.resolve() / "build/private"):
        parser.error("report must be written under ROOT/build/private")
    if args.ghidra_dir is None or args.java_home is None or not args.ghidra_dir.is_dir() or not args.java_home.is_dir():
        parser.error("set --ghidra-dir and --java-home (or GHIDRA_INSTALL_DIR and JAVA_HOME)")
    try:
        report = build_report(args.root, args.registry, args.range_manifest,
                              args.ghidra_dir, args.java_home, args.workers, args.timeout_seconds,
                              args.all_function_roots, args.function_pointer_tables_report,
                              args.all_raw_function_roots)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
