#!/usr/bin/env python3
"""Export address intervals from the saved Ghidra Listing, read-only.

Unlike ghidra_listing_coverage.py, this private companion includes ranges and
direct flow destinations so a later targeted sweep can inspect unclassified
bytes. It never writes to the source project or exports instruction bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent
sys.path.insert(0, str(REPO / "ps3recomp" / "tools"))
from ghidra_analyze import find_ghidra  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_address(value: Any) -> int:
    return int(str(value), 0)


def interval_bytes(ranges: list[dict]) -> int:
    total = 0
    previous_end = None
    for row in ranges:
        start, end = parse_address(row["start"]), parse_address(row["end"])
        if end < start or (previous_end is not None and start <= previous_end):
            raise ValueError("ranges must be ordered, nonempty, and nonoverlapping")
        total += end - start + 1
        previous_end = end
    return total


def interval_contains(ranges: list[dict], address: int) -> bool:
    lo, hi = 0, len(ranges)
    while lo < hi:
        mid = (lo + hi) // 2
        if parse_address(ranges[mid]["start"]) <= address:
            lo = mid + 1
        else:
            hi = mid
    index = lo - 1
    return index >= 0 and parse_address(ranges[index]["end"]) >= address


def validate_ranges(doc: Any, expected_elf_sha256: str) -> None:
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise ValueError("unsupported Ghidra coverage range schema")
    if doc.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("range export does not prove read-only/no-analysis mode")
    if doc.get("elf_sha256") != expected_elf_sha256:
        raise ValueError("Ghidra range export ELF hash mismatch")
    ranges = doc.get("ranges")
    totals = doc.get("totals")
    flows = doc.get("direct_targets")
    if not isinstance(ranges, dict) or not isinstance(totals, dict) or not isinstance(flows, dict):
        raise ValueError("missing Ghidra range, totals, or target section")
    for name in ("memory_executable", "instructions", "defined_data", "unclassified", "function_bodies"):
        if not isinstance(ranges.get(name), list):
            raise ValueError(f"missing interval array: {name}")
        interval_bytes(ranges[name])
    for name in ("calls", "branches"):
        if not isinstance(flows.get(name), list):
            raise ValueError(f"missing direct target array: {name}")
        normalized = [parse_address(value) for value in flows[name]]
        if normalized != sorted(set(normalized)):
            raise ValueError(f"target addresses are not sorted and unique: {name}")
    for key in ("executable_bytes", "instruction_bytes", "defined_data_bytes", "unclassified_bytes", "function_range_union_bytes"):
        if not isinstance(totals.get(key), int) or totals[key] < 0:
            raise ValueError(f"bad Ghidra aggregate total: {key}")
    if interval_bytes(ranges["memory_executable"]) != totals["executable_bytes"]:
        raise ValueError("executable interval bytes disagree with the aggregate")
    if interval_bytes(ranges["instructions"]) != totals["instruction_bytes"]:
        raise ValueError("instruction interval bytes disagree with the aggregate")
    if interval_bytes(ranges["defined_data"]) < totals["defined_data_bytes"]:
        raise ValueError("defined data intervals are smaller than aggregate data bytes")
    if interval_bytes(ranges["unclassified"]) != totals["unclassified_bytes"]:
        raise ValueError("unclassified interval bytes disagree with the aggregate")
    if interval_bytes(ranges["function_bodies"]) != totals["function_range_union_bytes"]:
        raise ValueError("function body interval bytes disagree with the aggregate")
    orphan_edges = doc.get("orphan_flow_edges")
    if orphan_edges is not None:
        if not isinstance(orphan_edges, list):
            raise ValueError("orphan_flow_edges must be an array")
        if totals.get("orphan_flow_edge_count") != len(orphan_edges):
            raise ValueError("orphan flow edge count disagrees with aggregate")
        normalized_edges = []
        for edge in orphan_edges:
            if not isinstance(edge, dict):
                raise ValueError("orphan flow edge must be an object")
            source, target = parse_address(edge.get("source")), parse_address(edge.get("target"))
            source_function = edge.get("source_function")
            ownership = edge.get("source_ownership")
            kind = edge.get("kind")
            if kind not in ("call", "branch"):
                raise ValueError("orphan flow edge kind must be call or branch")
            if ownership not in ("function_entry", "function_body", "unknown"):
                raise ValueError("unknown orphan flow source ownership")
            if not interval_contains(ranges["instructions"], source):
                raise ValueError("orphan flow source is not a saved instruction")
            if not interval_contains(ranges["instructions"], target):
                raise ValueError("orphan flow target is not a saved instruction")
            target_is_owned = interval_contains(ranges["function_bodies"], target)
            source_is_owned = interval_contains(ranges["function_bodies"], source)
            if target_is_owned:
                raise ValueError("orphan flow target lies in a function body")
            if ownership == "unknown":
                if source_function is not None or source_is_owned:
                    raise ValueError("unknown source ownership conflicts with function-body ranges")
            else:
                if not isinstance(source_function, str):
                    raise ValueError("owned source must name its containing function")
                function_entry = parse_address(source_function)
                if not source_is_owned or not interval_contains(ranges["function_bodies"], function_entry):
                    raise ValueError("owned source or its function entry is outside function bodies")
                if ownership == "function_entry" and source != function_entry:
                    raise ValueError("function-entry source does not match containing function entry")
                if ownership == "function_body" and source == function_entry:
                    raise ValueError("function-body source equals function entry")
            normalized_edges.append((source, target, kind))
        if normalized_edges != sorted(set(normalized_edges)):
            raise ValueError("orphan flow edges must be sorted and unique")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", type=Path, default=REPO / "build/analysis/ghidra-ppu")
    parser.add_argument("--project-name", default="lbpk_inventory")
    parser.add_argument("--program-name", default="EBOOT.elf")
    parser.add_argument("--manifest", type=Path,
                        default=REPO / "build/analysis/ghidra-ppu-export/analysis_manifest.json")
    parser.add_argument("--ghidra-dir", type=Path, default=Path.home() / ".local/opt/ghidra_12.1.4_PUBLIC")
    parser.add_argument("--aggregate", type=Path, default=REPO / "build/private/ghidra_listing_coverage.json")
    parser.add_argument("--output", type=Path, default=REPO / "build/private/ghidra_listing_ranges.json")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--max-cpu", type=int, default=2)
    args = parser.parse_args(argv)

    project_dir, manifest_path, output = args.project_dir.resolve(), args.manifest.resolve(), args.output.resolve()
    private_root = (REPO / "build/private").resolve()
    if private_root not in output.parents:
        parser.error("address-bearing Ghidra range exports must stay under build/private")
    if not (project_dir / f"{args.project_name}.gpr").is_file():
        parser.error(f"Ghidra project not found: {project_dir}/{args.project_name}.gpr")
    if not manifest_path.is_file():
        parser.error(f"Ghidra source manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    elf = Path(manifest.get("elf_path", "")).resolve()
    elf_sha256 = manifest.get("elf_sha256")
    if not elf.is_file() or sha256_file(elf) != elf_sha256:
        parser.error("saved Ghidra manifest does not match the current ELF")
    if args.timeout_seconds < 1 or args.timeout_seconds > 900 or args.max_cpu < 1 or args.max_cpu > 8:
        parser.error("timeout or CPU limit is outside the safe configured range")
    try:
        _, headless = find_ghidra(str(args.ghidra_dir.resolve()))
    except Exception as error:
        parser.error(str(error))
    script = TOOLS / "ghidra_listing" / "ExportCoverageIntervals.java"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lbpk-ghidra-ranges-") as temp_dir:
        command = [headless, str(project_dir), args.project_name,
                   "-process", args.program_name, "-noanalysis", "-readOnly",
                   "-scriptPath", str(script.parent), "-postScript", script.name,
                   str(output), str(elf_sha256), "-max-cpu", str(args.max_cpu)]
        result = subprocess.run(command, cwd=temp_dir, check=False, timeout=args.timeout_seconds)
        if result.returncode:
            return result.returncode
    try:
        doc = json.loads(output.read_text(encoding="utf-8"))
        validate_ranges(doc, elf_sha256)
        if args.aggregate.is_file():
            aggregate = json.loads(args.aggregate.read_text(encoding="utf-8"))
            if aggregate.get("elf_sha256") != elf_sha256:
                raise ValueError("aggregate and range report reference different ELFs")
            keys = ("executable_bytes", "instruction_bytes", "defined_data_bytes",
                    "unclassified_bytes", "function_range_union_bytes")
            if any(doc["totals"].get(key) != aggregate.get("totals", {}).get(key) for key in keys):
                raise ValueError("range export and saved aggregate totals disagree")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"[ghidra-ranges] invalid private export: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"output": str(output), "elf_sha256": elf_sha256,
                      "totals": doc["totals"],
                      "direct_call_targets": len(doc["direct_targets"]["calls"]),
                      "direct_branch_targets": len(doc["direct_targets"]["branches"])}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
