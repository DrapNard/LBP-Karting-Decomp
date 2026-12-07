#!/usr/bin/env python3
"""Recover SPU targets reached by verified constructor-table tail branches.

Every added root is linked to a hash-verified table pointer, a Ghidra body that
starts at that pointer, byte-decoded body instructions, and an unconditional
SPU `br` at the body's end. Recovered target bodies remain candidates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SPU_TOOLS = str(ROOT / "ps3recomp/tools")
if SPU_TOOLS not in sys.path:
    sys.path.insert(0, SPU_TOOLS)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def derive_tail_targets(functions: list[dict[str, Any]], table_entries: set[int],
                        executable_sections: list[dict[str, Any]],
                        saved_ranges: list[tuple[int, int]]) -> dict[int, list[int]]:
    """Return executable targets from passing table-root bodies ending in SPU br."""
    from spu_disasm import disassemble_spu

    parents: dict[int, list[int]] = {}
    for function in functions:
        entry = int(function.get("entry", -1))
        if (entry not in table_entries or function.get("candidate_body_boundary_checks_pass") is not True
                or function.get("candidate_body_last_mnemonic") != "br"):
            continue
        instructions = []
        for lo, hi in function.get("ranges", []):
            section = next((row for row in executable_sections
                            if row["address"] <= lo and hi <= row["address"] + row["size"]), None)
            if section is None or lo % 4 or hi % 4:
                instructions = []
                break
            offset = lo - section["address"]
            instructions.extend(disassemble_spu(section["data"][offset:offset + hi - lo], lo))
        instructions.sort(key=lambda row: row.addr)
        if (not instructions or instructions[0].addr != entry or instructions[-1].mnemonic != "br"
                or any(row.mnemonic == ".word" for row in instructions)):
            continue
        match = re.fullmatch(r"\s*0x([0-9A-Fa-f]+)\s*", instructions[-1].operands)
        if not match:
            continue
        target = int(match.group(1), 16)
        if target % 4 or any(lo <= target < hi for lo, hi in function.get("ranges", [])):
            continue
        if any(lo <= target < hi for lo, hi in saved_ranges):
            continue
        section = next((row for row in executable_sections
                        if row["address"] <= target and target + 4 <= row["address"] + row["size"]), None)
        if section is None:
            continue
        offset = target - section["address"]
        target_instruction = disassemble_spu(section["data"][offset:offset + 4], target)
        if len(target_instruction) != 1 or target_instruction[0].mnemonic == ".word":
            continue
        parents.setdefault(target, []).append(entry)
    return {target: sorted(set(entries)) for target, entries in sorted(parents.items())}


def build_report(root: Path, registry_path: Path, range_manifest_path: Path,
                 pointer_tables_path: Path, pointer_bodies_path: Path,
                 ghidra_dir: Path, java_home: Path, timeout: int = 180) -> dict[str, Any]:
    from audit_spu_entry_cfg import read_function_ranges
    from audit_spu_function_pointer_bodies import run_image, validate_candidate_body
    import audit_spu_function_pointer_tables as table_api
    from inventory_spu import fnv1a64

    root, registry_path = root.resolve(), registry_path.resolve()
    range_manifest_path, pointer_tables_path = range_manifest_path.resolve(), pointer_tables_path.resolve()
    pointer_bodies_path = pointer_bodies_path.resolve()
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    range_manifest = json.loads(range_manifest_path.read_text(encoding="utf-8"))
    pointer_tables = json.loads(pointer_tables_path.read_text(encoding="utf-8"))
    pointer_bodies = json.loads(pointer_bodies_path.read_text(encoding="utf-8"))
    registry_sha, range_sha = sha256_file(registry_path), sha256_file(range_manifest_path)
    for report, schema in ((pointer_tables, "lbpk.spu-function-pointer-tables.v1"),
                           (pointer_bodies, "lbpk.spu-function-pointer-bodies.v1")):
        if report.get("schema") != schema:
            raise ValueError(f"unsupported input report; expected {schema}")
        inputs = report.get("inputs", {})
        if inputs.get("registry_sha256") != registry_sha or inputs.get("range_manifest_sha256") != range_sha:
            raise ValueError("SPU pointer report identity hashes do not match current inputs")
    if pointer_bodies["inputs"].get("pointer_tables_sha256") != sha256_file(pointer_tables_path):
        raise ValueError("SPU pointer-body report was not derived from the supplied table report")
    exported = {str(row["fingerprint"]).upper(): row for row in range_manifest.get("results", [])}
    table_images = {str(row["fingerprint"]).upper(): row for row in pointer_tables.get("images", [])}
    body_images = {str(row["fingerprint"]).upper(): row for row in pointer_bodies.get("images", [])}
    records = {str(row["fingerprint"]).upper(): row for row in registry.get("programs", [])
               if row.get("kind") == "elf"}
    if set(exported) != {str(row["fingerprint"]).upper() for row in registry.get("programs", [])}:
        raise ValueError("Ghidra range manifest does not exactly cover the SPU registry")
    if table_images.keys() != records.keys() or body_images.keys() != records.keys():
        raise ValueError("SPU pointer reports do not exactly cover the ELF image set")

    ghidra_dir, java_home = ghidra_dir.resolve(), java_home.resolve()
    rows = []
    total_roots = total_recovered = total_checked = total_checked_bytes = 0
    with __import__("tempfile").TemporaryDirectory(prefix="lbpk-spu-constructor-tail-") as temp:
        workspace = Path(temp)
        for fp, record in records.items():
            image = (root / record["source"]).resolve()
            if not image.is_relative_to(root) or not image.is_file():
                raise ValueError(f"missing/out-of-root source for {fp}")
            data = image.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if len(data) != record.get("size") or digest != record.get("sha256", "").lower() or fnv1a64(data) != fp:
                raise ValueError(f"image identity mismatch for {fp}")
            range_row = exported[fp]
            if range_row.get("status") != "ok":
                raise ValueError(f"missing saved Ghidra ranges for {fp}")
            range_path = Path(range_row["ranges"]).resolve()
            if (table_images[fp].get("image_sha256") != digest
                    or body_images[fp].get("image_sha256") != digest
                    or table_images[fp].get("ghidra_range_sha256") != sha256_file(range_path)):
                raise ValueError(f"stale pointer reports for {fp}")
            saved_ranges, _ = read_function_ranges(range_path)
            executable_sections = [section for section in table_api.parse_sections(data)
                                   if section["flags"] & table_api.SHF_EXECINSTR and section["data"]]
            table_entries = {int(candidate["target_address"])
                             for candidate in table_images[fp]["candidates"]}
            parents = derive_tail_targets(body_images[fp]["functions"], table_entries,
                                          executable_sections, saved_ranges)
            roots = set(parents)
            if roots:
                recovered = run_image(ghidra_dir / "support/analyzeHeadless", image, fp, roots,
                                      workspace, java_home, timeout)
                recovered_functions = []
                for function in recovered["functions"]:
                    function["source_table_entries"] = parents.get(function["entry"], [])
                    function["saved_body_overlap_bytes"] = sum(
                        max(0, min(hi, old_hi) - max(lo, old_lo))
                        for lo, hi in function["ranges"] for old_lo, old_hi in saved_ranges)
                    function.update(validate_candidate_body(function, executable_sections))
                    recovered_functions.append(function)
                rejected = recovered["rejected"]
            else:
                recovered_functions, rejected = [], []

            overlaps = set()
            for idx, left in enumerate(recovered_functions):
                for right in recovered_functions[idx + 1:]:
                    if any(max(lo, rlo) < min(hi, rhi)
                           for lo, hi in left["ranges"] for rlo, rhi in right["ranges"]):
                        overlaps.add(left["entry"])
                        overlaps.add(right["entry"])
            for function in recovered_functions:
                function["candidate_body_overlaps_other_recovered_target"] = function["entry"] in overlaps
                function["candidate_body_boundary_checks_pass"] &= function["entry"] not in overlaps
                if function["entry"] in overlaps:
                    function["candidate_body_validated_bytes"] = 0

            checked = sum(function["candidate_body_boundary_checks_pass"] for function in recovered_functions)
            checked_bytes = sum(function["candidate_body_validated_bytes"] for function in recovered_functions)
            row = {"fingerprint": fp, "image_sha256": digest,
                   "tail_branch_target_count": len(roots), "tail_branch_parent_count": sum(map(len, parents.values())),
                   "exact_entry_functions_recovered": len(recovered_functions),
                   "unrecovered_targets": rejected,
                   "candidate_functions_passing_boundary_checks": checked,
                   "candidate_body_bytes_passing_boundary_checks": checked_bytes,
                   "functions": recovered_functions}
            total_roots += len(roots)
            total_recovered += len(recovered_functions)
            total_checked += checked
            total_checked_bytes += checked_bytes
            rows.append(row)

    return {
        "schema": "lbpk.spu-constructor-tail-bodies.v1",
        "inputs": {"registry_sha256": registry_sha, "range_manifest_sha256": range_sha,
                   "pointer_tables_sha256": sha256_file(pointer_tables_path),
                   "pointer_bodies_sha256": sha256_file(pointer_bodies_path)},
        "summary": {"elf_images": len(rows), "constructor_tail_targets": total_roots,
                    "exact_entry_functions_recovered": total_recovered,
                    "candidate_functions_passing_boundary_checks": total_checked,
                    "candidate_body_bytes_passing_boundary_checks": total_checked_bytes},
        "interpretation_limits": [
            "A table-rooted unconditional tail branch strongly suggests a callee start but does not prove its source-level identity.",
            "Ghidra-created bodies passing byte-decode and terminal checks remain supplementary candidates.",
            "Candidate bodies are not merged into canonical SPU coverage.",
        ],
        "images": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--range-manifest", type=Path, required=True)
    parser.add_argument("--pointer-tables-report", type=Path, required=True)
    parser.add_argument("--pointer-bodies-report", type=Path, required=True)
    parser.add_argument("--ghidra-dir", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/spu_constructor_tail_bodies.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(args.root.resolve() / "build/private"):
        parser.error("report must be written under ROOT/build/private")
    try:
        report = build_report(args.root, args.registry, args.range_manifest,
                              args.pointer_tables_report, args.pointer_bodies_report,
                              args.ghidra_dir, args.java_home, args.timeout_seconds)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
