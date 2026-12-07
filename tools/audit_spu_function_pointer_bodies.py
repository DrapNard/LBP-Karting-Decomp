#!/usr/bin/env python3
"""Use isolated Ghidra projects to recover bodies from validated ELF table roots.

This is a candidate-boundary audit. Ghidra-created bodies are reported separately
from saved project bodies and never silently promoted into canonical coverage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
JAVA_SCRIPT = ROOT / "tools/ghidra_spu_cfg/RecoverSpuPointerFunctions.java"
sys_path_tools = str(ROOT / "ps3recomp/tools")
import sys
if sys_path_tools not in sys.path:
    sys.path.insert(0, sys_path_tools)
import audit_spu_function_pointer_tables as API
from spu_disasm import disassemble_spu


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def validate_candidate_body(function: dict[str, Any], executable_sections: list[dict[str, Any]]) -> dict[str, Any]:
    instructions = []
    invalid_ranges = []
    for lo, hi in function.get("ranges", []):
        if lo % 4 or hi % 4 or hi <= lo:
            invalid_ranges.append([lo, hi])
            continue
        section = next((row for row in executable_sections
                        if row["address"] <= lo and hi <= row["address"] + row["size"]), None)
        if section is None:
            invalid_ranges.append([lo, hi])
            continue
        offset = lo - section["address"]
        instructions.extend(disassemble_spu(section["data"][offset:offset + hi - lo], lo))
    instructions.sort(key=lambda row: row.addr)
    expected_count = sum((hi - lo) // 4 for lo, hi in function.get("ranges", []))
    decoded = (not invalid_ranges and len(instructions) == expected_count
               and all(row.mnemonic != ".word" for row in instructions))
    last_mnemonic = instructions[-1].mnemonic if instructions else None
    no_saved_overlap = function.get("saved_body_overlap_bytes") == 0
    valid = (decoded and function.get("body_starts_at_entry") is True
             and function.get("entry_in_body") is True and no_saved_overlap
             and last_mnemonic in {"br", "bi"})
    # A stricter subset can be counted as verified table-rooted thunk bodies:
    # a single contiguous block, straight-line instructions up to one terminal
    # direct branch (to executable code) or `bi $r0` return. Keep the broader
    # Ghidra body candidates above separate because disconnected blocks or
    # internal control flow need a fuller CFG proof.
    control_flow = {"br", "brsl", "brz", "brnz", "brhz", "brhnz", "bi",
                    "bisl", "bisled", "iret", "stop"}
    ranges = function.get("ranges", [])
    single_block = len(ranges) == 1 and bool(instructions)
    straight_line_prefix = (single_block and all(row.mnemonic not in control_flow
                                                  for row in instructions[:-1]))
    terminal_target = None
    terminal_form_valid = False
    if instructions and last_mnemonic == "bi":
        terminal_form_valid = instructions[-1].operands.strip() == "$r0"
    elif instructions and last_mnemonic == "br":
        match = re.fullmatch(r"\s*0x([0-9A-Fa-f]+)\s*", instructions[-1].operands)
        if match:
            terminal_target = int(match.group(1), 16)
            target_section = next((row for row in executable_sections
                                   if row["address"] <= terminal_target
                                   and terminal_target + 4 <= row["address"] + row["size"]), None)
            target_insn = None
            if target_section is not None and terminal_target % 4 == 0:
                offset = terminal_target - target_section["address"]
                target_insn = disassemble_spu(target_section["data"][offset:offset + 4],
                                              terminal_target)
            terminal_form_valid = (terminal_target % 4 == 0 and target_insn
                                   and target_insn[0].mnemonic != ".word"
                                   and not any(lo <= terminal_target < hi for lo, hi in ranges))
    strict_thunk = (valid and single_block and straight_line_prefix and terminal_form_valid)
    return {"candidate_body_locally_decoded": decoded,
            "candidate_body_instruction_count": len(instructions),
            "candidate_body_last_mnemonic": last_mnemonic,
            "candidate_body_no_saved_range_overlap": no_saved_overlap,
            "candidate_body_boundary_checks_pass": valid,
            "candidate_body_boundary_evidence": (
                "validated table start; Ghidra body begins at entry; all body words decode; final instruction is unconditional SPU br/bi"
                if valid else "candidate did not satisfy every explicit boundary check"),
            "candidate_body_validated_bytes": function.get("body_address_count", 0) if valid else 0,
            "candidate_body_strict_thunk_checks_pass": strict_thunk,
            "candidate_body_strict_thunk_validated_bytes": (
                function.get("body_address_count", 0) if strict_thunk else 0),
            "candidate_body_strict_thunk_terminal_target": terminal_target,
            "candidate_body_strict_thunk_evidence": (
                "exact table root; single contiguous block; all words decode; straight-line prefix; terminal br to executable code or bi $r0"
                if strict_thunk else "does not satisfy strict single-block thunk proof"),
            "invalid_ranges": invalid_ranges}


def run_image(headless: Path, image: Path, fp: str, roots: set[int], workspace: Path,
              java_home: Path, timeout: int) -> dict[str, Any]:
    work = workspace / fp
    scripts, projects = work / "scripts", work / "projects"
    scripts.mkdir(parents=True)
    projects.mkdir()
    shutil.copy2(JAVA_SCRIPT, scripts / JAVA_SCRIPT.name)
    root_path, output_path = work / "roots.txt", work / "functions.tsv"
    root_path.write_text("".join(f"{address:x}\n" for address in sorted(roots)), encoding="ascii")
    command = [str(headless), str(projects), f"recover_{fp}", "-import", str(image),
               "-noanalysis", "-scriptPath", str(scripts), "-postScript", JAVA_SCRIPT.name,
               str(output_path), str(root_path), "-max-cpu", "1"]
    log_path = work / "ghidra.log"
    env = os.environ.copy()
    env["JAVA_HOME"] = str(java_home.resolve())
    with log_path.open("w", encoding="utf-8") as log:
        proc = subprocess.run(command, cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT,
                              timeout=timeout, check=False)
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"roots=(\d+) recovered=(\d+) rejected=(\d+)", log_text)
    if proc.returncode or not match or not output_path.is_file():
        raise RuntimeError(f"Ghidra body recovery failed for {fp}: {log_text[-2000:]}")
    functions, rejected, ranges = {}, [], {}
    for line in output_path.read_text(encoding="utf-8").splitlines():
        row = line.split("\t")
        if row[0] == "F" and len(row) == 6:
            address = int(row[1], 16)
            functions[address] = {"entry": address, "min": int(row[2], 16), "max_inclusive": int(row[3], 16),
                                 "body_address_count": int(row[4]), "name": row[5]}
            ranges[address] = []
        elif row[0] == "R" and len(row) == 4:
            address = int(row[1], 16)
            if address not in ranges:
                raise ValueError(f"body range precedes function record for {fp}:{address:#x}")
            lo, hi = int(row[2], 16), int(row[3], 16)
            if hi <= lo:
                raise ValueError(f"invalid recovered function range for {fp}:{address:#x}")
            ranges[address].append([lo, hi])
        elif row[0] == "X" and len(row) >= 3:
            rejected.append({"entry": int(row[1], 16), "reason": "\t".join(row[2:])})
        else:
            raise ValueError(f"malformed recovered-function TSV for {fp}")
    if len(functions) != int(match.group(2)) or len(rejected) != int(match.group(3)):
        raise ValueError(f"Ghidra body recovery counts disagree for {fp}")
    for address, function in functions.items():
        body_ranges = sorted(ranges[address])
        body_bytes = sum(hi - lo for lo, hi in body_ranges)
        if body_bytes != function["body_address_count"]:
            raise ValueError(f"recovered body-range size mismatch for {fp}:{address:#x}")
        function["ranges"] = body_ranges
        function["entry_in_body"] = any(lo <= address < hi for lo, hi in body_ranges)
        function["body_starts_at_entry"] = bool(body_ranges and min(lo for lo, _ in body_ranges) == address)
        function["body_contains_pre_entry_bytes"] = any(lo < address for lo, _ in body_ranges)
    return {"roots": int(match.group(1)), "recovered": len(functions), "rejected": rejected,
            "functions": [functions[a] for a in sorted(functions)]}


def build_report(root: Path, registry_path: Path, range_manifest_path: Path,
                 pointer_tables_path: Path, ghidra_dir: Path, java_home: Path,
                 timeout: int = 180) -> dict[str, Any]:
    from audit_spu_entry_cfg import read_function_ranges
    from audit_spu_function_pointer_tables import analyze_image
    from inventory_spu import fnv1a64

    root, registry_path = root.resolve(), registry_path.resolve()
    range_manifest_path, pointer_tables_path = range_manifest_path.resolve(), pointer_tables_path.resolve()
    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    manifest = json.loads(range_manifest_path.read_text(encoding="utf-8"))
    pointer_report = json.loads(pointer_tables_path.read_text(encoding="utf-8"))
    registry_hash, range_hash = sha256_file(registry_path), sha256_file(range_manifest_path)
    if manifest.get("registry_sha256") != registry_hash:
        raise ValueError("range manifest registry SHA-256 mismatch")
    if pointer_report.get("schema") != "lbpk.spu-function-pointer-tables.v1":
        raise ValueError("unsupported function-pointer report")
    if pointer_report.get("inputs") != {"registry_sha256": registry_hash,
                                         "range_manifest_sha256": range_hash}:
        raise ValueError("function-pointer report input hashes mismatch")
    exported = {str(row.get("fingerprint", "")).upper(): row for row in manifest.get("results", [])}
    pointers = {str(row.get("fingerprint", "")).upper(): row for row in pointer_report.get("images", [])}
    elf_records = [row for row in registry.get("programs", []) if row.get("kind") == "elf"]
    expected = {str(row.get("fingerprint", "")).upper() for row in elf_records}
    if set(exported) != {str(row.get("fingerprint", "")).upper() for row in registry["programs"]}:
        raise ValueError("range manifest does not exactly cover SPU registry")
    if set(pointers) != expected:
        raise ValueError("pointer-table report does not exactly cover ELF registry")

    ghidra_dir, java_home = ghidra_dir.resolve(), java_home.resolve()
    headless = ghidra_dir / "support/analyzeHeadless"
    if not headless.is_file() or not java_home.is_dir():
        raise ValueError("Ghidra headless or Java runtime not found")
    env_java = os.environ.get("JAVA_HOME")
    if env_java:
        java_home = Path(env_java).resolve()

    results = []
    with tempfile.TemporaryDirectory(prefix="lbpk-spu-pointer-bodies-") as temp:
        workspace = Path(temp)
        for record in elf_records:
            fp = str(record["fingerprint"]).upper()
            image = (root / record["source"]).resolve()
            if not image.is_relative_to(root) or not image.is_file():
                raise ValueError(f"missing/out-of-root source for {fp}")
            data_hash = sha256_file(image)
            data = image.read_bytes()
            if len(data) != record.get("size") or data_hash != record.get("sha256", "").lower() or fnv1a64(data) != fp:
                raise ValueError(f"SPU image identity mismatch for {fp}")
            range_row = exported[fp]
            if range_row.get("status") != "ok":
                raise ValueError(f"missing Ghidra ranges for {fp}")
            range_path = Path(range_row["ranges"]).resolve()
            if not range_path.is_file():
                raise ValueError(f"missing saved Ghidra ranges for {fp}")
            fresh = analyze_image(record, image, range_path)
            executable_sections = [section for section in API.parse_sections(data)
                                   if section["flags"] & 0x4 and section["data"]]
            supplied = pointers[fp]
            if supplied.get("image_sha256") != data_hash or supplied.get("ghidra_range_sha256") != sha256_file(range_path):
                raise ValueError(f"pointer-table report image/range hash mismatch for {fp}")
            expected_targets = sorted((int(row["target_address"]), row["table_section"],
                                       int(row["table_slot_address"])) for row in fresh["candidates"])
            supplied_targets = sorted((int(row["target_address"]), row["table_section"],
                                       int(row["table_slot_address"])) for row in supplied["candidates"])
            if expected_targets != supplied_targets or fresh["invalid_pointer_candidate_count"]:
                raise ValueError(f"pointer-table candidates failed independent verification for {fp}")
            roots = {int(row["target_address"]) for row in fresh["candidates"]}
            recovered = run_image(headless, image, fp, roots, workspace, java_home, timeout)
            old_ranges, old_entries = read_function_ranges(range_path)
            old_ranges = [[lo, hi] for lo, hi in old_ranges]
            for function in recovered["functions"]:
                function["exact_saved_entry_preexisting"] = function["entry"] in old_entries
                function["saved_body_overlap_bytes"] = sum(
                    max(0, min(hi, old_hi) - max(lo, old_lo))
                    for lo, hi in function["ranges"] for old_lo, old_hi in old_ranges)
                function["new_body_bytes_outside_saved_ranges"] = sum(
                    hi - lo - sum(max(0, min(hi, old_hi) - max(lo, old_lo))
                                  for old_lo, old_hi in old_ranges)
                    for lo, hi in function["ranges"])
                function.update(validate_candidate_body(function, executable_sections))
            results.append({"fingerprint": fp, "image_sha256": data_hash,
                            "function_pointer_root_count": len(roots), **recovered})

    total_roots = sum(row["function_pointer_root_count"] for row in results)
    functions = [function for row in results for function in row["functions"]]
    return {
        "schema": "lbpk.spu-function-pointer-bodies.v1",
        "inputs": {"registry_sha256": registry_hash, "range_manifest_sha256": range_hash,
                   "pointer_tables_sha256": sha256_file(pointer_tables_path),
                   "ghidra_script_sha256": sha256_file(JAVA_SCRIPT)},
        "settings": {"projects": "isolated temporary Ghidra project per image", "analysis": "-noanalysis; create functions only at validated table targets"},
        "summary": {"elf_images": len(results), "function_pointer_roots": total_roots,
                    "exact_entry_functions_recovered": sum(row["recovered"] for row in results),
                    "unrecovered_roots": sum(len(row["rejected"]) for row in results),
                    "bodies_starting_at_entry": sum(f["body_starts_at_entry"] for f in functions),
                    "bodies_with_pre_entry_bytes": sum(f["body_contains_pre_entry_bytes"] for f in functions),
                    "entry_inside_recovered_body": sum(f["entry_in_body"] for f in functions),
                    "new_recovered_body_bytes_outside_saved_ranges": sum(f["new_body_bytes_outside_saved_ranges"] for f in functions),
                    "candidate_functions_passing_boundary_checks": sum(f["candidate_body_boundary_checks_pass"] for f in functions),
                    "candidate_body_bytes_passing_boundary_checks": sum(f["candidate_body_validated_bytes"] for f in functions)},
        "interpretation_limits": [
            "createFunction acceptance is not independent proof of a correct semantic function boundary.",
            "Bodies are not merged into canonical coverage; entry/body contradictions remain flagged.",
            "Only registered ELF table roots are included; dynamic/runtime-loaded SPU programs need separate inventories.",
        ],
        "images": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    parser.add_argument("--range-manifest", type=Path, required=True)
    parser.add_argument("--pointer-tables-report", type=Path, required=True)
    parser.add_argument("--ghidra-dir", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/spu_function_pointer_bodies.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(args.root.resolve() / "build/private"):
        parser.error("report must be written under ROOT/build/private")
    try:
        report = build_report(args.root, args.registry, args.range_manifest, args.pointer_tables_report,
                              args.ghidra_dir, args.java_home, args.timeout_seconds)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), **report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
