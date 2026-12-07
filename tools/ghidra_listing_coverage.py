#!/usr/bin/env python3
"""Export aggregate instruction/data coverage from an existing Ghidra project.

The saved project is opened read-only and with analysis disabled. The report
contains only counts/byte totals and source hashes; it never exports addresses,
instruction bytes, disassembly, labels, or decompiler text.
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
PS3RECOMP_TOOLS = REPO / "ps3recomp" / "tools"
sys.path.insert(0, str(PS3RECOMP_TOOLS))
from ghidra_analyze import find_ghidra  # noqa: E402


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_aggregate(doc: Any, expected_elf_sha256: str) -> None:
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise ValueError("unsupported Ghidra listing coverage schema")
    if doc.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("export does not prove read-only/no-analysis mode")
    if doc.get("elf_sha256") != expected_elf_sha256:
        raise ValueError("listing report ELF hash mismatch")
    totals = doc.get("totals")
    if not isinstance(totals, dict):
        raise ValueError("missing aggregate totals")
    required = (
        "executable_bytes", "instruction_bytes", "defined_data_bytes",
        "unclassified_bytes", "function_range_union_bytes",
        "instruction_bytes_inside_functions", "instruction_bytes_outside_functions",
        "function_bytes_without_instruction", "instruction_count",
        "defined_data_unit_count", "function_count", "functions_with_executable_bytes",
    )
    for key in required:
        value = totals.get(key)
        if not isinstance(value, int) or value < 0:
            raise ValueError(f"invalid aggregate integer: {key}")
    if totals["instruction_bytes"] + totals["defined_data_bytes"] + totals["unclassified_bytes"] != totals["executable_bytes"]:
        raise ValueError("instruction/data/unclassified byte totals do not partition executable memory")
    if totals["instruction_bytes_inside_functions"] + totals["instruction_bytes_outside_functions"] != totals["instruction_bytes"]:
        raise ValueError("instruction/function overlap totals are inconsistent")
    if totals["instruction_bytes_inside_functions"] + totals["function_bytes_without_instruction"] != totals["function_range_union_bytes"]:
        raise ValueError("function/instruction byte totals are inconsistent")
    if totals["functions_with_executable_bytes"] > totals["function_count"]:
        raise ValueError("functions with executable bytes exceed total functions")
    if "addresses" in doc or "instructions" in doc or "disassembly" in doc:
        raise ValueError("report must not contain addresses or instruction listings")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", type=Path, default=REPO / "build/analysis/ghidra-ppu")
    parser.add_argument("--project-name", default="lbpk_inventory")
    parser.add_argument("--program-name", default="EBOOT.elf")
    parser.add_argument("--manifest", type=Path,
                        default=REPO / "build/analysis/ghidra-ppu-export/analysis_manifest.json")
    parser.add_argument("--ghidra-dir", type=Path,
                        default=Path.home() / ".local/opt/ghidra_12.1.4_PUBLIC")
    parser.add_argument("--output", type=Path,
                        default=REPO / "build/private/ghidra_listing_coverage.json")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--max-cpu", type=int, default=2)
    args = parser.parse_args(argv)

    project_dir = args.project_dir.resolve()
    manifest_path = args.manifest.resolve()
    output = args.output.resolve()
    if not (project_dir / f"{args.project_name}.gpr").is_file():
        parser.error(f"existing Ghidra project not found: {project_dir}/{args.project_name}.gpr")
    if not manifest_path.is_file():
        parser.error(f"analysis manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    elf = Path(manifest.get("elf_path", "")).resolve()
    elf_sha256 = manifest.get("elf_sha256")
    if not elf.is_file() or sha256_file(elf) != elf_sha256:
        parser.error("saved Ghidra manifest does not match the source ELF")
    if args.timeout_seconds < 1 or args.timeout_seconds > 900:
        parser.error("--timeout-seconds must be between 1 and 900")
    if args.max_cpu < 1 or args.max_cpu > 8:
        parser.error("--max-cpu must be between 1 and 8")
    private_root = (REPO / "build/private").resolve()
    try:
        output.relative_to(private_root)
    except ValueError:
        parser.error("aggregate listing report must be written under build/private")

    _, headless = find_ghidra(str(args.ghidra_dir.resolve()))
    if not headless:
        parser.error(f"Ghidra analyzeHeadless not found under {args.ghidra_dir}")
    script = TOOLS / "ghidra_listing" / "ExportListingCoverage.java"
    if not script.is_file():
        parser.error(f"GhidraScript missing: {script}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lbpk-ghidra-listing-") as temp_dir:
        command = [headless, str(project_dir), args.project_name,
                   "-process", args.program_name, "-noanalysis", "-readOnly",
                   "-scriptPath", str(script.parent), "-postScript", script.name,
                   str(output), str(elf_sha256), "-max-cpu", str(args.max_cpu)]
        print("[ghidra-listing] opening saved project read-only; analysis disabled", flush=True)
        result = subprocess.run(command, cwd=temp_dir, check=False)
        if result.returncode:
            return result.returncode
    try:
        doc = json.loads(output.read_text(encoding="utf-8"))
        validate_aggregate(doc, elf_sha256)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"[ghidra-listing] invalid aggregate report: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"output": str(output), "elf_sha256": elf_sha256,
                      "totals": doc["totals"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
