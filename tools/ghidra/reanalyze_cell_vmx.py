#!/usr/bin/env python3
"""Run one isolated Ghidra analysis with the Cell-only VMX decode overlay."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from build_cell_vmx_sleigh import DEFAULT_GHIDRA, compile_overlay

ROOT = Path(__file__).resolve().parents[2]
COVERAGE_SCRIPT = ROOT / "tools/ghidra_listing/ExportCoverageIntervals.java"
INVENTORY_SCRIPT = ROOT / "ps3recomp/tools/ghidra/ExportFunctionInventory.java"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_output(path: Path) -> Path:
    result = path.resolve()
    if not result.is_relative_to((ROOT / "build/private").resolve()):
        raise ValueError("analysis output must stay under ROOT/build/private")
    if result.exists() and any(result.iterdir()):
        raise ValueError(f"analysis output directory is not empty: {result}")
    result.mkdir(parents=True, exist_ok=True)
    return result


def run_analysis(
    ghidra_dir: Path,
    elf: Path,
    output_dir: Path,
    max_cpu: int = 4,
    timeout_seconds: int = 900,
) -> dict[str, Any]:
    ghidra_dir, elf = ghidra_dir.resolve(), elf.resolve()
    if not elf.is_file():
        raise FileNotFoundError(elf)
    output_dir = validate_output(output_dir)
    language_dir = ghidra_dir / "Ghidra/Processors/PowerPC/data/languages"
    language_file = language_dir / "ppc_64_be.sla"
    headless = ghidra_dir / "support/analyzeHeadless"
    if not language_file.is_file() or not headless.is_file():
        raise FileNotFoundError(f"Ghidra headless install not found under {ghidra_dir}")
    for script in (COVERAGE_SCRIPT, INVENTORY_SCRIPT):
        if not script.is_file():
            raise FileNotFoundError(script)

    original_sha = sha256_file(language_file)
    overlay_dir = output_dir / "language"
    overlay = compile_overlay(ghidra_dir, overlay_dir)
    original_copy = output_dir / "ppc_64_be.original.sla"
    shutil.copy2(language_file, original_copy)
    project_dir = output_dir / "project"
    project_dir.mkdir()
    project_name = "LBPKCellVMX"
    elf_hash = sha256_file(elf)
    listing_path = output_dir / "ghidra_listing_coverage.json"
    inventory_dir = output_dir / "ghidra-ppu-export"
    log_path = output_dir / "ghidra.log"
    script_path = ";".join((str(COVERAGE_SCRIPT.parent), str(INVENTORY_SCRIPT.parent)))
    command = [
        str(headless), str(project_dir), project_name,
        "-import", str(elf), "-processor", "PowerPC:BE:64:64-32addr",
        "-analysisTimeoutPerFile", str(timeout_seconds), "-max-cpu", str(max_cpu),
        "-scriptPath", script_path,
        "-postScript", COVERAGE_SCRIPT.name, str(listing_path), elf_hash,
        "-postScript", INVENTORY_SCRIPT.name, str(inventory_dir),
    ]
    try:
        shutil.copy2(overlay_dir / "ppc_64_be_cell.sla", language_file)
        with log_path.open("w", encoding="utf-8") as stream:
            process = subprocess.run(
                command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                timeout=timeout_seconds + 120, check=False,
            )
        if process.returncode != 0:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-12000:]
            raise RuntimeError(f"Ghidra analysis failed (exit={process.returncode}):\n{tail}")
    finally:
        shutil.copy2(original_copy, language_file)

    restored_sha = sha256_file(language_file)
    if restored_sha != original_sha:
        raise RuntimeError("Ghidra PowerPC language file was not restored byte-for-byte")
    coverage = json.loads(listing_path.read_text(encoding="utf-8"))
    inventory = json.loads((inventory_dir / "function_inventory.json").read_text(encoding="utf-8"))
    return {
        "schema": "lbpk.ghidra-cell-vmx-reanalysis.v1",
        "elf_sha256": elf_hash,
        "overlay_sla_sha256": overlay["compiled_sla_sha256"],
        "original_ghidra_sla_sha256": original_sha,
        "restored_ghidra_sla_sha256": restored_sha,
        "output_dir": str(output_dir),
        "function_count": inventory.get("function_count"),
        "listing_totals": coverage.get("totals", {}),
        "report_paths": {
            "ghidra_log": str(log_path),
            "function_inventory": str(inventory_dir / "function_inventory.json"),
            "ghidra_listing_coverage": str(listing_path),
        },
        "limitations": [
            "The added Cell VMX patterns use unimpl SLEIGH semantics; this analysis confirms decode/flow recovery, not vector p-code semantics.",
            "Recovered function ranges still require independent boundary checks before being counted as confirmed original functions.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-dir", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-cpu", type=int, default=4)
    parser.add_argument("--timeout-seconds", type=int, default=900)
    args = parser.parse_args()
    try:
        report = run_analysis(args.ghidra_dir, args.elf, args.output_dir,
                              args.max_cpu, args.timeout_seconds)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    summary_path = Path(report["output_dir"]) / "reanalysis_summary.json"
    summary_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "summary": str(summary_path),
        "function_count": report["function_count"],
        "listing_totals": report["listing_totals"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
