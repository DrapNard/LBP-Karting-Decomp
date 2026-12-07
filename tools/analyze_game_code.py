#!/usr/bin/env python3
"""Reproducibly create PPU/Ghidra and SPU provenance inventories for LBPK."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def run(command: list[str]) -> None:
    print("[analysis] " + " ".join(command), flush=True)
    subprocess.run(command, check=True)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--functions", type=Path, default=root / "out/EBOOT.functions.json",
                        help="existing lifted function range manifest")
    parser.add_argument("--ghidra-inventory", type=Path,
                        help="reuse an existing function_inventory.json; otherwise run Ghidra")
    parser.add_argument("--refresh-ghidra", action="store_true",
                        help="refresh the saved Ghidra map through its persistent project")
    parser.add_argument("--ghidra-dir", type=Path,
                        help="Ghidra install directory (or GHIDRA_INSTALL_DIR)")
    parser.add_argument("--max-cpu", type=int, default=4)
    parser.add_argument("--output-dir", type=Path, default=root / "build/analysis")
    args = parser.parse_args()

    elf = args.elf.resolve()
    ranges = args.functions.resolve()
    out = args.output_dir.resolve()
    if not elf.is_file():
        parser.error(f"ELF not found: {elf}")
    if not ranges.is_file():
        parser.error(f"function manifest not found: {ranges}")
    out.mkdir(parents=True, exist_ok=True)

    ghidra_out = out / "ghidra-ppu-export"
    ghidra_inventory = args.ghidra_inventory.resolve() if args.ghidra_inventory else (
        ghidra_out / "function_inventory.json")
    expected_elf_hash = hashlib.sha256(elf.read_bytes()).hexdigest()
    manifest_path = ghidra_out / "analysis_manifest.json"
    if args.ghidra_inventory is None and ghidra_inventory.is_file():
        if not manifest_path.is_file() and not args.refresh_ghidra:
            parser.error(f"cached Ghidra map lacks provenance manifest: {manifest_path}; use --refresh-ghidra")
        if manifest_path.is_file():
            cached_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if cached_manifest.get("elf_sha256") != expected_elf_hash:
                parser.error("cached Ghidra map belongs to different ELF bytes; use a new analysis project/output directory")
    if args.ghidra_inventory is None and (args.refresh_ghidra or not ghidra_inventory.is_file()):
        ghidra_dir = args.ghidra_dir or Path.home() / ".local/opt/ghidra_12.1.4_PUBLIC"
        ghidra_dir = ghidra_dir.resolve()
        project_dir = out / "ghidra-ppu"
        command = [sys.executable, str(root / "ps3recomp/tools/ghidra_inventory.py"),
                   str(elf), "--output", str(ghidra_out), "--ghidra-dir", str(ghidra_dir),
                   "--project-dir", str(project_dir)]
        if project_dir.joinpath("lbpk_inventory.gpr").is_file():
            command.append("--reuse-project")
        if args.max_cpu:
            command.extend(("--max-cpu", str(args.max_cpu)))
        run(command)
    if not ghidra_inventory.is_file():
        parser.error(f"Ghidra function inventory not found: {ghidra_inventory}")
    symbol_map = ghidra_inventory.parent / "symbol_provenance.json"
    if not symbol_map.is_file():
        parser.error(f"Ghidra symbol/signature sidecar not found: {symbol_map}")

    lifter_map = out / "lifter-map"
    run([sys.executable, str(root / "tools/ghidra_lifter_map.py"),
         "--ghidra-functions", str(ghidra_inventory), "--symbols", str(symbol_map),
         "--registry", str(root / "registry/ppu_symbols.consolidated.json"),
         "--baseline-functions", str(ranges), "--output-dir", str(lifter_map)])

    spu_inventory = out / "spu_inventory.json"
    run([sys.executable, str(root / "tools/inventory_spu.py"),
         "--root", str(root), "--strict", "--output", str(spu_inventory)])
    report = out / "code_inventory.json"
    modules_report = out / "code_modules.json"
    combine = [sys.executable, str(root / "tools/build_code_inventory.py"),
               "--elf", str(elf), "--functions", str(lifter_map / "functions.json"),
               "--generated-dir", str(root / "generated/ppu"),
               "--ghidra-functions", str(ghidra_inventory), "--spu", str(spu_inventory),
               "--annotations", str(root / "registry/ppu_symbols.consolidated.json"),
               "--symbols", str(symbol_map), "--output", str(report),
               "--modules-output", str(modules_report)]
    run(combine)

    summary = json.loads(report.read_text(encoding="utf-8"))["summary"]
    module_summary = json.loads(modules_report.read_text(encoding="utf-8"))["summary"]
    print(json.dumps({"report": str(report), "modules_report": str(modules_report),
                      **summary, **module_summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
