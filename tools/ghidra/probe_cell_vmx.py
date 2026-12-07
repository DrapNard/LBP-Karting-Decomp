#!/usr/bin/env python3
"""Probe Ghidra decoding with a temporary Cell VMX overlay and restore Ghidra."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from build_cell_vmx_sleigh import DEFAULT_GHIDRA, compile_overlay

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent
PROBE_SCRIPT = SCRIPT_DIR / "DisassembleCellVmxProbe.java"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_probe_output(output: str) -> dict[str, Any]:
    for line in output.splitlines():
        marker = "CELL_VMX_PROBE "
        if marker in line:
            payload = line.split(marker, 1)[1].strip()
            value, _end = json.JSONDecoder().raw_decode(payload)
            required = {
                "start", "end_inclusive", "disassemble_command_applied",
                "decoded_instructions", "decoded_bytes", "unfilled_word_bytes",
                "cell_vmx_opcode_counts",
            }
            if not isinstance(value, dict) or not required.issubset(value):
                raise ValueError("malformed Cell VMX Ghidra probe output")
            return value
    raise ValueError("Ghidra probe did not emit a CELL_VMX_PROBE record")


def run_probe(ghidra_dir: Path, elf: Path, start: int, end: int) -> dict[str, Any]:
    ghidra_dir, elf = ghidra_dir.resolve(), elf.resolve()
    if end < start or start & 3 or (end + 1) & 3:
        raise ValueError("the probe interval must be aligned, non-empty, and inclusive")
    if not elf.is_file():
        raise FileNotFoundError(elf)
    language_dir = ghidra_dir / "Ghidra/Processors/PowerPC/data/languages"
    language_file = language_dir / "ppc_64_be.sla"
    headless = ghidra_dir / "support/analyzeHeadless"
    if not language_file.is_file() or not headless.is_file():
        raise FileNotFoundError(f"Ghidra headless install not found under {ghidra_dir}")
    original_sha = sha256_file(language_file)

    private_root = ROOT / "build/private"
    private_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cell-vmx-probe-", dir=private_root) as temp_name:
        temp = Path(temp_name)
        project = temp / "project"
        project.mkdir()
        overlay_dir = temp / "language"
        manifest = compile_overlay(ghidra_dir, overlay_dir)
        compiled = overlay_dir / "ppc_64_be_cell.sla"
        original_copy = temp / "ppc_64_be.original.sla"
        shutil.copy2(language_file, original_copy)
        try:
            shutil.copy2(compiled, language_file)
            command = [
                str(headless), str(project), "cell-vmx-probe", "-import", str(elf),
                "-processor", "PowerPC:BE:64:64-32addr", "-noanalysis",
                "-scriptPath", str(SCRIPT_DIR), "-postScript", PROBE_SCRIPT.name,
                f"0x{start:X}", f"0x{end:X}",
            ]
            process = subprocess.run(
                command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, check=False, timeout=600,
            )
            if process.returncode != 0:
                raise RuntimeError(f"Ghidra probe failed (exit={process.returncode}):\n{process.stdout[-8000:]}")
            parsed = parse_probe_output(process.stdout)
        finally:
            shutil.copy2(original_copy, language_file)

    restored_sha = sha256_file(language_file)
    if restored_sha != original_sha:
        raise RuntimeError("Ghidra PowerPC language file was not restored byte-for-byte")
    return {
        "schema": "lbpk.ghidra-cell-vmx-probe.v1",
        "elf_sha256": sha256_file(elf),
        "overlay_sla_sha256": manifest["compiled_sla_sha256"],
        "original_ghidra_sla_sha256": original_sha,
        "restored_ghidra_sla_sha256": restored_sha,
        "probe": parsed,
        "limits": [
            "The overlay uses SLEIGH unimpl semantics: it verifies instruction decoding/fallthrough, not VMX p-code semantics.",
            "A disassembled instruction range is not by itself a function-boundary proof.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-dir", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--start", required=True, type=lambda s: int(s, 0))
    parser.add_argument("--end", required=True, type=lambda s: int(s, 0), help="inclusive end address")
    parser.add_argument("--output", type=Path, default=ROOT / "build/private/ghidra_cell_vmx_probe.json")
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / "build/private").resolve()):
        parser.error("report must be written under ROOT/build/private/")
    try:
        report = run_probe(args.ghidra_dir, args.elf, args.start, args.end)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"output": str(output), **report["probe"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
