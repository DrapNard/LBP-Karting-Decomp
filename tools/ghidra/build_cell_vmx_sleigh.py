#!/usr/bin/env python3
"""Compile a temporary Ghidra PowerPC language with Cell-only VMX decoding."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GHIDRA = Path(os.environ.get("GHIDRA_INSTALL_DIR", "/home/DrapNard/.local/opt/ghidra_12.1.4_PUBLIC"))
SLEIGH_RELATIVE = Path("Ghidra/Features/Decompiler/os/linux_x86_64/sleigh")
LANGUAGE_RELATIVE = Path("Ghidra/Processors/PowerPC/data/languages")
OUTPUT_DEFAULT = ROOT / "build/private/ghidra-cell-vmx-language"
SPECS_DIR = Path(__file__).resolve().parent


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compile_overlay(ghidra_dir: Path, output_dir: Path) -> dict:
    ghidra_dir = ghidra_dir.resolve()
    output_dir = output_dir.resolve()
    if not output_dir.is_relative_to((ROOT / "build/private").resolve()):
        raise ValueError("SLEIGH output must stay under ROOT/build/private")
    source_dir = ghidra_dir / LANGUAGE_RELATIVE
    sleigh = ghidra_dir / SLEIGH_RELATIVE
    if not source_dir.is_dir() or not sleigh.is_file():
        raise FileNotFoundError(f"Ghidra PowerPC language/compiler not found under {ghidra_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    for source in source_dir.glob("*.sinc"):
        shutil.copy2(source, output_dir / source.name)
    shutil.copy2(SPECS_DIR / "ppc_64_be_cell.slaspec", output_dir / "ppc_64_be_cell.slaspec")
    shutil.copy2(SPECS_DIR / "cell_vmx.sinc", output_dir / "cell_vmx.sinc")
    target = output_dir / "ppc_64_be_cell.sla"
    subprocess.run([str(sleigh), "ppc_64_be_cell.slaspec", target.name], cwd=output_dir, check=True)
    source_files = sorted(output_dir.glob("*.sinc")) + [output_dir / "ppc_64_be_cell.slaspec"]
    manifest = {
        "schema": "lbpk.ghidra-cell-vmx-sleigh.v1",
        "ghidra_install": str(ghidra_dir),
        "source_hashes": {p.name: sha256(p.read_bytes()) for p in source_files},
        "compiled_sla_sha256": sha256(target.read_bytes()),
        "compiled_sla_bytes": target.stat().st_size,
        "cell_only_opcodes": ["lvlx", "lvrx", "lvlxl", "lvrxl", "stvlx", "stvrx", "stvlxl", "stvrxl"],
        "semantics": "decode-only SLEIGH constructors use unimpl; no architectural p-code semantics are claimed",
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-dir", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DEFAULT)
    args = parser.parse_args()
    try:
        manifest = compile_overlay(args.ghidra_dir, args.output_dir)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    print(json.dumps({
        "output": str(args.output_dir.resolve() / "ppc_64_be_cell.sla"),
        "compiled_sla_sha256": manifest["compiled_sla_sha256"],
        "compiled_sla_bytes": manifest["compiled_sla_bytes"],
        "cell_only_opcodes": len(manifest["cell_only_opcodes"]),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
