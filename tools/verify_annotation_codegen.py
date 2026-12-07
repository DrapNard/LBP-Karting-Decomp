#!/usr/bin/env python3
"""Verify that optional PPU CFG annotations preserve emitted host machine code.

For selected exact Ghidra function entries this tool fingerprints the original
guest bytes, lifts each optimization level with annotations disabled/enabled,
compiles both outputs at host O0/O2, and compares their .text bytes. It does not
claim equivalence between the guest PowerPC function and its host translation;
that requires a guest-state differential harness. This specifically guards the
recent comment-only readability pass while retaining every lifter level.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LIFTER = ROOT / "ps3recomp/tools/ppu_lifter.py"
DEFAULT_ELF = ROOT / "game/USRDIR/EBOOT.elf"
DEFAULT_GHIDRA = ROOT / "build/analysis/ghidra-ppu-export/function_inventory.json"
INCLUDE_DIRS = [
    ROOT / "ps3recomp/runtime/ppu", ROOT / "ps3recomp/include",
    ROOT / "ps3recomp/runtime/spu", ROOT / "ps3recomp/runtime",
    ROOT / "ps3recomp/libs/video", ROOT / "ps3recomp/libs",
]


def load_elf64_be(path: Path) -> tuple[bytes, list[tuple[int, int, int, int]]]:
    """Return ELF bytes and PT_LOAD tuples (vaddr, filesz, fileoff, memsz)."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 2:
        raise ValueError("expected a big-endian ELF64 image")
    phoff = struct.unpack_from(">Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from(">HH", data, 54)
    if phentsize < 56 or phoff + phentsize * phnum > len(data):
        raise ValueError("malformed ELF64 program header table")
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = \
            struct.unpack_from(">IIQQQQQQ", data, off)
        if p_type == 1:
            if p_offset + p_filesz > len(data):
                raise ValueError(f"PT_LOAD[{i}] extends past end of ELF")
            loads.append((p_vaddr, p_filesz, p_offset, p_memsz))
    return data, loads


def guest_bytes(elf: bytes, loads: list[tuple[int, int, int, int]],
                address: int, size: int) -> bytes:
    hits = []
    for vaddr, filesz, fileoff, _memsz in loads:
        if vaddr <= address and address + size <= vaddr + filesz:
            off = fileoff + address - vaddr
            hits.append(elf[off:off + size])
    if len(hits) != 1:
        raise ValueError(f"guest range 0x{address:X}+0x{size:X} maps to {len(hits)} PT_LOAD segments")
    return hits[0]


def function_map(document: dict) -> dict[int, dict]:
    result = {}
    for row in document.get("functions", []):
        try:
            result[int(row["addr"], 0)] = row
        except (KeyError, TypeError, ValueError):
            continue
    return result


def run(command: list[str], cwd: Path | None = None) -> tuple[str, float]:
    started = time.perf_counter()
    result = subprocess.run(command, cwd=cwd, text=True, capture_output=True)
    elapsed = time.perf_counter() - started
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}\n{result.stderr[-3000:]}")
    return result.stdout, elapsed


def build_lift(elf_path: Path, function: dict, level: int, annotated: bool,
               temp: Path) -> tuple[Path, float]:
    out = temp / (f"opt{level}-annotated" if annotated else f"opt{level}-plain")
    out.mkdir()
    ranges = temp / f"range-{function['addr']}-{level}.json"
    ranges.write_text(json.dumps([{
        "start": function["addr"],
        "end": f"0x{int(function['addr'], 0) + int(function['size_bytes']):08X}",
    }]), encoding="utf-8")
    command = [sys.executable, str(LIFTER), str(elf_path), "--output", str(out),
               "--functions", str(ranges), "--functions-only", "--single-file",
               "--jobs", "1", "--opt-level", str(level)]
    if annotated:
        command.append("--annotate-cfg")
    _, elapsed = run(command, cwd=ROOT / "ps3recomp")
    source = out / "ppu_recomp.c"
    if not source.is_file():
        raise RuntimeError(f"lifter did not produce {source.name}")
    return source, elapsed


def object_text(source: Path, compiler: str, objcopy: str, host_opt: str,
                temp: Path, label: str) -> tuple[bytes, float]:
    obj = temp / f"{label}-{host_opt}.o"
    command = [compiler, "-std=c++17", f"-{host_opt}", "-w", "-c", str(source), "-o", str(obj)]
    command.extend(f"-I{path}" for path in INCLUDE_DIRS if path.is_dir())
    _, compile_seconds = run(command)
    binary = temp / f"{label}-{host_opt}.text"
    run([objcopy, "--only-section=.text", "-O", "binary", str(obj), str(binary)])
    return binary.read_bytes(), compile_seconds


def verify(elf_path: Path, ghidra_path: Path, addresses: list[int],
           levels: list[int], host_opts: list[str], compiler: str, objcopy: str) -> dict:
    elf, loads = load_elf64_be(elf_path)
    inventory = json.loads(ghidra_path.read_text(encoding="utf-8"))
    functions = function_map(inventory)
    elf_hash = hashlib.sha256(elf).hexdigest()
    report_rows = []

    for address in addresses:
        function = functions.get(address)
        if not function:
            raise ValueError(f"0x{address:08X} is not an exact Ghidra function entry")
        size = int(function.get("size_bytes", 0))
        count = int(function.get("instruction_count", 0))
        if not size or size % 4:
            raise ValueError(f"invalid PPC function size at 0x{address:08X}: {size}")
        guest = guest_bytes(elf, loads, address, size)
        row = {
            "address": f"0x{address:08X}",
            "ghidra_name": function.get("name"),
            "guest_size_bytes": size,
            "ghidra_instruction_count": count,
            "guest_bytes_sha256": hashlib.sha256(guest).hexdigest(),
            "structural_fingerprint": function.get("structural_fingerprint"),
            "optimization_levels": [],
        }
        with tempfile.TemporaryDirectory(prefix="lbpk-lift-byte-compare-") as temp_name:
            temp = Path(temp_name)
            for level in levels:
                plain_source, plain_lift_s = build_lift(elf_path, function, level, False, temp)
                annotated_source, annotated_lift_s = build_lift(elf_path, function, level, True, temp)
                level_row = {
                    "level": level,
                    "plain_source_bytes": plain_source.stat().st_size,
                    "annotated_source_bytes": annotated_source.stat().st_size,
                    "lift_seconds": {"plain": round(plain_lift_s, 6),
                                     "annotated": round(annotated_lift_s, 6)},
                    "host_compilers": [],
                }
                for host_opt in host_opts:
                    plain_text, plain_compile_s = object_text(
                        plain_source, compiler, objcopy, host_opt, temp,
                        f"{address:x}-opt{level}-plain")
                    annotated_text, annotated_compile_s = object_text(
                        annotated_source, compiler, objcopy, host_opt, temp,
                        f"{address:x}-opt{level}-annotated")
                    same = plain_text == annotated_text
                    level_row["host_compilers"].append({
                        "optimization": host_opt,
                        "plain_text_bytes": len(plain_text),
                        "annotated_text_bytes": len(annotated_text),
                        "plain_text_sha256": hashlib.sha256(plain_text).hexdigest(),
                        "annotated_text_sha256": hashlib.sha256(annotated_text).hexdigest(),
                        "byte_identical": same,
                        "compile_seconds": {"plain": round(plain_compile_s, 6),
                                            "annotated": round(annotated_compile_s, 6)},
                    })
                level_row["passed"] = all(x["byte_identical"] for x in level_row["host_compilers"])
                row["optimization_levels"].append(level_row)
        row["passed"] = all(x["passed"] for x in row["optimization_levels"])
        report_rows.append(row)

    return {
        "schema": 1,
        "tool": "tools/verify_annotation_codegen.py",
        "verification_scope": "comment-only PPU CFG annotations preserve compiled .text for each selected lifter level",
        "not_proven": [
            "guest PowerPC semantics versus host translation",
            "ABI correctness of Ghidra-inferred prototypes",
            "semantic correctness of any future code-changing transformation",
        ],
        "source_elf": str(elf_path),
        "source_elf_sha256": elf_hash,
        "ghidra_inventory_sha256": hashlib.sha256(ghidra_path.read_bytes()).hexdigest(),
        "compiler": compiler,
        "objcopy": objcopy,
        "host_optimizations": host_opts,
        "lifter_levels": levels,
        "functions": report_rows,
        "passed": all(x["passed"] for x in report_rows),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=DEFAULT_ELF)
    parser.add_argument("--ghidra-functions", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--address", action="append", type=lambda x: int(x, 0),
                        help="exact Ghidra function entry; default 0x00A5DF74")
    parser.add_argument("--level", action="append", type=int, choices=range(5),
                        help="lifter level 0..4; repeatable; default all levels")
    parser.add_argument("--host-opt", action="append", choices=("O0", "O2"),
                        help="host optimization; repeatable; default O0 and O2")
    parser.add_argument("--compiler", default="g++")
    parser.add_argument("--objcopy", default="objcopy")
    parser.add_argument("--output", type=Path, help="write JSON report to this path")
    args = parser.parse_args(argv)
    if not args.elf.is_file():
        parser.error(f"ELF not found: {args.elf}")
    if not args.ghidra_functions.is_file():
        parser.error(f"Ghidra function inventory not found: {args.ghidra_functions}")
    compiler, objcopy = shutil.which(args.compiler), shutil.which(args.objcopy)
    if not compiler or not objcopy:
        parser.error("g++ and objcopy are required")
    addresses = args.address or [0x00A5DF74]
    levels = args.level or [0, 1, 2, 3, 4]
    host_opts = args.host_opt or ["O0", "O2"]
    try:
        report = verify(args.elf.resolve(), args.ghidra_functions.resolve(), addresses,
                        levels, host_opts, compiler, objcopy)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(json.dumps({"schema": 1, "passed": False, "error": str(exc)}), file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
