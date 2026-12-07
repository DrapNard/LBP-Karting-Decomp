#!/usr/bin/env python3
"""Compile a size-stratified sample of real lifted LBPK SPU sources.

This compares host compiler code generation only. It does not execute game SPU
jobs outside SPURS/DMA/Local-Store contracts, so it makes no gameplay latency
claim.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path


FUNCTION = re.compile(r"(?m)^\s*void\s+[A-Za-z0-9_]*spu_func_[0-9A-Fa-f]+\s*\(\s*spu_context\s*\*\s*ctx\s*\)")
INSTRUCTION = re.compile(r"^\s*[0-9a-f]+:\s+[a-z][a-z0-9.]*\s", re.IGNORECASE)
MEM_OPERAND = re.compile(r"\([^)]*%[a-z0-9]+[^)]*\)")
TEXT_SECTION = re.compile(r"^\s*\d+\s+\.text(?:\.[^\s]+)?\s+([0-9a-f]+)\s", re.IGNORECASE)


def sources(root: Path):
    registry = json.loads((root / "registry/spu.json").read_text())
    out = []
    for row in registry["programs"]:
        fp = row["fingerprint"].lower()
        if row.get("kind") == "raw_job":
            path = root / "generated/spu_raw" / str(row["label"]) / f"{row['label']}.c"
        elif Path(root / "generated/spu_multi" / f"multi_{fp}" / "spu_recomp.c").is_file():
            path = root / "generated/spu_multi" / f"multi_{fp}" / "spu_recomp.c"
        else:
            continue
        if path.is_file():
            out.append({"path": path, "fingerprint": row["fingerprint"],
                        "kind": row.get("kind"), "image_id": row.get("image_id")})
    return out


def select(items, percentiles):
    ordered = sorted(items, key=lambda x: x["path"].stat().st_size)
    chosen = []
    for p in percentiles:
        idx = round((len(ordered) - 1) * p / 100)
        item = ordered[idx]
        if item not in chosen:
            chosen.append(item)
    return chosen


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--percentiles", type=int, nargs="+", default=[0, 25, 50, 90, 100])
    parser.add_argument("--compiler", nargs="+", default=["gcc", "clang"])
    parser.add_argument("--modes", nargs="+", default=["O0", "O2"], choices=("O0", "O2"))
    parser.add_argument("--output", type=Path, default=root / "build/analysis/spu_compile_matrix.json")
    args = parser.parse_args()
    items = sources(root)
    if not items:
        parser.error("no generated SPU source files found")
    if any(p < 0 or p > 100 for p in args.percentiles):
        parser.error("percentiles must be between 0 and 100")
    chosen = select(items, args.percentiles)
    objdump = shutil.which("objdump")
    if not objdump:
        parser.error("objdump is required for machine-code metrics")

    report = {
        "schema": 1,
        "source": "registered generated LBPK SPU code",
        "selection": "SPU C-source byte-size quantiles",
        "percentiles": args.percentiles,
        "runtime_measurement": "omitted: workload requires its original SPURS/DMA/LS contract",
        "compiler_modes": {},
        "workloads": [],
    }
    with tempfile.TemporaryDirectory(prefix="lbpk-spu-compile-") as temp_dir:
        temp = Path(temp_dir)
        for item in chosen:
            path = item["path"]
            text = path.read_text(errors="replace")
            workload = {
                "fingerprint": item["fingerprint"],
                "kind": item["kind"],
                "image_id": item["image_id"],
                "source": str(path.relative_to(root)),
                "source_bytes": path.stat().st_size,
                "source_lines": text.count("\n") + 1,
                "lifted_function_definitions": len(FUNCTION.findall(text)),
                "compilers": {},
            }
            for name in args.compiler:
                compiler = shutil.which(name)
                if not compiler:
                    parser.error(f"compiler not found: {name}")
                results = {}
                for mode in args.modes:
                    obj = temp / f"{item['fingerprint']}-{Path(compiler).name}-{mode}.o"
                    command = [compiler, "-std=gnu11", f"-{mode}", "-fno-fast-math",
                               "-ffp-contract=off", "-I", str(path.parent),
                               "-I", str(root / "ps3recomp/runtime/spu"),
                               "-I", str(root / "ps3recomp/include"), "-c", str(path),
                               "-o", str(obj)]
                    begin = time.perf_counter()
                    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.PIPE, text=True)
                    peak_rss = 0
                    while proc.poll() is None:
                        try:
                            import psutil
                            p = psutil.Process(proc.pid)
                            peak_rss = max(peak_rss, sum(
                                c.memory_info().rss for c in [p, *p.children(recursive=True)]
                                if c.is_running()))
                        except (ImportError, OSError):
                            pass
                        time.sleep(0.01)
                    _, stderr = proc.communicate()
                    if proc.returncode:
                        raise SystemExit(f"SPU compile failed ({name} {mode}, {path}):\n{stderr}")
                    compile_seconds = time.perf_counter() - begin
                    disasm = subprocess.check_output(
                        [objdump, "-d", "--no-show-raw-insn", str(obj)], text=True,
                        errors="replace")
                    sections = subprocess.check_output([objdump, "-h", str(obj)],
                                                       text=True, errors="replace")
                    insns = [line for line in disasm.splitlines() if INSTRUCTION.match(line)]
                    results[mode] = {
                        "compile_seconds": compile_seconds,
                        "peak_compiler_rss_kb": peak_rss // 1024 if peak_rss else None,
                        "object_bytes": obj.stat().st_size,
                        "machine_code_bytes": sum(int(m.group(1), 16)
                                                   for line in sections.splitlines()
                                                   if (m := TEXT_SECTION.match(line))),
                        "machine_instructions": len(insns),
                        "memory_access_instructions": sum(
                            bool(MEM_OPERAND.search(line)) for line in insns),
                    }
                workload["compilers"][Path(compiler).name] = results
            report["workloads"].append(workload)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    print(json.dumps({
        "workloads": len(report["workloads"]),
        "fingerprints": [x["fingerprint"] for x in report["workloads"]],
        "output": str(args.output.resolve()),
        "runtime_measurement": report["runtime_measurement"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
