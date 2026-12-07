#!/usr/bin/env python3
"""Run bounded real-ELF lifter/compiler comparisons without full-game lifting.

Selects functions automatically across size quantiles, then asks the existing
benchmark harness to compare guest opt-levels and GCC/Clang O0/O2. The runtime
case is a small context-only LBPK function; it is not presented as a gameplay
benchmark.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path


def select_addresses(functions: list[dict], percentiles: tuple[int, ...], runtime: int,
                     extra: tuple[int, ...] = ()) -> list[int]:
    rows = []
    for row in functions:
        start = int(str(row["start"]), 0)
        end = int(str(row["end"]), 0)
        if end > start:
            rows.append((end - start, start))
    if not rows:
        raise ValueError("function manifest contains no valid address ranges")
    rows.sort()
    selected = []
    for percentile in percentiles:
        index = round((len(rows) - 1) * percentile / 100)
        selected.append(rows[index][1])
    selected.extend(extra)
    selected.append(runtime)
    # Keep one representative range per address; the lifter resolves addresses
    # to the containing function, so duplicate quantiles waste a compile slot.
    return list(dict.fromkeys(selected))


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--functions", type=Path, default=root / "out/EBOOT.functions.json")
    parser.add_argument("--report-dir", type=Path, default=root / "build/analysis/lifter_matrix")
    parser.add_argument("--levels", type=int, nargs="+", default=[0, 1, 2, 3, 4], choices=range(5))
    parser.add_argument("--compiler", nargs="+", default=["g++", "clang++"])
    parser.add_argument("--compiler-modes", nargs="+", default=["O0", "O2"], choices=("O0", "O2"))
    parser.add_argument("--percentiles", type=int, nargs="+", default=[25, 50, 90, 99])
    parser.add_argument("--runtime-address", type=lambda x: int(x, 0), default=0x00994E24)
    parser.add_argument("--runtime-iterations", type=int, default=10_000_000)
    parser.add_argument("--extra-address", action="append", type=lambda x: int(x, 0),
                        default=[], help="include an additional real-ELF function address")
    parser.add_argument("--compiler-flag", action="append", default=[],
                        help="extra native compiler flag, e.g. --compiler-flag=-mssse3")
    args = parser.parse_args()
    if any(p < 0 or p > 100 for p in args.percentiles):
        parser.error("percentiles must be between 0 and 100")
    if not args.elf.is_file() or not args.functions.is_file():
        parser.error("the real ELF and its function-range JSON must both exist")
    report_dir = args.report_dir.resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    addresses = select_addresses(json.loads(args.functions.read_text()),
                                 tuple(args.percentiles), args.runtime_address,
                                 tuple(args.extra_address))
    corpus = {
        "schema": 1,
        "source_elf": str(args.elf.resolve()),
        "source_function_manifest": str(args.functions.resolve()),
        "selection": "size quantiles plus a context-only runtime case",
        "percentiles": args.percentiles,
        "runtime_case": {
            "address": f"0x{args.runtime_address:08X}",
            "description": "func_00994E24 reads guest context, updates GPR/CR/XER; no guest memory or HLE calls",
            "not_a_gameplay_benchmark": True,
        },
        "extra_compiler_flags": args.compiler_flag,
        "addresses": [f"0x{x:08X}" for x in addresses],
        "full_game_regeneration": False,
    }
    (report_dir / "corpus.json").write_text(json.dumps(corpus, indent=2) + "\n")
    harness = root / "ps3recomp/tools/benchmark_ppu_lifter.py"
    results = []
    for compiler_name in args.compiler:
        compiler = shutil.which(compiler_name)
        if not compiler:
            parser.error(f"compiler not found: {compiler_name}")
        report_path = report_dir / f"{Path(compiler).name.replace('+', 'p')}.json"
        command = [sys.executable, str(harness), "--elf", str(args.elf.resolve()),
                   "--functions-json", str(args.functions.resolve()), "--report", str(report_path),
                   "--compiler", compiler, "--runtime-address", hex(args.runtime_address),
                   "--runtime-iterations", str(args.runtime_iterations), "--levels",
                   *map(str, args.levels), "--compiler-modes", *args.compiler_modes]
        for flag in args.compiler_flag:
            command.append(f"--compiler-flag={flag}")
        for address in addresses:
            command.extend(("--address", hex(address)))
        print(f"[benchmark] {Path(compiler).name}: {len(addresses)} selected ranges, "
              f"guest levels {args.levels}, compiler {args.compiler_modes}", flush=True)
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        report = json.loads(report_path.read_text())
        result = {
            "compiler": compiler,
            "report": str(report_path),
            "runtime_differential_equivalent": report["runtime_differential_equivalent"],
            "modes": {
                level: {
                    "source_bytes": data["source_bytes"],
                    "runtime_ns_per_call": {
                        mode: data["runtime"].get(mode, {}).get("median_ns_per_call")
                        for mode in args.compiler_modes
                    },
                    "dynamic_counters_recorded": any(
                        bool(data["runtime"].get(mode, {}).get("dynamic_counters"))
                        for mode in args.compiler_modes),
                }
                for level, data in report["modes"].items()
            },
        }
        results.append(result)
        print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
