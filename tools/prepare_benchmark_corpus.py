#!/usr/bin/env python3
"""Prepare a pinned, bounded PPU or SPU benchmark manifest without compiling.

This is a preflight step for the existing benchmark_lifter_matrix.py and
benchmark_spu_sample.py harnesses. It records exact input hashes and selected
source sizes so results can be reproduced and stale inputs are visible. Game
derived output defaults to ignored build/private storage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from benchmark_lifter_matrix import select_addresses
from benchmark_spu_sample import select as select_spu
from benchmark_spu_sample import sources as spu_sources


FUNCTION = re.compile(r"(?m)^\s*void\s+[A-Za-z0-9_]*spu_func_[0-9A-Fa-f]+\s*\(\s*spu_context\s*\*\s*ctx\s*\)")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ppu_manifest(root: Path, elf: Path, functions_file: Path,
                 percentiles: tuple[int, ...], runtime_address: int,
                 extra_addresses: tuple[int, ...] = ()) -> dict[str, Any]:
    functions = json.loads(functions_file.read_text())
    addresses = select_addresses(functions, percentiles, runtime_address,
                                 extra_addresses)
    selected = []
    for address in addresses:
        matches = [row for row in functions
                   if int(str(row["start"]), 0) <= address < int(str(row["end"]), 0)]
        if not matches:
            raise ValueError(f"no function range contains 0x{address:08X}")
        row = matches[0]
        start, end = int(str(row["start"]), 0), int(str(row["end"]), 0)
        selected.append({"address": f"0x{address:08X}",
                         "range_start": f"0x{start:08X}",
                         "range_end": f"0x{end:08X}",
                         "guest_bytes": end - start,
                         "selection_role": "runtime_case" if address == runtime_address else "size_quantile_or_extra"})
    return {
        "schema": 1,
        "kind": "ppu",
        "selection": {"method": "function-size quantiles plus explicit runtime and extra addresses",
                      "percentiles": list(percentiles),
                      "runtime_address": f"0x{runtime_address:08X}"},
        "inputs": {"elf_sha256": sha256(elf),
                   "elf_bytes": elf.stat().st_size,
                   "function_manifest_sha256": sha256(functions_file),
                   "function_manifest_bytes": functions_file.stat().st_size,
                   "lifter_sha256": sha256(root / "ps3recomp/tools/ppu_lifter.py")},
        "selected": selected,
        "limits": ["preflight only; no lifting, compilation, or runtime measurement",
                   "size is guest byte span, not emitted C++ source size"],
    }


def spu_manifest(root: Path, percentiles: tuple[int, ...]) -> dict[str, Any]:
    available = spu_sources(root)
    if not available:
        raise ValueError("no generated SPU source files found")
    selected = select_spu(available, percentiles)
    workloads = []
    for item in selected:
        path: Path = item["path"]
        content = path.read_bytes()
        text = content.decode("utf-8", errors="replace")
        workloads.append({
            "fingerprint": item["fingerprint"],
            "kind": item.get("kind"),
            "image_id": item.get("image_id"),
            "source": path.relative_to(root).as_posix(),
            "source_sha256": hashlib.sha256(content).hexdigest(),
            "source_bytes": len(content),
            "source_lines": text.count("\n") + (1 if text else 0),
            "lifted_function_definitions": len(FUNCTION.findall(text)),
        })
    return {
        "schema": 1,
        "kind": "spu",
        "selection": {"method": "generated C source byte-size quantiles",
                      "percentiles": list(percentiles)},
        "registry_sha256": sha256(root / "registry/spu.json"),
        "available_source_count": len(available),
        "selected": workloads,
        "limits": ["preflight only; no compilation or runtime measurement",
                   "runtime measurement requires the original SPURS/DMA/Local-Store contract"],
    }


def write_manifest(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(data, sort_keys=True, indent=2) + "\n"
    path.write_text(encoded)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=("ppu", "spu"))
    parser.add_argument("--output", type=Path, default=root / "build/private/benchmark_corpus.json")
    parser.add_argument("--percentiles", type=int, nargs="+", default=[0, 25, 50, 90, 100])
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--functions", type=Path, default=root / "out/EBOOT.functions.json")
    parser.add_argument("--runtime-address", type=lambda value: int(value, 0), default=0x00994E24)
    parser.add_argument("--extra-address", action="append", type=lambda value: int(value, 0), default=[])
    args = parser.parse_args()
    if any(p < 0 or p > 100 for p in args.percentiles):
        parser.error("percentiles must be between 0 and 100")
    try:
        if args.kind == "ppu":
            if not args.elf.is_file() or not args.functions.is_file():
                parser.error("PPU ELF and function manifest must exist")
            data = ppu_manifest(root, args.elf, args.functions, tuple(args.percentiles),
                                args.runtime_address, tuple(args.extra_address))
        else:
            data = spu_manifest(root, tuple(args.percentiles))
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    write_manifest(args.output, data)
    print(json.dumps({"kind": args.kind, "selected": len(data["selected"]),
                      "output": str(args.output.resolve()),
                      "input_hashes_pinned": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
