#!/usr/bin/env python3
"""Inventory strict-mode SPURS job dumps without registering unknown code.

This closes the gap between an exact runtime miss and a reviewed, reproducible
raw-job recipe. It identifies exact EBOOT copies separately from dynamic or
relocated candidates; it never creates registrations or guesses code bounds.
"""
import argparse
import json
from pathlib import Path
import sys

from spu_raw_job_pipeline import ROOT, inspect_runtime_dump


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dumps", type=Path, default=ROOT / "dumps/spu")
    parser.add_argument("--eboot", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--output", type=Path, default=ROOT / "dumps/spu/miss_inventory.json")
    args = parser.parse_args()
    registry = json.loads((ROOT / "registry/generated_patches.json").read_text())
    known = {item["fingerprint"].upper() for item in registry["spu_raw_jobs"]}
    for item in json.loads((ROOT / "registry/spu.json").read_text())["programs"]:
        known.add(item["fingerprint"].upper())
        known.update(alias.upper() for alias in item.get("aliases", []))
    eboot = args.eboot.read_bytes()
    records, invalid = [], []
    for path in sorted(args.dumps.glob("spujob_*_*.bin")):
        record = inspect_runtime_dump(path, path.read_bytes(), eboot, known)
        records.append(record)
        if record["status"] == "invalid":
            invalid.append(record)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"schema": 1, "dumps": records}, indent=2) + "\n")
    for item in records:
        print(f"[{item['status']}] {item.get('fingerprint', item.get('actual_fingerprint'))} "
              f"size={item.get('size', item.get('actual_size'))} "
              f"kind={item.get('kind', 'invalid')} file={item['file']} "
              f"offsets={item.get('source_offsets', [])}")
    print(f"[inventory] {len(records)} dumps -> {args.output}")
    return 1 if invalid else 0


if __name__ == "__main__":
    raise SystemExit(main())
