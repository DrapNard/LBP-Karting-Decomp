#!/usr/bin/env python3
"""Extract every reviewed raw SPURS job in generated_patches.json.

ELF discovery alone misses the raw local-store blobs used by SPURS job chains.
Each registry row pins a fingerprint, size, SHA-256, and source offset or an
exact runtime dump. Extraction fails closed if any provenance check differs.
"""
import json
from pathlib import Path
import sys

from spu_raw_job_pipeline import ROOT, extract_image


def main() -> int:
    registry = json.loads((ROOT / "registry/generated_patches.json").read_text())
    eboot_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "game/USRDIR/EBOOT.elf"
    eboot = eboot_path.read_bytes()
    destination = ROOT / "generated/spu_raw/images"
    destination.mkdir(parents=True, exist_ok=True)
    for job in registry["spu_raw_jobs"]:
        data, source = extract_image(job, eboot, ROOT / "dumps/spu")
        path = destination / f"job_{job['fingerprint']}.bin"
        path.write_bytes(data)
        print(f"[OK] {job['label']} {path} source={source} size={len(data)} fp=0x{job['fingerprint']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
