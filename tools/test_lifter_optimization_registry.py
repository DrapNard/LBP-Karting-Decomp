#!/usr/bin/env python3
"""Validate that generator transformations carry proof and validation metadata."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
registry = json.loads((ROOT / "registry/lifter_optimizations.json").read_text())
assert registry["schema_version"] == 1
passes = registry["passes"]
ids = [item["id"] for item in passes]
assert len(ids) == len(set(ids))
for item in passes:
    assert item["architecture"] in {"PPU", "SPU"}
    assert item.get("validation"), item["id"]
drain = next(item for item in passes if item["id"] == "ppu-trampoline-drain-elision-v1")
assert len(drain["proof_conditions"]) >= 4
assert drain["fallback"].startswith("Keep the original")
runtime = registry["runtime_execution_model"]
assert "host threads" in runtime["ppu"]
assert "worker-pool" in runtime["spu"]
assert "Vulkan" in runtime["rsx"]
print("PASS: lifter optimization registry contains stable proof/fallback contracts")
