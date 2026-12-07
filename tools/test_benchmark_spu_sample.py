#!/usr/bin/env python3
"""SPU sample benchmark quantiles stay bounded and deterministic."""
import tempfile
from pathlib import Path
from benchmark_spu_sample import select

with tempfile.TemporaryDirectory(prefix="lbpk-spu-quantile-") as temp:
    root = Path(temp)
    items = []
    for i, size in enumerate((10, 20, 40, 80, 160)):
        path = root / str(i)
        path.write_bytes(b"x" * size)
        items.append({"path": path, "fingerprint": f"{i:016X}"})
    chosen = select(items, (0, 50, 100))
    assert [x["fingerprint"] for x in chosen] == ["0000000000000000", "0000000000000002", "0000000000000004"]
print("PASS: deterministic SPU size quantiles select a bounded corpus")
