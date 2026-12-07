#!/usr/bin/env python3
"""Deterministic quantile selection for the bounded LBPK benchmark corpus."""
from benchmark_lifter_matrix import select_addresses

rows = [
    {"start": "0x1000", "end": "0x1004"},
    {"start": "0x2000", "end": "0x2010"},
    {"start": "0x3000", "end": "0x3040"},
    {"start": "0x4000", "end": "0x4100"},
]
assert select_addresses(rows, (0, 50, 100), 0x3000) == [0x1000, 0x3000, 0x4000]
assert select_addresses(rows, (0, 50, 100), 0x3000, (0x2000,)) == [
    0x1000, 0x3000, 0x4000, 0x2000]
print("PASS: representative function size quantiles selected without duplicates")
