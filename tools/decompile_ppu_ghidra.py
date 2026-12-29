#!/usr/bin/env python3
"""Batch-decompile a classified PPU module using Ghidra Headless DecompInterface.

Reads target addresses for `--module` from `build/private/ppu_module_classification.json`,
runs `analyzeHeadless` in read-only `-noanalysis` mode against the persisted
Ghidra project (`build/analysis/ghidra-ppu`), normalizes Ghidra C primitives to
`lbpk::*` types, and writes the decompiled output under `build/private/decompiled_ghidra/`.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_GHIDRA = Path.home() / ".local/opt/ghidra_12.1.4_PUBLIC"

GHIDRA_TYPE_REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bundefined1\b"), "lbpk::u8"),
    (re.compile(r"\bundefined2\b"), "lbpk::u16"),
    (re.compile(r"\bundefined4\b"), "lbpk::u32"),
    (re.compile(r"\bundefined8\b"), "lbpk::u64"),
    (re.compile(r"\bundefined\b"), "lbpk::u8"),
    (re.compile(r"\bulonglong\b"), "lbpk::u64"),
    (re.compile(r"\blonglong\b"), "lbpk::s64"),
    (re.compile(r"\buint\b"), "lbpk::u32"),
    (re.compile(r"\bushort\b"), "lbpk::u16"),
    (re.compile(r"\bbyte\b"), "lbpk::u8"),
]


def normalize_ghidra_c_code(c_code: str, symbol_map: dict[str, str] | None = None) -> str:
    """Normalize Ghidra C output toward modern C++20 types and nullptr."""
    out = c_code
    for pat, repl in GHIDRA_TYPE_REPLACEMENTS:
        out = pat.sub(repl, out)
    # Replace C-style null pointer casts like (int *)0x0 or (void *)0x0 with nullptr
    out = re.sub(r"\([A-Za-z_][A-Za-z0-9_:<>\s]*\*\)\s*0x0\b", "nullptr", out)
    # Remove redundant trailing `return;` before closing brace of void functions
    out = re.sub(r"\n\s*return;\s*\n(\})", r"\n\1", out)
    if symbol_map:
        def repl_fun(m: re.Match[str]) -> str:
            addr = f"0x{m.group(1).lower()}"
            return symbol_map.get(addr, m.group(0))
        out = re.sub(r"\bFUN_([0-9a-fA-F]{8})\b", repl_fun, out)
    return out


def select_module_addresses(
    classification: dict[str, Any],
    module_name: str,
    limit: int = 50,
) -> list[str]:
    """Select non-subblock function addresses belonging to `module_name`."""
    addrs = [
        fn["address"]
        for fn in classification.get("functions", [])
        if fn.get("module") == module_name and not fn.get("is_subblock")
    ]
    return addrs[:limit] if limit > 0 else addrs


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, help="Classified module name, e.g. RSX.Callback or UFG.Kart")
    parser.add_argument("--limit", type=int, default=25, help="Max functions to decompile (0 = all)")
    parser.add_argument("--classification", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--ghidra-dir", type=Path, default=DEFAULT_GHIDRA)
    parser.add_argument("--project-dir", type=Path, default=root / "build/analysis/ghidra-ppu")
    parser.add_argument("--project-name", default="lbpk_inventory")
    parser.add_argument("--out-dir", type=Path, default=root / "build/private/decompiled_ghidra")
    args = parser.parse_args()

    clf = json.loads(args.classification.read_text(encoding="utf-8"))
    addrs = select_module_addresses(clf, args.module, limit=args.limit)
    if not addrs:
        raise SystemExit(f"No functions found for module: {args.module}")

    headless = args.ghidra_dir / "support/analyzeHeadless"
    if not headless.is_file():
        raise SystemExit(f"Ghidra analyzeHeadless not found: {headless}")

    script_dir = root / "tools/ghidra"
    args.out_dir.mkdir(parents=True, exist_ok=True)
    safe_mod = re.sub(r"[^A-Za-z0-9_]", "_", args.module)
    raw_jsonl = args.out_dir / f"{safe_mod}.raw.jsonl"
    out_cpp = args.out_dir / f"{safe_mod}.decompiled.cpp"

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
        tf.write("\n".join(addrs) + "\n")
        addr_file = Path(tf.name)

    try:
        cmd = [
            str(headless),
            str(args.project_dir),
            args.project_name,
            "-process",
            "EBOOT.elf",
            "-noanalysis",
            "-readOnly",
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "DecompileModuleFunctions.java",
            str(addr_file),
            str(raw_jsonl),
        ]
        subprocess.run(cmd, check=True)
    finally:
        addr_file.unlink(missing_ok=True)

    cpp_lines = [
        f"// Auto-decompiled via Ghidra DecompInterface for module: {args.module}",
        '#include "lbpk/types.hpp"',
        "",
    ]
    ok_count = 0
    for line in raw_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("status") == "ok":
            ok_count += 1
            cpp_lines.append(f"// address: {rec['address']} | ghidra_name: {rec['name']}")
            cpp_lines.append(normalize_ghidra_c_code(rec["c_code"]))
            cpp_lines.append("")
        else:
            cpp_lines.append(f"// address: {rec.get('address')} | status: {rec.get('status')} ({rec.get('error', '')})")
            cpp_lines.append("")

    out_cpp.write_text("\n".join(cpp_lines), encoding="utf-8")
    print(f"Decompiled {ok_count}/{len(addrs)} functions for {args.module} -> {out_cpp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
