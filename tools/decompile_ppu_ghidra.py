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


def build_symbol_lookup(classification: dict[str, Any]) -> dict[str, str]:
    """Build address -> qualified C++ symbol name map from module classification."""
    lookup: dict[str, str] = {}
    for fn in classification.get("functions", []):
        addr = fn.get("address", "").lower()
        mod = fn.get("module", "unknown")
        bucket = fn.get("bucket", "unknown")
        if not addr or bucket == "unknown":
            continue
        short = mod[4:].lower() if mod.startswith(("UFG_", "UFG.", "CRT_", "CRT.")) else mod.lower()
        short = re.sub(r"[^a-z0-9_]", "_", short)
        lookup[addr] = f"lbpk::{bucket}::{short}::fn_{addr[2:]}"
    return lookup


KNOWN_CONSTANTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b0x3f800000\b", re.I), "1.0f"),
    (re.compile(r"\b0xbf800000\b", re.I), "-1.0f"),
    (re.compile(r"\b0x3f000000\b", re.I), "0.5f"),
    (re.compile(r"\b0x40000000\b", re.I), "2.0f"),
    (re.compile(r"\b0x80010001\b", re.I), "0x80010001 /* CELL_EAGAIN */"),
    (re.compile(r"\b0x80010002\b", re.I), "0x80010002 /* CELL_EINVAL */"),
    (re.compile(r"\b0x80010003\b", re.I), "0x80010003 /* CELL_EBUSY */"),
    (re.compile(r"\b0x80010006\b", re.I), "0x80010006 /* CELL_ENOENT */"),
]


def normalize_ghidra_c_code(c_code: str, symbol_map: dict[str, str] | None = None) -> str:
    """Normalize Ghidra C output toward modern C++20 types, nullptr, constants, and clean locals."""
    out = c_code
    for pat, repl in GHIDRA_TYPE_REPLACEMENTS:
        out = pat.sub(repl, out)
    for pat, repl in KNOWN_CONSTANTS:
        out = pat.sub(repl, out)
    # Replace C-style null pointer casts like (int *)0x0 or (void *)0x0 with nullptr
    out = re.sub(r"\([A-Za-z_][A-Za-z0-9_:<>\s]*\*\)\s*0x0\b", "nullptr", out)
    # Annotate raw offset dereferences *(T *)(base + 0xNN) with field_NN hint
    out = re.sub(
        r"\*\(([^)]+)\*\)\(([^+)]+)\s*\+\s*0x([0-9a-fA-F]+)\)",
        lambda m: f"/* field_{m.group(3).lower()} */ *({m.group(1)}*)({m.group(2)} + 0x{m.group(3).lower()})",
        out,
    )
    # Rename generic Ghidra parameters & locals to cleaner identifiers
    if re.search(r"\bparam_1\s*\+\s*0x[0-9a-fA-F]+", out):
        out = re.sub(r"\bparam_1\b", "self", out)
    out = re.sub(r"\bparam_(\d+)\b", lambda m: f"arg{int(m.group(1)) - 1}", out)
    out = re.sub(r"\b([a-z]{1,3})Var(\d+)\b", lambda m: f"{m.group(1)}_{m.group(2)}", out)
    # Normalize common Ghidra pcode intrinsics to lbpk:: helpers
    out = re.sub(r"\bZEXT48\b", "lbpk::zext48", out)
    out = re.sub(r"\bSEXT48\b", "lbpk::sext48", out)
    out = re.sub(r"\bCONCAT44\b", "lbpk::concat44", out)
    # Remove redundant trailing `return;` before closing brace of void functions
    out = re.sub(r"\n\s*return;\s*\n(\})", r"\n\1", out)
    if symbol_map:
        def repl_fun(m: re.Match[str]) -> str:
            addr = f"0x{m.group(1).lower()}"
            return symbol_map.get(addr, m.group(0))
        out = re.sub(r"\b(?:_opd_)?FUN_([0-9a-fA-F]{8})\b", repl_fun, out)
    return out


def extract_signature_and_body(normalized_c: str) -> tuple[str, str]:
    """Split a normalized Ghidra function into (signature_line, inner_body)."""
    lines = normalized_c.strip().splitlines()
    brace_idx = next((i for i, ln in enumerate(lines) if ln.strip() == "{"), None)
    if brace_idx is None:
        return "", normalized_c.strip()
    sig = " ".join(ln.strip() for ln in lines[:brace_idx] if ln.strip())
    end_idx = len(lines) - 1
    while end_idx > brace_idx and lines[end_idx].strip() != "}":
        end_idx -= 1
    body_lines = lines[brace_idx + 1 : end_idx] if end_idx > brace_idx else lines[brace_idx + 1 :]
    # Dedent common 2-space Ghidra indentation
    cleaned: list[str] = []
    for ln in body_lines:
        cleaned.append(ln[2:] if ln.startswith("  ") else ln)
    return sig, "\n".join(cleaned).strip("\n")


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
    parser.add_argument("--reformat-only", action="store_true", help="Re-normalize existing .raw.jsonl without launching Ghidra")
    args = parser.parse_args()

    clf = json.loads(args.classification.read_text(encoding="utf-8"))
    addrs = select_module_addresses(clf, args.module, limit=args.limit)
    if not addrs:
        raise SystemExit(f"No functions found for module: {args.module}")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    safe_mod = re.sub(r"[^A-Za-z0-9_]", "_", args.module)
    raw_jsonl = args.out_dir / f"{safe_mod}.raw.jsonl"
    out_cpp = args.out_dir / f"{safe_mod}.decompiled.cpp"
    out_json = args.out_dir / f"{safe_mod}.decompiled.json"
    symbol_map = build_symbol_lookup(clf)

    if not args.reformat_only:
        headless = args.ghidra_dir / "support/analyzeHeadless"
        if not headless.is_file():
            raise SystemExit(f"Ghidra analyzeHeadless not found: {headless}")
        script_dir = root / "tools/ghidra"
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
    elif not raw_jsonl.is_file():
        raise SystemExit(f"--reformat-only requested but missing: {raw_jsonl}")

    cpp_lines = [
        f"// Auto-decompiled via Ghidra DecompInterface for module: {args.module}",
        '#include "lbpk/types.hpp"',
        "",
    ]
    ok_count = 0
    decompiled_records: list[dict[str, Any]] = []
    for line in raw_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("status") == "ok":
            ok_count += 1
            norm_c = normalize_ghidra_c_code(rec["c_code"], symbol_map)
            sig_line, body_only = extract_signature_and_body(norm_c)
            cpp_lines.append(f"// address: {rec['address']} | ghidra_name: {rec['name']}")
            cpp_lines.append(norm_c)
            cpp_lines.append("")
            decompiled_records.append({
                "address": rec["address"],
                "name": rec["name"],
                "signature": rec.get("signature", ""),
                "normalized_signature": sig_line,
                "normalized_c": norm_c,
                "body": body_only,
            })
        else:
            cpp_lines.append(f"// address: {rec.get('address')} | status: {rec.get('status')} ({rec.get('error', '')})")
            cpp_lines.append("")

    out_cpp.write_text("\n".join(cpp_lines), encoding="utf-8")
    out_json.write_text(json.dumps({"module": args.module, "functions": decompiled_records}, indent=2) + "\n", encoding="utf-8")
    print(f"Decompiled {ok_count}/{len(addrs)} functions for {args.module} -> {out_cpp}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
