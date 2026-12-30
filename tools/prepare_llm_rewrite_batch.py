#!/usr/bin/env python3
"""Prepare compact, context-annotated JSONL batches for small-LLM C++20 function rewrites."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

try:
    from tools.export_cpp_module_scaffold import parse_clean_ghidra_signature
except ImportError:
    from export_cpp_module_scaffold import parse_clean_ghidra_signature

STRING_GLOBAL_RE = re.compile(r"\b(?:s_[A-Za-z0-9_]+|DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\b")
FIELD_COMMENT_RE = re.compile(r"/\*\s*(field_[0-9a-fA-Fx]+)\s*\*/")


def normalize_addr(addr: str | None) -> str:
    """Normalize a hex address string to lowercase 0x-prefixed 8-digit form."""
    if not addr:
        return ""
    raw = addr.strip()
    try:
        return f"0x{int(raw, 16):08x}"
    except ValueError:
        return raw.lower()


def lookup_by_addr(mapping: dict[str, Any] | None, addr: str | None) -> Any:
    """Look up an address in a dict regardless of hex case."""
    if not mapping or not addr:
        return None
    if addr in mapping:
        return mapping[addr]
    norm = normalize_addr(addr)
    if norm in mapping:
        return mapping[norm]
    upper = "0x" + norm[2:].upper() if norm.startswith("0x") else norm.upper()
    return mapping.get(upper)


def build_rtti_by_addr(rtti_data: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Index RTTI constructors and vtable slots by normalized function address."""
    by_addr: dict[str, dict[str, Any]] = {}
    if not rtti_data:
        return by_addr

    for cls in rtti_data.get("classes", []):
        cls_name = cls.get("name", "")
        base_name = cls.get("base_name")
        for ctor_va in cls.get("constructors", []) or []:
            norm = normalize_addr(ctor_va)
            if norm:
                by_addr[norm] = {
                    "class_name": cls_name,
                    "base_name": base_name,
                    "role": "constructor",
                }

    for vt in rtti_data.get("vtables", []):
        cls_name = vt.get("class_name", "")
        base_name = vt.get("base_name")
        vt_va = vt.get("vtable_va", "")
        for slot in vt.get("slots", []) or []:
            func_va = slot.get("func_va")
            norm = normalize_addr(func_va)
            if not norm:
                continue
            slot_idx = slot.get("slot_index")
            entry = {
                "class_name": cls_name,
                "base_name": base_name,
                "role": f"vtable_slot[{slot_idx}]",
                "vtable_va": vt_va,
            }
            # Preserve constructor role if already tagged, otherwise record vtable slot.
            by_addr.setdefault(norm, entry)
    return by_addr


def _resolve_addr_list(
    addrs: list[str] | None,
    sym_by_addr: dict[str, dict[str, Any]] | None,
    limit: int = 6,
) -> list[str]:
    if not addrs:
        return []
    resolved: list[str] = []
    for addr in addrs[:limit]:
        sym = lookup_by_addr(sym_by_addr, addr)
        name = sym.get("name") if isinstance(sym, dict) else None
        resolved.append(f"{name} ({addr})" if name else str(addr))
    if len(addrs) > limit:
        resolved.append(f"+{len(addrs) - limit} more")
    return resolved


def _extract_code_refs(body: str) -> tuple[list[str], list[str]]:
    if not body:
        return [], []
    refs = list(dict.fromkeys(STRING_GLOBAL_RE.findall(body)))[:8]
    fields = list(dict.fromkeys(FIELD_COMMENT_RE.findall(body)))[:8]
    return refs, fields


def build_function_context_comment(
    fn_meta: dict[str, Any] | None,
    sym_rec: dict[str, Any] | None,
    inv_entry: dict[str, Any] | None,
    dec_entry: dict[str, Any] | None,
    sym_by_addr: dict[str, dict[str, Any]] | None = None,
    rtti_by_addr: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Build a compact structured `// [LBPK CONTEXT]` comment block for small-LLM rewrites."""
    fn_meta = fn_meta or {}
    sym_rec = sym_rec or {}
    inv_entry = inv_entry or {}
    dec_entry = dec_entry or {}

    addr = fn_meta.get("address") or dec_entry.get("address") or inv_entry.get("address") or "unknown"
    module = fn_meta.get("module") or "unknown"
    source_unit = sym_rec.get("source_unit") or "unknown"
    size = fn_meta.get("range_bytes") or inv_entry.get("range_bytes") or 0
    confidence = fn_meta.get("confidence") or inv_entry.get("semantic_confidence") or "unknown"
    sym_name = sym_rec.get("name") or dec_entry.get("name") or inv_entry.get("name") or "unnamed"

    rtti = lookup_by_addr(rtti_by_addr, addr)
    if isinstance(rtti, dict) and rtti.get("class_name"):
        base_part = f" : {rtti['base_name']}" if rtti.get("base_name") else ""
        rtti_str = f"{rtti['class_name']}{base_part} ({rtti.get('role', 'method')})"
    else:
        rtti_str = "none"

    callers = _resolve_addr_list(inv_entry.get("callers"), sym_by_addr)
    callees = _resolve_addr_list(inv_entry.get("callees"), sym_by_addr)

    body_text = dec_entry.get("body") or dec_entry.get("normalized_c") or ""
    refs, fields = _extract_code_refs(body_text)

    lines = [
        "// [LBPK CONTEXT]",
        f"// Module: {module} | SourceUnit: {source_unit} | Addr: {addr} | Size: {size}B | Confidence: {confidence}",
        f"// Symbol: {sym_name} | RTTI: {rtti_str}",
        f"// Callers: {', '.join(callers) if callers else 'none'}",
        f"// Callees: {', '.join(callees) if callees else 'none'}",
        f"// Refs: {', '.join(refs) if refs else 'none'} | Fields: {', '.join(fields) if fields else 'none'}",
        "// Rewrite: Rename fn_*/arg*/u_*/i_* to meaningful C++20 names, add a brief intent comment,",
        "//          and preserve exact behavior compiling cleanly under -std=c++20 -Wall -Wextra -Werror.",
    ]
    return "\n".join(lines)


def build_llm_prompt(context_comment: str, signature: str, body: str) -> str:
    """Format a compact, high-quality refactoring prompt for 4B local coder models."""
    indented_body = "\n".join(f"    {line}" if line.strip() else "" for line in body.strip().splitlines())
    return (
        "Refactor this Ghidra-decompiled C++20 function to clean, readable C++20.\n"
        "Rules:\n"
        "1. Keep the EXACT return type and parameter types (do NOT change pointer/int types).\n"
        "2. If the function name starts with fn_, RENAME it to a descriptive snake_case name matching its behavior.\n"
        "3. RENAME generic params/locals (arg0, arg1, self, u_1, i_1, f_1) to meaningful names and remove [[maybe_unused]] on used params.\n"
        "4. Add a concise 1-line `///` comment above the function explaining what it does.\n"
        "5. Output ONLY one ```cpp code block (no prose outside).\n\n"
        "Example:\n"
        "```cpp\n"
        "/// Returns the sub-object pointer offset by 0x0C bytes.\n"
        "int get_subobject_offset_0c(int base_addr) {\n"
        "    return base_addr + 0xc;\n"
        "}\n"
        "```\n\n"
        "Target:\n"
        f"{context_comment}\n"
        f"{signature} {{\n"
        f"{indented_body}\n"
        "}\n"
    )


def _module_matches(fn_module: str | None, filter_module: str | None) -> bool:
    if not filter_module:
        return True
    if not fn_module:
        return False
    return fn_module.replace(".", "_").lower() == filter_module.replace(".", "_").lower()


def prepare_batch_records(
    classification: dict[str, Any],
    rtti_data: dict[str, Any] | None,
    inventory: dict[str, Any] | None,
    decompiled_by_addr: dict[str, dict[str, Any]],
    recovered_symbols: dict[str, dict[str, Any]],
    *,
    module: str | None = None,
    limit: int = 0,
    only_clean_sig: bool = False,
    max_body_chars: int = 2500,
) -> list[dict[str, Any]]:
    """Build JSONL-ready rewrite records from repo analysis artifacts."""
    sym_by_addr = {normalize_addr(k): v for k, v in recovered_symbols.items()}
    inv_by_addr = {
        normalize_addr(item["address"]): item
        for item in (inventory or {}).get("ppu_functions", [])
        if item.get("address")
    }
    rtti_by_addr = build_rtti_by_addr(rtti_data)

    records: list[dict[str, Any]] = []
    for fn_meta in classification.get("functions", []):
        if not _module_matches(fn_meta.get("module"), module):
            continue
        addr = fn_meta.get("address")
        norm_addr = normalize_addr(addr)
        dec_entry = lookup_by_addr(decompiled_by_addr, norm_addr)
        if not dec_entry:
            continue

        sig = (dec_entry.get("normalized_signature") or dec_entry.get("signature") or "").strip().rstrip(";")
        body = (dec_entry.get("body") or "").strip()
        if not sig or not body:
            continue
        if max_body_chars > 0 and len(body) > max_body_chars:
            continue
        if only_clean_sig and parse_clean_ghidra_signature(sig) is None:
            continue

        sym_rec = sym_by_addr.get(norm_addr)
        inv_entry = inv_by_addr.get(norm_addr)
        context_comment = build_function_context_comment(
            fn_meta,
            sym_rec,
            inv_entry,
            dec_entry,
            sym_by_addr=sym_by_addr,
            rtti_by_addr=rtti_by_addr,
        )
        symbol_name = (sym_rec or {}).get("name") or dec_entry.get("name") or f"fn_{norm_addr[2:]}"
        prompt = build_llm_prompt(context_comment, sig, body)

        records.append({
            "address": addr,
            "module": fn_meta.get("module") or "unknown",
            "symbol_name": symbol_name,
            "context_comment": context_comment,
            "signature": sig,
            "body": body,
            "prompt": prompt,
        })
        if limit > 0 and len(records) >= limit:
            break

    return records


def load_decompiled_dir(decompiled_dir: Path) -> dict[str, dict[str, Any]]:
    """Load all *.decompiled.json files into an address-keyed dict."""
    decompiled_by_addr: dict[str, dict[str, Any]] = {}
    if not decompiled_dir.is_dir():
        return decompiled_by_addr
    for jf in sorted(decompiled_dir.glob("*.decompiled.json")):
        data = json.loads(jf.read_text(encoding="utf-8"))
        for item in data.get("functions", []):
            addr = item.get("address")
            if addr:
                decompiled_by_addr[normalize_addr(addr)] = item
    return decompiled_by_addr


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classification", type=Path, default=root / "build/private/ppu_module_classification.json")
    parser.add_argument("--rtti", type=Path, default=root / "build/private/rtti_vtables.json")
    parser.add_argument("--inventory", type=Path, default=root / "build/analysis/code_inventory.json")
    parser.add_argument("--decompiled-dir", type=Path, default=root / "build/private/decompiled_ghidra")
    parser.add_argument("--symbols", type=Path, default=root / "build/private/recovered_symbols.json")
    parser.add_argument("--module", type=str, default=None, help="Filter by module name (e.g. UFG.Core)")
    parser.add_argument("--limit", type=int, default=0, help="Maximum number of functions to emit (0 = no limit)")
    parser.add_argument("--only-clean-sig", action="store_true", help="Only include functions with C++20-safe signatures")
    parser.add_argument("--max-body-chars", type=int, default=2500, help="Skip functions with body longer than N chars")
    parser.add_argument("--out", type=Path, default=None, help="Output JSONL path")
    args = parser.parse_args()

    classification = json.loads(args.classification.read_text(encoding="utf-8"))
    rtti_data = json.loads(args.rtti.read_text(encoding="utf-8")) if args.rtti.is_file() else None
    inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory.is_file() else None
    decompiled_by_addr = load_decompiled_dir(args.decompiled_dir)

    recovered_symbols: dict[str, dict[str, Any]] = {}
    if args.symbols.is_file():
        sym_data = json.loads(args.symbols.read_text(encoding="utf-8"))
        for item in sym_data.get("symbols", []):
            if item.get("address"):
                recovered_symbols[normalize_addr(item["address"])] = item

    records = prepare_batch_records(
        classification,
        rtti_data,
        inventory,
        decompiled_by_addr,
        recovered_symbols,
        module=args.module,
        limit=args.limit,
        only_clean_sig=args.only_clean_sig,
        max_body_chars=args.max_body_chars,
    )

    if args.out is not None:
        out_path = args.out
    else:
        mod_tag = args.module.replace(".", "_") if args.module else "all"
        lim_tag = f"_{args.limit}" if args.limit > 0 else ""
        out_path = root / "build/private/llm_rewrite_batches" / f"{mod_tag}{lim_tag}.jsonl"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    print(json.dumps({"out": str(out_path), "count": len(records), "module": args.module}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
