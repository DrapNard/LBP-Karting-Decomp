#!/usr/bin/env python3
"""Apply equivalence-verified LLM rewrites into the generated C++20 scaffold.

Only rewrites with status == "pass" and equiv_ok == True are applied.
If the LLM renamed the function (e.g. fn_0001d4e8 -> clear_kart_fields),
the original symbol is preserved as a tiny forwarding wrapper so all existing
callers and forward_decls.hpp links remain 100% intact.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
from pathlib import Path
from typing import Any

try:
    from tools.verify_llm_equivalence import parse_cpp_function_header
except ImportError:
    from verify_llm_equivalence import parse_cpp_function_header

CPP_KEYWORDS = {
    "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
    "bool", "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t",
    "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
    "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype",
    "default", "delete", "do", "double", "dynamic_cast", "else", "enum",
    "explicit", "export", "extern", "false", "float", "for", "friend", "goto",
    "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
    "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private",
    "protected", "public", "register", "reinterpret_cast", "requires", "return",
    "short", "signed", "sizeof", "static", "static_assert", "static_cast",
    "struct", "switch", "template", "this", "thread_local", "throw", "true",
    "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
    "virtual", "void", "volatile", "wchar_t", "while", "xor", "xor_eq",
}


def load_verified_rewrites(paths: list[Path]) -> dict[str, dict[str, Any]]:
    """Load and deduplicate equivalence-verified rewrites keyed by lowercase address."""
    verified: dict[str, dict[str, Any]] = {}
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        model = data.get("model", "unknown")
        for rec in data.get("results", []):
            if rec.get("status") != "pass" or rec.get("equiv_ok") is not True:
                continue
            code = (rec.get("rewritten_code") or "").strip()
            parsed = parse_cpp_function_header(code)
            if not parsed:
                continue
            ret_t, new_name, params, _ = parsed
            if new_name in CPP_KEYWORDS:
                continue
            addr = (rec.get("address") or "").lower()
            if not addr:
                continue
            verified[addr] = {
                "address": addr,
                "model": model,
                "new_name": new_name,
                "ret_type": ret_t,
                "params": params,
                "rewritten_code": code,
                "equiv_vectors": int(rec.get("equiv_vectors") or 0),
            }
    return verified


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    in_str = False
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if esc:
            esc = False
            continue
        if ch == "\\" and in_str:
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def apply_rewrites_to_scaffold(
    scaffold_dir: Path,
    verified: dict[str, dict[str, Any]],
    *,
    export_diff_path: Path | None = None,
) -> dict[str, int]:
    """Patch generated .cpp/.hpp files in scaffold_dir with verified LLM rewrites."""
    if not verified:
        return {"files_modified": 0, "functions_applied": 0}

    src_dir = scaffold_dir / "src"
    inc_dir = scaffold_dir / "include"
    files_modified = 0
    functions_applied = 0
    diff_chunks: list[str] = []

    for cpp_path in sorted(src_dir.rglob("*.cpp")):
        text = cpp_path.read_text(encoding="utf-8")
        if "// [LLM VERIFIED" in text:
            continue
        matches = list(re.finditer(r"^// address: (0x[0-9a-fA-F]{8}) \|[^\n]*\n", text, flags=re.MULTILINE))
        if not matches:
            continue

        new_parts: list[str] = []
        pos = 0
        changed = False
        new_hdr_decls: list[str] = []

        for m in matches:
            addr = m.group(1).lower()
            entry = verified.get(addr)
            if not entry:
                continue
            # Find the function signature + body right after metadata comments
            meta_end = m.end()
            while meta_end < len(text) and text[meta_end : meta_end + 2] == "//":
                nl = text.find("\n", meta_end)
                if nl == -1:
                    break
                meta_end = nl + 1

            sig_m = re.match(r"([A-Za-z0-9_:\s\*]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{", text[meta_end:])
            if not sig_m:
                continue
            orig_ret = " ".join(sig_m.group(1).split())
            orig_name = sig_m.group(2)
            orig_params_raw = sig_m.group(3).strip()
            brace_open = meta_end + sig_m.end() - 1
            brace_close = _find_matching_brace(text, brace_open)
            if brace_close == -1:
                continue
            # Skip unpromoted #if defined(LBPK_ENABLE_GHIDRA_DRAFT) stubs
            orig_body = text[brace_open + 1 : brace_close]
            if "LBPK_ENABLE_GHIDRA_DRAFT" in orig_body:
                continue

            replacement = (
                f"// [LLM VERIFIED ({entry['model']}, {entry['equiv_vectors']} vectors)]\n"
                + entry["rewritten_code"]
            )
            if entry["new_name"] != orig_name:
                # Preserve original symbol as forwarding wrapper so forward_decls.hpp & callers stay valid
                fwd_args: list[str] = []
                if orig_params_raw and orig_params_raw != "void":
                    for idx, p in enumerate(orig_params_raw.split(",")):
                        pm = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", p.strip())
                        fwd_args.append(pm.group(1) if pm else f"arg{idx}")
                ret_kw = "" if orig_ret == "void" else "return "
                replacement += (
                    f"\n{orig_ret} {orig_name}({orig_params_raw}) {{\n"
                    f"    {ret_kw}{entry['new_name']}({', '.join(fwd_args)});\n"
                    f"}}"
                )
                param_decl_s = ", ".join(f"{t} {n}" for t, n in entry["params"])
                new_hdr_decls.append(f"{entry['ret_type']} {entry['new_name']}({param_decl_s}); // {addr}")

            new_parts.append(text[pos:meta_end])
            new_parts.append(replacement)
            pos = brace_close + 1
            changed = True
            functions_applied += 1

        if changed:
            new_parts.append(text[pos:])
            new_cpp_text = "".join(new_parts)
            if export_diff_path is not None:
                diff_chunks.extend(difflib.unified_diff(
                    text.splitlines(keepends=True),
                    new_cpp_text.splitlines(keepends=True),
                    fromfile=f"a/{cpp_path.relative_to(scaffold_dir)}",
                    tofile=f"b/{cpp_path.relative_to(scaffold_dir)}",
                ))
            cpp_path.write_text(new_cpp_text, encoding="utf-8")
            files_modified += 1
            if new_hdr_decls:
                rel = cpp_path.relative_to(src_dir).with_suffix(".hpp")
                hpp_path = inc_dir / rel
                if hpp_path.is_file():
                    htext = hpp_path.read_text(encoding="utf-8")
                    ns_close = htext.rfind("} // namespace")
                    if ns_close != -1:
                        htext = htext[:ns_close] + "\n".join(new_hdr_decls) + "\n" + htext[ns_close:]
                        hpp_path.write_text(htext, encoding="utf-8")

    if export_diff_path is not None:
        export_diff_path.parent.mkdir(parents=True, exist_ok=True)
        export_diff_path.write_text("".join(diff_chunks), encoding="utf-8")

    return {"files_modified": files_modified, "functions_applied": functions_applied}


def save_verified_index(index_path: Path, verified: dict[str, dict[str, Any]]) -> dict[str, int]:
    """Merge verified rewrites into a persistent JSON index keyed by address."""
    existing: dict[str, Any] = {}
    if index_path.is_file():
        existing = json.loads(index_path.read_text(encoding="utf-8")).get("rewrites", {})
    existing.update(verified)
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps({"count": len(existing), "rewrites": existing}, indent=2) + "\n", encoding="utf-8")
    return {"index_total": len(existing)}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rewrites", nargs="+", type=Path, help="Verified LLM rewrite JSON file(s)")
    parser.add_argument(
        "--scaffold-dir",
        type=Path,
        default=root / "build/private/decompiled_scaffold",
        help="Target C++20 scaffold directory",
    )
    parser.add_argument("--save-index", type=Path, default=None, help="Persist merged verified rewrites to JSON index")
    parser.add_argument("--export-diff", type=Path, default=None, help="Export unified .patch diff preview")
    args = parser.parse_args()

    verified = load_verified_rewrites(args.rewrites)
    stats = apply_rewrites_to_scaffold(args.scaffold_dir, verified, export_diff_path=args.export_diff)
    if args.save_index is not None:
        stats.update(save_verified_index(args.save_index, verified))
    print(json.dumps({"verified_loaded": len(verified), **stats}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
