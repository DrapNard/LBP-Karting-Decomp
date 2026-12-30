#!/usr/bin/env python3
"""Run a local Ollama LLM rewrite batch and validate C++20 syntax with g++."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    from tools.verify_llm_equivalence import MINIMAL_PREAMBLE as EQUIV_PREAMBLE, parse_cpp_function_header, verify_equivalence
except ImportError:
    from verify_llm_equivalence import MINIMAL_PREAMBLE as EQUIV_PREAMBLE, parse_cpp_function_header, verify_equivalence

FENCED_BLOCK_RE = re.compile(
    r"```(?:cpp|c\+\+|cxx|cc|c)?\s*\n(.*?)```",
    re.DOTALL | re.IGNORECASE,
)

MINIMAL_LBPK_PREAMBLE = """\
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

namespace lbpk {
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using s8 = std::int8_t;
using s16 = std::int16_t;
using s32 = std::int32_t;
using s64 = std::int64_t;
using f32 = float;
using f64 = double;
using byte = std::byte;
using GuestAddr = std::uint32_t;
using ByteSpan = std::span<std::byte>;
using ConstByteSpan = std::span<const std::byte>;
} // namespace lbpk
"""


def extract_cpp_code_block(response_text: str) -> str:
    """Extract the first C++ fenced code block from an LLM response, stripping <think> tags."""
    if not response_text:
        return ""
    cleaned = re.sub(r"<think>.*?</think>", "", response_text, flags=re.DOTALL | re.IGNORECASE).strip()
    match = FENCED_BLOCK_RE.search(cleaned)
    if match:
        return match.group(1).strip()
    return cleaned


def assess_rewrite_quality(orig_code: str, rewritten_code: str) -> dict[str, Any]:
    """Check whether the LLM actually improved naming/readability instead of copying verbatim."""
    p_orig = parse_cpp_function_header(orig_code)
    p_new = parse_cpp_function_header(rewritten_code)
    renamed_fn = False
    renamed_vars = False
    if p_orig and p_new:
        orig_name, new_name = p_orig[1], p_new[1]
        renamed_fn = orig_name.startswith("fn_") and not new_name.startswith("fn_") and new_name != orig_name
        orig_pnames = [n for _, n in p_orig[2]]
        new_pnames = [n for _, n in p_new[2]]
        if orig_pnames and orig_pnames != new_pnames:
            renamed_vars = True
    if not renamed_vars:
        # Also credit renaming generic Ghidra locals like u_1, i_1, f_1
        orig_generics = set(re.findall(r"\b(?:[uifp]_\d+|arg\d+)\b", orig_code))
        new_generics = set(re.findall(r"\b(?:[uifp]_\d+|arg\d+)\b", rewritten_code))
        if orig_generics and len(new_generics) < len(orig_generics):
            renamed_vars = True
    has_doc_comment = "///" in rewritten_code or "// [LBPK" in rewritten_code
    # Quality passes if function was renamed (when it was fn_*) OR variables were meaningfully renamed
    needs_fn_rename = bool(p_orig and p_orig[1].startswith("fn_"))
    quality_ok = (renamed_fn if needs_fn_rename else True) and (renamed_vars or not (p_orig and p_orig[2]))
    return {
        "renamed_fn": renamed_fn,
        "renamed_vars": renamed_vars,
        "has_doc_comment": has_doc_comment,
        "quality_ok": quality_ok,
    }


def call_ollama_generate(
    prompt: str,
    *,
    model: str = "qwen2.5-coder:0.5b",
    endpoint: str = "http://localhost:11434/api/generate",
    timeout: int = 120,
) -> str:
    """Call local Ollama /api/generate synchronously and return response text."""
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1},
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data.get("response", ""))


def find_default_types_hpp(root: Path) -> Path | None:
    """Locate include/lbpk/types.hpp if already generated in the workspace."""
    candidates = [
        root / "include/lbpk/types.hpp",
        root / "build/private/decompiled_scaffold/include/lbpk/types.hpp",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def validate_cpp20_syntax(
    code: str,
    *,
    types_hpp: Path | None = None,
    gxx: str = "g++",
) -> tuple[bool, str]:
    """Validate C++20 syntax of rewritten code using g++ -std=c++20 -Wall -Wextra -Werror -fsyntax-only."""
    if not code.strip():
        return False, "empty code block"

    extra_flags: list[str] = []
    if types_hpp is not None and types_hpp.is_file():
        include_dir = types_hpp.parent.parent
        extra_flags.append(f"-I{include_dir}")
        preamble = '#include "lbpk/types.hpp"\n'
        bridge_hpp = include_dir / "lbpk/ghidra_bridge.hpp"
        if bridge_hpp.is_file():
            preamble += '#include "lbpk/ghidra_bridge.hpp"\n'
    else:
        preamble = EQUIV_PREAMBLE
    dats = sorted(set(re.findall(r"\bDAT_([0-9a-fA-F]{8})\b", code)))
    if dats:
        preamble += "\n" + "\n".join(f"inline lbpk::u32 DAT_{h.lower()} = 0x{h.lower()}U;" for h in dats) + "\n"

    source = f"{preamble}\n{code}\n"
    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = Path(tmpdir) / "rewrite_check.cpp"
        src_path.write_text(source, encoding="utf-8")
        proc = subprocess.run(
            [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", *extra_flags, str(src_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


def _process_one(
    rec: dict[str, Any],
    *,
    model: str,
    endpoint: str,
    dry_run: bool,
    types_hpp: Path | None,
    timeout: int,
    verify_equiv: bool,
) -> dict[str, Any]:
    addr = rec.get("address", "")
    prompt = rec.get("prompt", "")
    if dry_run:
        return {
            "address": addr,
            "module": rec.get("module"),
            "symbol_name": rec.get("symbol_name"),
            "status": "dry_run",
            "prompt_preview": prompt[:300],
        }
    try:
        raw_resp = call_ollama_generate(prompt, model=model, endpoint=endpoint, timeout=timeout)
        code = extract_cpp_code_block(raw_resp)
        ok, diag = validate_cpp20_syntax(code, types_hpp=types_hpp)
        if ok:
            status = "pass"
            equiv_res: dict[str, Any] = {}
            orig_code = rec.get("orig_cpp20") or f"{rec.get('signature', '')} {{\n{rec.get('body', '')}\n}}"
            qual_res = assess_rewrite_quality(orig_code, code)
            if verify_equiv:
                equiv_res = verify_equivalence(orig_code, code)
                if not equiv_res.get("equivalent"):
                    status = "equiv_fail"
        else:
            status = "fail"
            equiv_res = {}
            qual_res = {"renamed_fn": False, "renamed_vars": False, "has_doc_comment": False, "quality_ok": False}
        return {
            "address": addr,
            "module": rec.get("module"),
            "symbol_name": rec.get("symbol_name"),
            "status": status,
            "rewritten_code": code,
            "diagnostics": diag,
            "equiv_ok": equiv_res.get("equivalent"),
            "equiv_vectors": equiv_res.get("vectors_tested", 0),
            "equiv_error": equiv_res.get("error"),
            **qual_res,
        }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {
            "address": addr,
            "module": rec.get("module"),
            "symbol_name": rec.get("symbol_name"),
            "status": "error",
            "diagnostics": str(exc),
        }


def run_batch(
    records: list[dict[str, Any]],
    *,
    model: str = "qwen2.5-coder:0.5b",
    endpoint: str = "http://localhost:11434/api/generate",
    dry_run: bool = False,
    limit: int = 0,
    types_hpp: Path | None = None,
    timeout: int = 120,
    verify_equiv: bool = True,
    workers: int = 1,
) -> dict[str, Any]:
    """Process a list of batch records via Ollama (or dry-run) and validate syntax & behavior."""
    selected = records[:limit] if limit > 0 else records
    if workers > 1 and not dry_run:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(
                lambda r: _process_one(
                    r,
                    model=model,
                    endpoint=endpoint,
                    dry_run=dry_run,
                    types_hpp=types_hpp,
                    timeout=timeout,
                    verify_equiv=verify_equiv,
                ),
                selected,
            ))
    else:
        results = [
            _process_one(
                r,
                model=model,
                endpoint=endpoint,
                dry_run=dry_run,
                types_hpp=types_hpp,
                timeout=timeout,
                verify_equiv=verify_equiv,
            )
            for r in selected
        ]

    passed = sum(1 for r in results if r["status"] in ("pass", "equiv_fail"))
    equiv_passed = sum(1 for r in results if r["status"] == "pass" and r.get("equiv_ok") is True)
    quality_passed = sum(1 for r in results if r["status"] == "pass" and r.get("equiv_ok") is True and r.get("quality_ok") is True)
    renamed_fns = sum(1 for r in results if r["status"] == "pass" and r.get("equiv_ok") is True and r.get("renamed_fn") is True)
    failed = sum(1 for r in results if r["status"] == "fail")
    errors = sum(1 for r in results if r["status"] == "error")

    return {
        "model": model,
        "endpoint": endpoint,
        "dry_run": dry_run,
        "stats": {
            "total": len(selected),
            "passed": passed,
            "equiv_passed": equiv_passed,
            "quality_passed": quality_passed,
            "renamed_fns": renamed_fns,
            "failed": failed,
            "errors": errors,
        },
        "results": results,
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path, help="Input JSONL batch file")
    parser.add_argument("--model", type=str, default="qwen2.5-coder:0.5b")
    parser.add_argument("--endpoint", type=str, default="http://localhost:11434/api/generate")
    parser.add_argument("--limit", type=int, default=0, help="Max functions to process (0 = all)")
    parser.add_argument("--dry-run", action="store_true", help="Write prompt previews without calling Ollama")
    parser.add_argument("--types-hpp", type=Path, default=None, help="Optional path to include/lbpk/types.hpp")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--no-verify-equivalence", action="store_true", help="Skip differential behavioral verification")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker threads")
    parser.add_argument("--out", type=Path, default=None, help="Output JSON path")
    args = parser.parse_args()

    records = [
        json.loads(line)
        for line in args.batch.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    types_hpp = args.types_hpp if args.types_hpp is not None else find_default_types_hpp(root)
    output = run_batch(
        records,
        model=args.model,
        endpoint=args.endpoint,
        dry_run=args.dry_run,
        limit=args.limit,
        types_hpp=types_hpp,
        timeout=args.timeout,
        verify_equiv=not args.no_verify_equivalence,
        workers=args.workers,
    )

    out_path = args.out or (root / "build/private/llm_rewrites" / f"{args.batch.stem}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({"out": str(out_path), **output["stats"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
