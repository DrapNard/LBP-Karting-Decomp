"""Deterministic naming, Ghidra local variable renaming, and leaf/thunk synthesis pass."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any


CPP20_KEYWORDS: frozenset[str] = frozenset(
    {
        "alignas",
        "alignof",
        "and",
        "and_eq",
        "asm",
        "atomic_cancel",
        "atomic_commit",
        "atomic_noexcept",
        "auto",
        "bitand",
        "bitor",
        "bool",
        "break",
        "case",
        "catch",
        "char",
        "char8_t",
        "char16_t",
        "char32_t",
        "class",
        "compl",
        "concept",
        "const",
        "consteval",
        "constexpr",
        "constinit",
        "const_cast",
        "continue",
        "co_await",
        "co_return",
        "co_yield",
        "decltype",
        "default",
        "delete",
        "do",
        "double",
        "dynamic_cast",
        "else",
        "enum",
        "explicit",
        "export",
        "extern",
        "false",
        "float",
        "for",
        "friend",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "mutable",
        "namespace",
        "new",
        "noexcept",
        "not",
        "not_eq",
        "nullptr",
        "operator",
        "or",
        "or_eq",
        "private",
        "protected",
        "public",
        "reflexpr",
        "register",
        "reinterpret_cast",
        "requires",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "static_assert",
        "static_cast",
        "struct",
        "switch",
        "synchronized",
        "template",
        "this",
        "thread_local",
        "throw",
        "true",
        "try",
        "typedef",
        "typeid",
        "typename",
        "union",
        "unsigned",
        "using",
        "virtual",
        "void",
        "volatile",
        "wchar_t",
        "while",
        "xor",
        "xor_eq",
        "override",
        "final",
    }
)

_FN_ADDR_RE = re.compile(r"^fn_[0-9a-fA-F]+$")
_CPP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TOKEN_RE = re.compile(
    r'"(?:[^"\\]|\\.)*"'
    r"|'(?:[^'\\]|\\.)*'"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?\*/",
)
_GHIDRA_VAR_RE = re.compile(
    r"(?<!\.)(?<!->)(?<!::)\b("
    r"(?:p+(?:[A-Za-z0-9_]*?)?Var\d+)"
    r"|(?:a?(?:ul|us|uc|ll|[fiubdsc])Var\d+)"
    r"|(?:undefined\d*Var\d+)"
    r")\b"
)
_LOG_ASSERT_CALL_RE = re.compile(
    r"\b(?:log|dbg|debug|trace|warn|warning|error|err|fatal|panic|assert|check|verify|"
    r"printf|fprintf|sprintf|snprintf|vprintf|puts|"
    r"[A-Za-z0-9_]*(?:LOG|ASSERT|WARN|ERROR|TRACE|PANIC|CHECK|PRINT)[A-Za-z0-9_]*)"
    r"\s*\(([^;{}]*)\)",
    re.IGNORECASE,
)
_STRING_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CLASS_METHOD_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)\b")
_IN_CONTEXT_RE = re.compile(
    r"\b(?:in|at|from|inside)\s+([A-Za-z_][A-Za-z0-9_]{2,}(?:::[A-Za-z_][A-Za-z0-9_]*)?)\b"
)
_PREFIX_COLON_RE = re.compile(r"^\s*\[?([A-Za-z_][A-Za-z0-9_]{2,})\]?\s*(?::|\(\))")
_SOURCE_FILE_RE = re.compile(
    r"([A-Za-z0-9_./\\-]+\.(?:cpp|cc|cxx|c|hpp|hh|hxx|h))\b",
    re.IGNORECASE,
)
_GENERIC_LOG_WORDS: frozenset[str] = frozenset(
    {
        "error",
        "warning",
        "warn",
        "assert",
        "assertion",
        "failed",
        "fail",
        "invalid",
        "unknown",
        "null",
        "nullptr",
        "true",
        "false",
        "info",
        "debug",
        "trace",
        "fatal",
        "panic",
        "state",
        "value",
        "index",
        "file",
        "line",
    }
)


def _split_code_segments(text: str) -> list[tuple[bool, str]]:
    """Split C++ source into `(is_code, segment)` pairs preserving exact text."""
    segments: list[tuple[bool, str]] = []
    pos = 0
    for match in _TOKEN_RE.finditer(text):
        if match.start() > pos:
            segments.append((True, text[pos : match.start()]))
        segments.append((False, match.group(0)))
        pos = match.end()
    if pos < len(text):
        segments.append((True, text[pos:]))
    return segments


def _sanitize_cpp_identifier(candidate: str) -> str | None:
    """Convert a candidate string into a valid, non-keyword C++ identifier."""
    cleaned = candidate.replace("::", "_")
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        return None
    if cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    if not _CPP_IDENT_RE.match(cleaned):
        return None
    if cleaned in CPP20_KEYWORDS or _FN_ADDR_RE.match(cleaned):
        return None
    return cleaned


def _extract_name_from_literal(literal: str) -> str | None:
    """Extract a meaningful C++ identifier from a single unquoted string literal."""
    text = literal.replace('\\"', '"').replace("\\\\", "\\")
    if not text.strip():
        return None

    # 1. Qualified Class::Method pattern
    m = _CLASS_METHOD_RE.search(text)
    if m:
        return _sanitize_cpp_identifier(f"{m.group(1)}_{m.group(2)}")

    # 2. Contextual phrase: "Invalid state in FooBar", "Error at MySystem"
    m = _IN_CONTEXT_RE.search(text)
    if m:
        word = m.group(1)
        if word.lower() not in _GENERIC_LOG_WORDS:
            ident = _sanitize_cpp_identifier(word)
            if ident:
                return ident

    # 3. Log prefix: "FooBar: something" or "[FooBar]: ..." or "FooBar() ..."
    m = _PREFIX_COLON_RE.search(text)
    if m:
        word = m.group(1)
        if word.lower() not in _GENERIC_LOG_WORDS:
            ident = _sanitize_cpp_identifier(word)
            if ident:
                return ident

    # 4. Source filename: "path/to/MySystem.cpp" or "file.cpp"
    m = _SOURCE_FILE_RE.search(text)
    if m:
        raw_path = m.group(1).replace("\\", "/")
        stem = Path(raw_path).stem
        ident = _sanitize_cpp_identifier(stem)
        if ident:
            return ident
        if stem:
            return _sanitize_cpp_identifier(f"{stem}_cpp")

    # 5. CamelCase / PascalCase / snake_case token in string
    for tok in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\b", text):
        if tok.lower() in _GENERIC_LOG_WORDS:
            continue
        has_internal_case = any(c.isupper() for c in tok[1:]) or "_" in tok
        if has_internal_case:
            ident = _sanitize_cpp_identifier(tok)
            if ident:
                return ident

    return None


def infer_function_name_from_body(body: str, current_name: str) -> str | None:
    """Deterministically infer a clean C++ identifier when ``current_name`` is ``fn_<addr>``."""
    if not body or not current_name or not _FN_ADDR_RE.match(current_name.strip()):
        return None

    # Strip comments so commented-out strings do not drive naming.
    code_only = "".join(
        seg if (is_code or seg.startswith('"')) else " "
        for is_code, seg in _split_code_segments(body)
    )

    # Tier 1: String literals inside log/assert/error calls.
    log_literals: list[str] = []
    for call_match in _LOG_ASSERT_CALL_RE.finditer(code_only):
        for str_match in _STRING_LITERAL_RE.finditer(call_match.group(1)):
            log_literals.append(str_match.group(1))

    for lit in log_literals:
        inferred = _extract_name_from_literal(lit)
        if inferred:
            return inferred

    # Tier 2: Any remaining string literal in the function body.
    for str_match in _STRING_LITERAL_RE.finditer(code_only):
        inferred = _extract_name_from_literal(str_match.group(1))
        if inferred:
            return inferred

    return None


def _classify_ghidra_var(var_name: str, code_only: str) -> str:
    """Determine semantic base name for a Ghidra local variable from type and usage."""
    escaped = re.escape(var_name)

    # Pointer check: Ghidra pointer prefix or pointer declaration/dereference.
    if var_name.startswith("p") or re.search(
        rf"\*\s*{escaped}\b|\b{escaped}\s*(?:->|\[)|(?:\*\s*{escaped}\b)|\b{escaped}\s*(?:==|!=)\s*nullptr\b",
        code_only,
    ):
        return "ptr"

    # Float / double check.
    if re.match(r"^a?[fd]Var\d+$", var_name) or re.search(
        rf"\b(?:float|double)\s+{escaped}\b", code_only
    ):
        return "deltaFloat"

    # Boolean / flag check.
    if re.match(r"^a?bVar\d+$", var_name) or re.search(
        rf"\bbool\s+{escaped}\b|!\s*{escaped}\b|\b{escaped}\s*(?:&&|\|\||==\s*(?:true|false)|!=\s*(?:true|false))",
        code_only,
    ):
        return "flag"

    # Loop index check: increment/decrement or relational comparison.
    has_step = bool(
        re.search(
            rf"(?:\+\+|--)\s*{escaped}\b|\b{escaped}\s*(?:\+\+|--|\+=|-=)|"
            rf"\b{escaped}\s*=\s*{escaped}\s*[+-]\s*1\b",
            code_only,
        )
    )
    has_cmp = bool(
        re.search(
            rf"\b{escaped}\s*(?:<=|>=|<|>)|(?:<=|>=|<|>)\s*{escaped}\b|\[\s*{escaped}\s*\]",
            code_only,
        )
    )
    if has_step or (
        has_cmp and re.search(rf"\b(?:for|while)\s*\([^;{{}}]*\b{escaped}\b", code_only)
    ):
        return "loopIdx"

    return "status"


def rename_ghidra_locals_contextually(body: str) -> str:
    """Deterministically rename generic Ghidra locals to contextual C++ names."""
    if not body:
        return body

    segments = _split_code_segments(body)
    code_only = "\n".join(seg for is_code, seg in segments if is_code)

    # Collect variables in deterministic first-appearance order.
    ordered_vars: list[str] = []
    seen_vars: set[str] = set()
    for match in _GHIDRA_VAR_RE.finditer(code_only):
        name = match.group(1)
        if name not in seen_vars:
            seen_vars.add(name)
            ordered_vars.append(name)

    if not ordered_vars:
        return body

    existing_idents: set[str] = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", code_only))
    reserved: set[str] = set(CPP20_KEYWORDS) | (existing_idents - seen_vars)

    counters: dict[str, int] = {}
    rename_map: dict[str, str] = {}
    for var_name in ordered_vars:
        base = _classify_ghidra_var(var_name, code_only)
        idx = counters.get(base, 0) + 1
        while f"{base}_{idx}" in reserved:
            idx += 1
        new_name = f"{base}_{idx}"
        counters[base] = idx
        reserved.add(new_name)
        rename_map[var_name] = new_name

    def _replace_match(m: re.Match[str]) -> str:
        tok = m.group(1)
        return rename_map.get(tok, tok)

    out_parts: list[str] = []
    for is_code, seg in segments:
        if is_code:
            out_parts.append(_GHIDRA_VAR_RE.sub(_replace_match, seg))
        else:
            out_parts.append(seg)
    return "".join(out_parts)


def _normalize_instructions(func_info: dict[str, Any]) -> list[str]:
    """Extract normalized lowercase instruction lines from ``func_info``."""
    raw = (
        func_info.get("instructions")
        or func_info.get("disasm")
        or func_info.get("asm")
        or []
    )
    if isinstance(raw, str):
        lines = raw.splitlines()
    elif isinstance(raw, (list, tuple)):
        lines = [str(x) for x in raw]
    else:
        return []

    cleaned: list[str] = []
    for line in lines:
        # Strip inline assembly comments and optional leading address prefix "0x...: "
        no_cmt = re.split(r"(?://|;|#)", line, maxsplit=1)[0].strip()
        no_addr = re.sub(r"^(?:0x)?[0-9a-fA-F]+:\s*", "", no_cmt).strip()
        if not no_addr or no_addr.lower() == "nop":
            continue
        cleaned.append(re.sub(r"\s+", " ", no_addr))
    return cleaned


def _format_arg_list(func_info: dict[str, Any]) -> str:
    """Format call forwarding arguments from ``func_info``."""
    args = func_info.get("args") or func_info.get("params") or []
    if isinstance(args, str):
        parts = [p.strip() for p in args.split(",") if p.strip()]
        names: list[str] = []
        for part in parts:
            m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", part)
            if m:
                names.append(m.group(1))
        return ", ".join(names)
    if isinstance(args, (list, tuple)):
        names = []
        for item in args:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                names.append(str(item[1]))
            else:
                s = str(item).strip()
                m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)$", s)
                if m:
                    names.append(m.group(1))
        return ", ".join(names)
    return ""


def _normalize_target_symbol(raw_target: str) -> str | None:
    """Normalize a branch/call target address or symbol into a valid C++ callee."""
    target = raw_target.strip()
    if not target:
        return None
    if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", target):
        addr_val = int(target, 16)
        return f"fn_{addr_val:08x}"
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*", target):
        return target
    return None


def _parse_ppc_imm(token: str) -> int | None:
    """Parse a PowerPC immediate value (decimal or hex)."""
    tok = token.strip()
    try:
        return int(tok, 0)
    except ValueError:
        return None


def _format_return_stmt(value: int, return_type: str | None) -> str:
    """Format a C++20 constant return statement matching ``return_type``."""
    rt = (return_type or "").strip()
    if rt == "bool":
        return "return true;" if value != 0 else "return false;"
    if rt == "void":
        return "return;"
    if value < 0:
        return f"return {value};"
    if value > 0xFFFF:
        return f"return 0x{value:08x};"
    return f"return {value};"


def synthesize_leaf_or_thunk_cpp20(func_info: dict[str, Any]) -> str | None:
    """Generate a native C++20 body for simple thunks, constant-return leaves, or HLE wrappers."""
    if not isinstance(func_info, dict) or not func_info:
        return None

    kind = str(func_info.get("kind") or func_info.get("type") or func_info.get("category") or "").lower()
    return_type = func_info.get("return_type") or func_info.get("ret_type")
    is_void = isinstance(return_type, str) and return_type.strip() == "void"
    call_args = _format_arg_list(func_info)
    insns = _normalize_instructions(func_info)

    # 1. HLE import wrapper
    hle_target = func_info.get("hle_target") or func_info.get("import_name")
    if kind in ("hle", "hle_import", "hle_wrapper") or hle_target or func_info.get("is_hle"):
        raw_name = str(hle_target or func_info.get("name") or func_info.get("symbol") or "").strip()
        raw_name = re.sub(r"^(?:__imp_|hle_)", "", raw_name)
        if not raw_name:
            return None
        hle_ns = str(func_info.get("hle_module") or func_info.get("namespace") or "lbpk::hle").strip()
        if "::" not in raw_name and hle_ns:
            callee = f"{hle_ns}::{raw_name}"
        else:
            callee = raw_name
        if is_void or return_type is None:
            return f"// HLE import wrapper\n{callee}({call_args});"
        return f"// HLE import wrapper\nreturn {callee}({call_args});"

    # 2. Explicit tail-call thunk metadata or single `b <target>` instruction
    explicit_target = func_info.get("target") or func_info.get("thunk_target") or func_info.get("callee")
    if kind in ("thunk", "tail_call") and explicit_target:
        callee = _normalize_target_symbol(str(explicit_target))
        if callee:
            if is_void or return_type is None:
                return f"// tail-call thunk\n{callee}({call_args});"
            return f"// tail-call thunk\nreturn {callee}({call_args});"

    if len(insns) == 1:
        m_branch = re.fullmatch(r"b\s+([^\s,]+)", insns[0], re.IGNORECASE)
        if m_branch:
            callee = _normalize_target_symbol(m_branch.group(1))
            if callee:
                if is_void or return_type is None:
                    return f"// tail-call thunk\n{callee}({call_args});"
                return f"// tail-call thunk\nreturn {callee}({call_args});"
        if insns[0].lower() == "blr":
            if return_type and not is_void:
                return "// empty leaf\nreturn {};"
            return "// empty leaf\nreturn;"

    # 3. Explicit constant-return leaf metadata
    if kind in ("leaf", "const_return") and (
        "return_value" in func_info or "const_value" in func_info
    ):
        raw_val = func_info.get("return_value", func_info.get("const_value"))
        if isinstance(raw_val, bool):
            return "return true;" if raw_val else "return false;"
        if isinstance(raw_val, int):
            return _format_return_stmt(raw_val, return_type)
        parsed = _parse_ppc_imm(str(raw_val))
        if parsed is not None:
            return _format_return_stmt(parsed, return_type)

    # 4. Instruction-based constant-return leaves (`li r3, val; blr`, etc.)
    if len(insns) == 2 and insns[1].lower() == "blr":
        m_li = re.fullmatch(r"li\s+r?3\s*,\s*([^\s]+)", insns[0], re.IGNORECASE)
        if m_li:
            val = _parse_ppc_imm(m_li.group(1))
            if val is not None:
                return _format_return_stmt(val, return_type)
        if re.fullmatch(r"(?:xor|sub)\s+r?3\s*,\s*r?3\s*,\s*r?3", insns[0], re.IGNORECASE):
            return _format_return_stmt(0, return_type)

    if len(insns) == 3 and insns[2].lower() == "blr":
        m_lis = re.fullmatch(r"lis\s+r?3\s*,\s*([^\s]+)", insns[0], re.IGNORECASE)
        m_low = re.fullmatch(
            r"(ori|addi)\s+r?3\s*,\s*r?3\s*,\s*([^\s]+)", insns[1], re.IGNORECASE
        )
        if m_lis and m_low:
            hi = _parse_ppc_imm(m_lis.group(1))
            lo = _parse_ppc_imm(m_low.group(2))
            if hi is not None and lo is not None:
                if m_low.group(1).lower() == "ori":
                    val = ((hi & 0xFFFF) << 16) | (lo & 0xFFFF)
                else:
                    val = ((hi & 0xFFFF) << 16) + lo
                return _format_return_stmt(val, return_type)

    return None


def apply_pass(body: str) -> str:
    """Apply deterministic local variable contextual renaming pass to a C++ body."""
    return rename_ghidra_locals_contextually(body)


__all__ = [
    "CPP20_KEYWORDS",
    "apply_pass",
    "infer_function_name_from_body",
    "rename_ghidra_locals_contextually",
    "synthesize_leaf_or_thunk_cpp20",
]
