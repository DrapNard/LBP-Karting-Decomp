"""Deterministic PPC64 ABI artifact cleanup and C++20 pointer/mem_at rewrite pass."""

from __future__ import annotations

import re

_TYPE_ALIASES: dict[str, str] = {
    "lbpk::u8": "std::uint8_t",
    "lbpk::u16": "std::uint16_t",
    "lbpk::u32": "std::uint32_t",
    "lbpk::u64": "std::uint64_t",
    "lbpk::s8": "std::int8_t",
    "lbpk::s16": "std::int16_t",
    "lbpk::s32": "std::int32_t",
    "lbpk::s64": "std::int64_t",
    "lbpk::f32": "float",
    "lbpk::f64": "double",
    "uint": "unsigned int",
    "ulong": "unsigned long",
    "ushort": "unsigned short",
    "uchar": "unsigned char",
    "undefined1": "std::uint8_t",
    "undefined2": "std::uint16_t",
    "undefined4": "std::uint32_t",
    "undefined8": "std::uint64_t",
    "byte": "std::uint8_t",
    "bool": "bool",
    "char": "char",
    "short": "short",
    "int": "int",
    "long": "long",
    "float": "float",
    "double": "double",
    "void": "void",
}

_ALLOWED_CAST_BASE_TYPES: frozenset[str] = frozenset(
    {
        "void",
        "bool",
        "char",
        "signed char",
        "unsigned char",
        "short",
        "unsigned short",
        "int",
        "unsigned int",
        "long",
        "unsigned long",
        "long long",
        "unsigned long long",
        "float",
        "double",
        "std::int8_t",
        "std::uint8_t",
        "std::int16_t",
        "std::uint16_t",
        "std::int32_t",
        "std::uint32_t",
        "std::int64_t",
        "std::uint64_t",
        "std::uintptr_t",
        "std::intptr_t",
        "std::size_t",
        "std::byte",
    }
)

_LBPK_TYPE_RE = re.compile(r"\b(lbpk::(?:[us](?:8|16|32|64)|f(?:32|64)))\b")

_DECL_LINE_RE = re.compile(
    r"^(?P<indent>[ \t]*)"
    r"(?P<type>(?:const\s+)?[A-Za-z_][A-Za-z0-9_:<>]*(?:\s+[A-Za-z_][A-Za-z0-9_]*)*\s*\*?)"
    r"\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
)

_UNAFF_NAME_RE = re.compile(r"^unaff_(?:r\d+|cr\d*|lr|LR)$")
_IN_ABI_NAME_RE = re.compile(r"^in_(?:r(?:[3-9]|10)|f(?:1[0-3]|[1-9]))$")
_EXTRAOUT_NAME_RE = re.compile(r"^extraout_(?:r3|f1)(?:_\d+)?$")

_SIMPLE_MEM_LHS_RE = re.compile(
    r"^(?:\*\([^;]+\)|lbpk::mem_at<[^>]+>\([^;]+\)|[A-Za-z_][A-Za-z0-9_]*\[[^\]]+\]|\*[A-Za-z_][A-Za-z0-9_]*|[a-z]+Stack[0-9a-fA-F]+)$"
)

_CALL_ASSIGN_RE = re.compile(
    r"^(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<call>[A-Za-z_][A-Za-z0-9_:]*\([^;]*\))\s*;\s*$"
)

_DEREF_CAST_RE = re.compile(
    r"\*\(\s*((?:const\s+)?[A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*\("
)
_DEREF_CAST_NOPAREN_RE = re.compile(
    r"\*\(\s*((?:const\s+)?[A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*"
    r"(0x[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\b(?!\s*(?:\(|::))"
)
_NULL_CAST_RE = re.compile(
    r"(?<!\*)\(\s*((?:const\s+)?[A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*(?:0x0+|0)\b"
)
_PTR_CAST_PAREN_RE = re.compile(
    r"(?<!\*)(?<![A-Za-z0-9_>])\(\s*((?:const\s+)?[A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*\("
)
_PTR_CAST_NOPAREN_RE = re.compile(
    r"(?<!\*)(?<![A-Za-z0-9_>])\(\s*((?:const\s+)?[A-Za-z0-9_:\s]+?(?:\s*\*+)?)\s*\*\s*\)\s*"
    r"(0x[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\b(?!\s*(?:\(|::))"
)

_MEM_AT_CALL_RE = re.compile(r"\blbpk::mem_at<\s*([^>]+?)\s*>\s*\(")
_COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def _strip_comments(text: str) -> str:
    return _COMMENT_RE.sub(" ", text)


def _normalize_cpp_type(raw_type: str) -> str:
    """Normalize Ghidra/lbpk type spellings into canonical C++20 types."""
    cleaned = " ".join(raw_type.strip().split())
    cleaned = _LBPK_TYPE_RE.sub(lambda m: _TYPE_ALIASES.get(m.group(1), m.group(1)), cleaned)
    # Normalize pointer spacing: "int *" -> "int *", "int*" -> "int *"
    if "*" in cleaned:
        stars = cleaned.count("*")
        base = " ".join(cleaned.replace("*", " ").split())
        base = _TYPE_ALIASES.get(base, base)
        return f"{base} {'*' * stars}"
    return _TYPE_ALIASES.get(cleaned, cleaned)


def _is_allowed_cast_type(raw_type: str) -> tuple[bool, str]:
    """Return (is_allowed, normalized_pointee_type) for a pointer cast target."""
    norm = _normalize_cpp_type(raw_type)
    # Strip trailing pointer stars to validate base type
    base = norm.rstrip("* ").strip()
    is_const = False
    if base.startswith("const "):
        is_const = True
        base = base[len("const ") :].strip()
    if base not in _ALLOWED_CAST_BASE_TYPES:
        return False, norm
    if is_const and not norm.startswith("const "):
        norm = f"const {norm}"
    return True, norm


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Find matching ')' for '(' at open_idx, respecting string/char literals."""
    depth = 0
    in_str = False
    in_char = False
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if esc:
            esc = False
            continue
        if ch == "\\" and (in_str or in_char):
            esc = True
            continue
        if ch == '"' and not in_char:
            in_str = not in_str
            continue
        if ch == "'" and not in_str:
            in_char = not in_char
            continue
        if in_str or in_char:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_level_csv(text: str) -> list[str]:
    """Split a comma-separated parameter or argument list at parenthesis/angle depth 0."""
    parts: list[str] = []
    depth_paren = 0
    depth_angle = 0
    in_str = False
    in_char = False
    esc = False
    start = 0
    for i, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if ch == "\\" and (in_str or in_char):
            esc = True
            continue
        if ch == '"' and not in_char:
            in_str = not in_str
            continue
        if ch == "'" and not in_str:
            in_char = not in_char
            continue
        if in_str or in_char:
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle = max(0, depth_angle - 1)
        elif ch == "," and depth_paren == 0 and depth_angle == 0:
            parts.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _count_ident_occurrences(code_no_comments: str, name: str) -> int:
    return len(re.findall(rf"\b{re.escape(name)}\b", code_no_comments))


def _is_dead_unaff_usage(lines: list[str], decl_idx: int, name: str) -> tuple[bool, set[int]]:
    """Return (is_safe_to_strip, line_indices_to_strip) for an unaff_* / in_LR variable."""
    ident_pat = re.compile(rf"\b{re.escape(name)}\b")
    strip_indices: set[int] = {decl_idx}
    for idx, line in enumerate(lines):
        if idx == decl_idx:
            continue
        stripped = _strip_comments(line).strip()
        if not ident_pat.search(stripped):
            continue
        # Check pure prologue save: <mem_lhs> = <name>;
        m_save = re.match(
            rf"^(?P<lhs>[^=;]+?)\s*=\s*{re.escape(name)}\s*;\s*$",
            stripped,
        )
        if m_save and _SIMPLE_MEM_LHS_RE.match(m_save.group("lhs").strip()):
            strip_indices.add(idx)
            continue
        # Check pure epilogue restore: <name> = <mem_rhs>;
        m_restore = re.match(
            rf"^{re.escape(name)}\s*=\s*(?P<rhs>[^;]+?)\s*;\s*$",
            stripped,
        )
        if m_restore and _SIMPLE_MEM_LHS_RE.match(m_restore.group("rhs").strip()):
            strip_indices.add(idx)
            continue
        # Any other usage (arithmetic, condition, call, return) is unsafe to strip.
        return False, set()
    return True, strip_indices


_NON_TYPE_KEYWORDS: frozenset[str] = frozenset(
    {"return", "goto", "delete", "throw", "co_return", "co_await", "break", "continue", "else"}
)


def _cleanup_extraout(lines: list[str], decls: dict[str, tuple[int, str]]) -> tuple[list[str], set[int]]:
    """Strip dead extraout_r3/extraout_f1 declarations or alias simple post-call uses."""
    to_strip: set[int] = set()
    out_lines = list(lines)

    for name, (decl_idx, _norm_type) in decls.items():
        if not _EXTRAOUT_NAME_RE.match(name):
            continue
        code_no_comments = _strip_comments(
            "\n".join(line for i, line in enumerate(out_lines) if i != decl_idx)
        )
        occ = _count_ident_occurrences(code_no_comments, name)
        if occ == 0:
            to_strip.add(decl_idx)
            continue

        # Simple pattern: immediately after `lhs = fn(...);`, `dst = extraout_r3;` (or `extraout_f1`)
        # where `extraout_*` is read exactly once and never written.
        if occ == 1:
            ident_pat = re.compile(rf"\b{re.escape(name)}\b")
            use_idx = -1
            for idx, line in enumerate(out_lines):
                if idx != decl_idx and ident_pat.search(_strip_comments(line)):
                    use_idx = idx
                    break
            if use_idx > 0:
                prev_stripped = _strip_comments(out_lines[use_idx - 1]).strip()
                m_call = _CALL_ASSIGN_RE.match(prev_stripped)
                use_stripped = _strip_comments(out_lines[use_idx]).strip()
                # Only replace when it is an RHS read, not an assignment target
                if m_call and not re.match(rf"^{re.escape(name)}\s*=", use_stripped):
                    captured_var = m_call.group("lhs")
                    is_fp_extra = name.startswith("extraout_f1")
                    is_fp_lhs = captured_var.startswith(("f_", "d_"))
                    is_int_lhs = captured_var.startswith(("i_", "u_", "l_", "pi_", "pu_", "pl_"))
                    if (is_fp_extra and is_fp_lhs) or (not is_fp_extra and is_int_lhs):
                        out_lines[use_idx] = ident_pat.sub(captured_var, out_lines[use_idx])
                        to_strip.add(decl_idx)

    return out_lines, to_strip


def cleanup_ppc_abi_artifacts(body: str, params_decl: str = "") -> tuple[str, str]:
    """Strip dead PPC callee-save/LR artifacts and promote simple in_r3..r10 / in_f1..f13 inputs."""
    if not body:
        return body, params_decl

    lines = body.splitlines()
    decls: dict[str, tuple[int, str]] = {}
    for idx, line in enumerate(lines):
        m = _DECL_LINE_RE.match(line)
        if not m:
            continue
        raw_type = m.group("type").strip()
        if raw_type in _NON_TYPE_KEYWORDS:
            continue
        name = m.group("name")
        norm_t = _normalize_cpp_type(raw_type)
        decls[name] = (idx, norm_t)

    strip_indices: set[int] = set()

    # 1. Strip dead unaff_r* / unaff_cr* / unaff_lr / in_LR declarations & save/restores
    for name, (decl_idx, _norm_t) in decls.items():
        if _UNAFF_NAME_RE.match(name) or name in ("in_LR", "in_lr"):
            safe, indices = _is_dead_unaff_usage(lines, decl_idx, name)
            if safe:
                strip_indices.update(indices)

    # 2. Clean up dead or simple-aliased extraout_r3 / extraout_f1
    lines, extra_strip = _cleanup_extraout(lines, decls)
    strip_indices.update(extra_strip)

    # 3. Promote simple in_r3..in_r10 / in_f1..in_f13 declarations to params_decl
    promoted_params: list[str] = []
    existing_params_tokens = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", params_decl))
    for name, (decl_idx, norm_t) in decls.items():
        if not _IN_ABI_NAME_RE.match(name):
            continue
        code_no_comments = _strip_comments(
            "\n".join(line for i, line in enumerate(lines) if i != decl_idx)
        )
        occ = _count_ident_occurrences(code_no_comments, name)
        if occ == 0:
            # Dead ABI register declaration
            strip_indices.add(decl_idx)
            continue
        # Only promote if never reassigned in the body (pure input parameter)
        if re.search(rf"\b{re.escape(name)}\s*=(?!=)", code_no_comments):
            continue
        strip_indices.add(decl_idx)
        if name not in existing_params_tokens:
            promoted_params.append(f"[[maybe_unused]] {norm_t} {name}")
            existing_params_tokens.add(name)

    new_lines = [line for idx, line in enumerate(lines) if idx not in strip_indices]
    new_body = "\n".join(new_lines)
    if body.endswith("\n") and not new_body.endswith("\n"):
        new_body += "\n"

    new_params = params_decl.strip()
    if promoted_params:
        ext = ", ".join(promoted_params)
        if not new_params or new_params == "void":
            new_params = ext
        else:
            new_params = f"{new_params}, {ext}"

    return new_body, new_params


def _rewrite_deref_casts(body: str) -> str:
    """Rewrite *(T *)(expr) and *(T *)ident into lbpk::mem_at<T>(expr)."""
    for _ in range(6):
        out: list[str] = []
        pos = 0
        changed = False
        for m in _DEREF_CAST_RE.finditer(body):
            if m.start() < pos:
                continue
            allowed, norm_t = _is_allowed_cast_type(m.group(1))
            if not allowed or norm_t == "void":
                continue
            open_idx = m.end() - 1
            close_idx = _find_matching_paren(body, open_idx)
            if close_idx == -1:
                continue
            inner = body[open_idx + 1 : close_idx].strip()
            out.append(body[pos : m.start()])
            out.append(f"lbpk::mem_at<{norm_t}>({inner})")
            pos = close_idx + 1
            changed = True
        if not changed:
            break
        out.append(body[pos:])
        body = "".join(out)

    def _repl_noparen(m: re.Match[str]) -> str:
        allowed, norm_t = _is_allowed_cast_type(m.group(1))
        if not allowed or norm_t == "void":
            return m.group(0)
        return f"lbpk::mem_at<{norm_t}>({m.group(2)})"

    return _DEREF_CAST_NOPAREN_RE.sub(_repl_noparen, body)


def _rewrite_raw_ptr_casts(body: str) -> str:
    """Rewrite (T *)(expr) and (T *)ident into lbpk::ptr_cast<T>(expr) or static_cast."""
    def _repl_null(m: re.Match[str]) -> str:
        allowed, norm_t = _is_allowed_cast_type(m.group(1))
        if not allowed:
            return m.group(0)
        return f"static_cast<{norm_t} *>(nullptr)"

    body = _NULL_CAST_RE.sub(_repl_null, body)

    for _ in range(4):
        out: list[str] = []
        pos = 0
        changed = False
        for m in _PTR_CAST_PAREN_RE.finditer(body):
            if m.start() < pos:
                continue
            allowed, norm_t = _is_allowed_cast_type(m.group(1))
            if not allowed:
                continue
            open_idx = m.end() - 1
            close_idx = _find_matching_paren(body, open_idx)
            if close_idx == -1:
                continue
            inner = body[open_idx + 1 : close_idx].strip()
            out.append(body[pos : m.start()])
            out.append(f"lbpk::ptr_cast<{norm_t}>({inner})")
            pos = close_idx + 1
            changed = True
        if not changed:
            break
        out.append(body[pos:])
        body = "".join(out)

    def _repl_noparen(m: re.Match[str]) -> str:
        allowed, norm_t = _is_allowed_cast_type(m.group(1))
        if not allowed:
            return m.group(0)
        return f"lbpk::ptr_cast<{norm_t}>({m.group(2)})"

    return _PTR_CAST_NOPAREN_RE.sub(_repl_noparen, body)


def _rewrite_simple_mem_at_statements(body: str) -> str:
    """Convert standalone load/store lbpk::mem_at<T>(addr) statements to std::memcpy."""
    lines = body.splitlines()
    out_lines: list[str] = []

    for line in lines:
        m_lead = re.match(r"^(?P<indent>[ \t]*)(?P<rest>.*)$", line)
        indent = m_lead.group("indent") if m_lead else ""
        rest = m_lead.group("rest") if m_lead else line

        # Preserve optional /* field_xx */ prefix comment
        prefix_comment = ""
        m_cmt = re.match(r"^(/\*[^*]*\*/\s*)(.*)$", rest)
        if m_cmt:
            prefix_comment = m_cmt.group(1)
            rest = m_cmt.group(2)

        # Case 1: lhs = lbpk::mem_at<T>(addr);
        m_load = re.match(
            r"^(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:/\*[^*]*\*/\s*)?lbpk::mem_at<\s*(?P<type>[^>]+?)\s*>\s*\(",
            rest,
        )
        if m_load:
            open_idx = m_load.end() - 1
            close_idx = _find_matching_paren(rest, open_idx)
            if close_idx != -1 and rest[close_idx + 1 :].strip() == ";":
                addr = rest[open_idx + 1 : close_idx].strip()
                norm_t = _normalize_cpp_type(m_load.group("type"))
                lhs = m_load.group("lhs")
                out_lines.append(
                    f"{indent}{prefix_comment}{{ {norm_t} lbpk_tmp_{{}}; "
                    f"std::memcpy(&lbpk_tmp_, lbpk::ptr_cast<const void>({addr}), sizeof({norm_t})); "
                    f"{lhs} = lbpk_tmp_; }}"
                )
                continue

        # Case 2: lbpk::mem_at<T>(addr) = rhs;
        m_store = re.match(
            r"^lbpk::mem_at<\s*(?P<type>[^>]+?)\s*>\s*\(",
            rest,
        )
        if m_store:
            open_idx = m_store.end() - 1
            close_idx = _find_matching_paren(rest, open_idx)
            if close_idx != -1:
                after = rest[close_idx + 1 :].strip()
                m_rhs = re.match(r"^=\s*(?P<rhs>.+);$", after)
                if m_rhs:
                    addr = rest[open_idx + 1 : close_idx].strip()
                    norm_t = _normalize_cpp_type(m_store.group("type"))
                    rhs = m_rhs.group("rhs").strip()
                    out_lines.append(
                        f"{indent}{prefix_comment}{{ const {norm_t} lbpk_tmp_ = static_cast<{norm_t}>({rhs}); "
                        f"std::memcpy(lbpk::ptr_cast<void>({addr}), &lbpk_tmp_, sizeof({norm_t})); }}"
                    )
                    continue

        out_lines.append(line)

    result = "\n".join(out_lines)
    if body.endswith("\n") and not result.endswith("\n"):
        result += "\n"
    return result


def rewrite_pointer_casts_and_mem_at(body: str) -> str:
    """Normalize lbpk primitive types, pointer casts, and simple mem_at loads/stores."""
    if not body:
        return body

    body = _LBPK_TYPE_RE.sub(lambda m: _TYPE_ALIASES.get(m.group(1), m.group(1)), body)
    body = _rewrite_deref_casts(body)
    body = _rewrite_raw_ptr_casts(body)
    body = _rewrite_simple_mem_at_statements(body)
    return body


def _strip_param_name(param_decl: str) -> str:
    """Extract normalized C++ type from a parameter declaration like '[[maybe_unused]] int *arg0'."""
    cleaned = re.sub(r"\[\[[^\]]+\]\]", " ", param_decl).strip()
    if not cleaned or cleaned == "void":
        return "void"
    # Remove default value if any
    cleaned = cleaned.split("=", 1)[0].strip()
    # If ends with identifier after space or '*', strip the parameter name
    m = re.match(r"^(.+?[\s*])([A-Za-z_][A-Za-z0-9_]*)$", cleaned)
    if m and m.group(2) not in ("int", "long", "short", "char", "float", "double", "void", "bool"):
        cleaned = m.group(1).strip()
    return _normalize_cpp_type(cleaned)


def _extract_cast_pointer_type(arg_expr: str) -> str | None:
    """Return normalized pointer type if arg_expr is static_cast/reinterpret_cast/lbpk::ptr_cast."""
    m_std = re.match(r"^(?:static_cast|reinterpret_cast)<\s*([^>]+?)\s*>\s*\(", arg_expr)
    if m_std:
        return _normalize_cpp_type(m_std.group(1))
    m_ptr = re.match(r"^lbpk::ptr_cast<\s*([^>]+?)\s*>\s*\(", arg_expr)
    if m_ptr:
        return _normalize_cpp_type(m_ptr.group(1) + " *")
    return None


def _is_pointer_compatible_arg(param_type: str, arg_expr: str) -> bool:
    """Conservatively check whether arg_expr is type-compatible with pointer param_type."""
    arg = arg_expr.strip()
    if not arg:
        return False

    # Reject raw Ghidra globals/untyped address-of DAT_/PTR_
    if re.search(r"&\s*(?:DAT_[0-9a-fA-F]+|PTR_[A-Za-z0-9_]+)\b", arg):
        return False

    # Null pointer constants
    if arg in ("nullptr", "NULL"):
        return True

    # String literals are only safe for const char* / const void*
    if arg.startswith('"') and arg.endswith('"'):
        return param_type in ("const char *", "const void *")

    # Explicit C++20 casts
    cast_t = _extract_cast_pointer_type(arg)
    if cast_t is not None:
        if "*" not in cast_t:
            return False
        if param_type in ("void *", "const void *"):
            return not (cast_t.startswith("const ") and param_type == "void *")
        if cast_t == param_type:
            return True
        if param_type == f"const {cast_t}":
            return True
        return False

    # Reject bare integer/float literals (other than 0? In C++20 prefer nullptr, reject non-zero ints)
    if re.match(r"^-?(?:0x[0-9a-fA-F]+|\d+)(?:[uUlLfF]*)$", arg) or re.match(
        r"^-?\d+\.\d+(?:[eE][+-]?\d+)?[fF]?$", arg
    ):
        return False

    # Reject Ghidra scalar variable naming conventions
    if re.match(r"^(?:[iulfd]_\d+|arg\d+)$", arg):
        return False

    # Reject scalar mem_at<T>(...) where T is not a pointer
    m_mem = _MEM_AT_CALL_RE.match(arg)
    if m_mem:
        return "*" in m_mem.group(1)

    # Allow strictly matching Ghidra pointer-named variables (pi_* -> int*, pu_* -> uint32_t*, pf_* -> float*, pc_* -> char*)
    if re.match(r"^pi_\d+$", arg):
        return param_type in ("int *", "const int *", "void *", "const void *")
    if re.match(r"^pu_\d+$", arg):
        return param_type in ("std::uint32_t *", "const std::uint32_t *", "void *", "const void *")
    if re.match(r"^pf_\d+$", arg):
        return param_type in ("float *", "const float *", "void *", "const void *")
    if re.match(r"^pc_\d+$", arg):
        return param_type in ("char *", "const char *", "void *", "const void *")

    return False


def _is_non_pointer_compatible_arg(arg_expr: str) -> bool:
    """Reject obvious pointer expressions passed to non-pointer parameters."""
    arg = arg_expr.strip()
    if not arg:
        return False
    if arg in ("nullptr", "NULL") or arg.startswith('"'):
        return False
    cast_t = _extract_cast_pointer_type(arg)
    if cast_t is not None and "*" in cast_t:
        return False
    if re.match(r"^(?:p[iuclfd]_\d+)$", arg):
        return False
    return True


def can_safely_allow_pointer_call(
    callee_ret: str,
    callee_params: str,
    arg_exprs: list[str],
) -> bool:
    """Deterministic type-compatibility check for calling a pointer-typed callee in C++20."""
    norm_ret = _normalize_cpp_type(callee_ret)
    if "(*)" in norm_ret or "code" in norm_ret:
        return False

    raw_params = callee_params.strip()
    if not raw_params or raw_params == "void":
        param_types: list[str] = []
    else:
        param_types = [_strip_param_name(p) for p in _split_top_level_csv(raw_params)]

    if len(param_types) != len(arg_exprs):
        return False

    for p_type, arg_expr in zip(param_types, arg_exprs):
        if "*" in p_type:
            if not _is_pointer_compatible_arg(p_type, arg_expr):
                return False
        else:
            if not _is_non_pointer_compatible_arg(arg_expr):
                return False

    return True


def apply_pass(body: str, params_decl: str = "") -> tuple[str, str]:
    """Run PPC ABI artifact cleanup followed by pointer cast and mem_at rewrites."""
    cleaned_body, cleaned_params = cleanup_ppc_abi_artifacts(body, params_decl)
    rewritten_body = rewrite_pointer_casts_and_mem_at(cleaned_body)
    return rewritten_body, cleaned_params
