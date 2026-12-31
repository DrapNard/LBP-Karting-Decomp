"""Deterministic passes for lowering Ghidra intrinsics, declaring locals/stacks,
and rewriting unambiguous IEEE-754 hex float literals into standard C++20.
"""

from __future__ import annotations

import math
import re
import struct

__all__ = [
    "rewrite_all_ghidra_intrinsics",
    "declare_missing_locals_and_stacks",
    "rewrite_ieee754_hex_floats",
    "apply_pass",
]

_MAX_INTRINSIC_ITERS = 64

_UINT_TYPE_BY_BYTES: dict[int, str] = {
    1: "std::uint8_t",
    2: "std::uint16_t",
    3: "std::uint32_t",
    4: "std::uint32_t",
    5: "std::uint64_t",
    6: "std::uint64_t",
    7: "std::uint64_t",
    8: "std::uint64_t",
    16: "__uint128_t",
}

_SINT_TYPE_BY_BYTES: dict[int, str] = {
    1: "std::int8_t",
    2: "std::int16_t",
    3: "std::int32_t",
    4: "std::int32_t",
    5: "std::int64_t",
    6: "std::int64_t",
    7: "std::int64_t",
    8: "std::int64_t",
    16: "__int128",
}

_CPP_KEYWORDS = frozenset(
    {
        "alignas",
        "alignof",
        "and",
        "and_eq",
        "asm",
        "auto",
        "bitand",
        "bitor",
        "break",
        "case",
        "catch",
        "co_await",
        "co_return",
        "co_yield",
        "const_cast",
        "continue",
        "decltype",
        "default",
        "delete",
        "do",
        "dynamic_cast",
        "else",
        "enum",
        "explicit",
        "export",
        "false",
        "for",
        "friend",
        "goto",
        "if",
        "inline",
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
        "reinterpret_cast",
        "requires",
        "return",
        "sizeof",
        "static_assert",
        "static_cast",
        "switch",
        "template",
        "this",
        "throw",
        "true",
        "try",
        "typedef",
        "typeid",
        "typename",
        "using",
        "virtual",
        "while",
        "xor",
        "xor_eq",
    }
)


def _mask_non_code(text: str) -> str:
    """Return a string of identical length with comments and string/char literals
    replaced by spaces (preserving newlines).
    """
    out = list(text)
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if text[i] != "\n":
                    out[i] = " "
                i += 1
        elif c in ('"', "'"):
            quote = c
            out[i] = " "
            i += 1
            while i < n:
                ch = text[i]
                if ch != "\n":
                    out[i] = " "
                if ch == "\\":
                    i += 1
                    if i < n and text[i] != "\n":
                        out[i] = " "
                    i += 1
                    continue
                i += 1
                if ch == quote:
                    break
        else:
            i += 1
    return "".join(out)


def _find_matching_paren(masked: str, open_idx: int) -> tuple[int, list[int]]:
    """Find matching ')' for '(' at open_idx in masked code, returning (close_idx, top_commas)."""
    depth = 0
    commas: list[int] = []
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == "," and depth == 1:
            commas.append(i)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i, commas
    return -1, []


def _parse_two_byte_sizes(digits: str) -> tuple[int, int] | None:
    """Parse Ghidra size suffix digits like '11', '13', '22', '48', '816', '168', '412'."""
    if len(digits) == 2:
        a, b = int(digits[0]), int(digits[1])
        return (a, b) if a > 0 and b > 0 else None
    if len(digits) == 3:
        if digits[1:] in ("10", "12", "16"):
            a, b = int(digits[0]), int(digits[1:])
            return (a, b) if a > 0 else None
        if digits[:2] in ("10", "12", "16"):
            a, b = int(digits[:2]), int(digits[2])
            return (a, b) if b > 0 else None
    if len(digits) == 4:
        a, b = int(digits[:2]), int(digits[2:])
        return (a, b) if a > 0 and b > 0 else None
    return None


def _uint_type(byte_size: int) -> str:
    if byte_size in _UINT_TYPE_BY_BYTES:
        return _UINT_TYPE_BY_BYTES[byte_size]
    if byte_size <= 4:
        return "std::uint32_t"
    if byte_size <= 8:
        return "std::uint64_t"
    return "__uint128_t"


def _sint_type(byte_size: int) -> str:
    if byte_size in _SINT_TYPE_BY_BYTES:
        return _SINT_TYPE_BY_BYTES[byte_size]
    if byte_size <= 4:
        return "std::int32_t"
    if byte_size <= 8:
        return "std::int64_t"
    return "__int128"


def _hex_mask(num_bits: int, for_u64: bool) -> str:
    val = (1 << num_bits) - 1
    suffix = "ULL" if for_u64 or num_bits > 32 else "U"
    return f"0x{val:x}{suffix}"


def _lower_concat(digits: str, args: list[str]) -> str | None:
    if len(args) != 2:
        return None
    sizes = _parse_two_byte_sizes(digits)
    if sizes is None:
        return None
    hi_bytes, lo_bytes = sizes
    total_bytes = hi_bytes + lo_bytes
    out_t = _uint_type(total_bytes)
    shift = lo_bytes * 8
    is_u64 = total_bytes > 4
    hi_expr = f"static_cast<{out_t}>({args[0]})"
    lo_expr = f"static_cast<{out_t}>({args[1]})"
    if hi_bytes < 8 and total_bytes <= 8:
        hi_expr = f"({hi_expr} & {_hex_mask(hi_bytes * 8, is_u64)})"
    if lo_bytes < 8 and total_bytes <= 8:
        lo_expr = f"({lo_expr} & {_hex_mask(lo_bytes * 8, is_u64)})"
    return f"static_cast<{out_t}>(({hi_expr} << {shift}) | {lo_expr})"


def _lower_sub(digits: str, args: list[str]) -> str | None:
    if len(args) != 2:
        return None
    sizes = _parse_two_byte_sizes(digits)
    if sizes is None:
        return None
    in_bytes, out_bytes = sizes
    in_t = _uint_type(in_bytes)
    out_t = _uint_type(out_bytes)
    val_expr, off_str = args[0], args[1]
    try:
        off_val = int(off_str, 0)
    except ValueError:
        off_val = None

    if off_val is not None:
        shift = off_val * 8
        shifted = (
            f"static_cast<{in_t}>({val_expr})"
            if shift == 0
            else f"(static_cast<{in_t}>({val_expr}) >> {shift})"
        )
    else:
        shifted = f"(static_cast<{in_t}>({val_expr}) >> (({off_str}) * 8))"

    if out_bytes in (3, 5, 6, 7):
        mask = _hex_mask(out_bytes * 8, out_bytes > 4)
        return f"static_cast<{out_t}>({shifted} & {mask})"
    return f"static_cast<{out_t}>({shifted})"


def _lower_zext(digits: str, args: list[str]) -> str | None:
    if len(args) != 1:
        return None
    sizes = _parse_two_byte_sizes(digits)
    if sizes is None:
        return None
    in_bytes, out_bytes = sizes
    in_t = _uint_type(in_bytes)
    out_t = _uint_type(out_bytes)
    if in_t == out_t:
        return f"static_cast<{out_t}>({args[0]})"
    return f"static_cast<{out_t}>(static_cast<{in_t}>({args[0]}))"


def _lower_sext(digits: str, args: list[str]) -> str | None:
    if len(args) != 1:
        return None
    sizes = _parse_two_byte_sizes(digits)
    if sizes is None:
        return None
    in_bytes, out_bytes = sizes
    in_t = _sint_type(in_bytes)
    out_t = _sint_type(out_bytes)
    if in_t == out_t:
        return f"static_cast<{out_t}>({args[0]})"
    return f"static_cast<{out_t}>(static_cast<{in_t}>({args[0]}))"


def _lower_carry(byte_size: int, args: list[str]) -> str | None:
    if len(args) != 2 or byte_size not in (1, 2, 4, 8):
        return None
    ut = _uint_type(byte_size)
    max_hex = _hex_mask(byte_size * 8, byte_size == 8)
    return (
        f"static_cast<std::uint32_t>("
        f"static_cast<{ut}>({args[0]}) > ({max_hex} - static_cast<{ut}>({args[1]})))"
    )


def _lower_borrow(byte_size: int, args: list[str]) -> str | None:
    if len(args) != 2 or byte_size not in (1, 2, 4, 8):
        return None
    ut = _uint_type(byte_size)
    return (
        f"static_cast<std::uint32_t>("
        f"static_cast<{ut}>({args[0]}) < static_cast<{ut}>({args[1]}))"
    )


def _lower_scarry(byte_size: int, args: list[str]) -> str | None:
    if len(args) != 2 or byte_size not in (1, 2, 4, 8):
        return None
    ut = _uint_type(byte_size)
    shift = byte_size * 8 - 1
    return (
        f"([&]() -> std::uint32_t {{ "
        f"const {ut} _a = static_cast<{ut}>({args[0]}); "
        f"const {ut} _b = static_cast<{ut}>({args[1]}); "
        f"const {ut} _s = static_cast<{ut}>(_a + _b); "
        f"return static_cast<std::uint32_t>(((_a ^ _s) & (_b ^ _s)) >> {shift}); "
        f"}}())"
    )


def _lower_sborrow(byte_size: int, args: list[str]) -> str | None:
    if len(args) != 2 or byte_size not in (1, 2, 4, 8):
        return None
    ut = _uint_type(byte_size)
    shift = byte_size * 8 - 1
    return (
        f"([&]() -> std::uint32_t {{ "
        f"const {ut} _a = static_cast<{ut}>({args[0]}); "
        f"const {ut} _b = static_cast<{ut}>({args[1]}); "
        f"const {ut} _d = static_cast<{ut}>(_a - _b); "
        f"return static_cast<std::uint32_t>(((_a ^ _b) & (_a ^ _d)) >> {shift}); "
        f"}}())"
    )


def _lower_intrinsic_call(name: str, args: list[str]) -> str | None:
    if name.startswith("CONCAT"):
        return _lower_concat(name[6:], args)
    if name.startswith("SUB"):
        return _lower_sub(name[3:], args)
    if name.startswith("ZEXT"):
        return _lower_zext(name[4:], args)
    if name.startswith("SEXT"):
        return _lower_sext(name[4:], args)
    if name.startswith("CARRY"):
        return _lower_carry(int(name[5:]), args)
    if name.startswith("BORROW"):
        return _lower_borrow(int(name[6:]), args)
    if name.startswith("SCARRY"):
        return _lower_scarry(int(name[6:]), args)
    if name.startswith("SBORROW"):
        return _lower_sborrow(int(name[7:]), args)
    if name == "LZCOUNT" and len(args) == 1:
        return f"static_cast<std::uint32_t>(std::countl_zero(static_cast<std::uint32_t>({args[0]})))"
    if name == "POPCOUNT" and len(args) == 1:
        return f"static_cast<std::uint32_t>(std::popcount(static_cast<std::uint32_t>({args[0]})))"
    if name == "ROTL32" and len(args) == 2:
        return f"std::rotl(static_cast<std::uint32_t>({args[0]}), static_cast<int>({args[1]}))"
    if name == "ROTL64" and len(args) == 2:
        return f"std::rotl(static_cast<std::uint64_t>({args[0]}), static_cast<int>({args[1]}))"
    if name == "MULHW" and len(args) == 2:
        return (
            f"static_cast<std::int32_t>("
            f"(static_cast<std::int64_t>(static_cast<std::int32_t>({args[0]})) * "
            f"static_cast<std::int64_t>(static_cast<std::int32_t>({args[1]}))) >> 32)"
        )
    if name == "MULHWU" and len(args) == 2:
        return (
            f"static_cast<std::uint32_t>("
            f"(static_cast<std::uint64_t>(static_cast<std::uint32_t>({args[0]})) * "
            f"static_cast<std::uint64_t>(static_cast<std::uint32_t>({args[1]}))) >> 32)"
        )
    return None


_INTRINSIC_RE = re.compile(
    r"\b("
    r"CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|"
    r"CARRY[1248]|BORROW[1248]|SCARRY[1248]|SBORROW[1248]|"
    r"LZCOUNT|POPCOUNT|ROTL(?:32|64)|MULHWU?"
    r")\s*\("
)


def rewrite_all_ghidra_intrinsics(body: str) -> str:
    """Deterministically rewrite Ghidra intrinsic calls into pure C++20 expressions."""
    current = body
    for _ in range(_MAX_INTRINSIC_ITERS):
        masked = _mask_non_code(current)
        changed = False
        pos = 0
        pieces: list[str] = []
        while True:
            match = _INTRINSIC_RE.search(masked, pos)
            if not match:
                pieces.append(current[pos:])
                break
            open_idx = match.end() - 1
            close_idx, commas = _find_matching_paren(masked, open_idx)
            if close_idx == -1:
                pieces.append(current[pos : match.end()])
                pos = match.end()
                continue
            bounds = [open_idx, *commas, close_idx]
            args = [
                current[bounds[k] + 1 : bounds[k + 1]].strip()
                for k in range(len(bounds) - 1)
            ]
            replacement = _lower_intrinsic_call(match.group(1), args)
            if replacement is None:
                pieces.append(current[pos : match.end()])
                pos = match.end()
                continue
            pieces.append(current[pos : match.start()])
            pieces.append(replacement)
            pos = close_idx + 1
            changed = True
        current = "".join(pieces)
        if not changed:
            break
    return current


_UNDECL_VAR_RE = re.compile(
    r"\b((?:local|auStack|acStack|aiStack|afStack)_[0-9A-Za-z_]+)\b"
)

_DECL_PREFIX_RE = re.compile(
    r"(?:^|[;{}()\n,])\s*"
    r"(?:(?:const|volatile|static|unsigned|signed|long|short)\s+)*"
    r"(?:(?:std|lbpk)::\w+|[A-Za-z_]\w*)(?:<[^;{}()\n]+>)?"
    r"(?:\s*[*&]+\s*|\s+)"
    r"\b((?:local|auStack|acStack|aiStack|afStack)_[0-9A-Za-z_]+)\b"
)


def _find_declared_vars(masked_body: str, params_decl: str) -> set[str]:
    declared: set[str] = set()
    if params_decl:
        for m in _UNDECL_VAR_RE.finditer(params_decl):
            declared.add(m.group(1))
    for m in _DECL_PREFIX_RE.finditer(masked_body):
        prefix = masked_body[m.start() : m.start(1)].strip().lstrip(";{}(),\n ")
        first_tok = re.split(r"[\s*&<]+", prefix, maxsplit=1)[0]
        if first_tok in _CPP_KEYWORDS:
            continue
        declared.add(m.group(1))
    return declared


def _infer_array_size(var_name: str, masked_body: str) -> int:
    escaped = re.escape(var_name)
    max_idx = -1
    for m in re.finditer(rf"\b{escaped}\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", masked_body):
        idx = int(m.group(1), 0)
        if idx > max_idx:
            max_idx = idx
    for m in re.finditer(rf"\b{escaped}\s*\+\s*(0x[0-9a-fA-F]+|\d+)\b", masked_body):
        idx = int(m.group(1), 0)
        if idx > max_idx:
            max_idx = idx
    if max_idx >= 0:
        return max(max_idx + 1, 16)
    return 64


def _infer_var_type(var_name: str, masked_body: str) -> str:
    if var_name.startswith("auStack_"):
        return f"std::array<std::uint8_t, {_infer_array_size(var_name, masked_body)}>"
    if var_name.startswith("acStack_"):
        return f"std::array<char, {_infer_array_size(var_name, masked_body)}>"
    if var_name.startswith("aiStack_"):
        return f"std::array<std::int32_t, {_infer_array_size(var_name, masked_body)}>"
    if var_name.startswith("afStack_"):
        return f"std::array<float, {_infer_array_size(var_name, masked_body)}>"

    escaped = re.escape(var_name)
    # Check pointer usage
    if re.search(rf"(?<!\w)\*\s*{escaped}\b|\b{escaped}\s*->|\b{escaped}\s*(?:=|==|!=)\s*nullptr\b", masked_body):
        if re.search(rf"\b{escaped}\s*=\s*\(\s*float\s*\*\s*\)", masked_body):
            return "float*"
        if re.search(rf"\b{escaped}\s*=\s*\(\s*char\s*\*\s*\)", masked_body):
            return "char*"
        if re.search(rf"\b{escaped}\s*=\s*\(\s*(?:std::int32_t|int)\s*\*\s*\)", masked_body):
            return "std::int32_t*"
        return "std::uint8_t*"

    # Check array indexing on local_* when not used as scalar assignment
    if re.search(rf"\b{escaped}\s*\[", masked_body) and not re.search(
        rf"\b{escaped}\s*=\s*[^=]", masked_body
    ):
        return f"std::array<std::uint8_t, {_infer_array_size(var_name, masked_body)}>"

    # Check double usage
    if re.search(
        rf"\b{escaped}\s*=\s*(?:\(\s*double\s*\)|static_cast<\s*double\s*>|-?\d+\.\d+(?:[eE][+-]?\d+)?(?![fF\w]))",
        masked_body,
    ):
        return "double"

    # Check float usage
    if re.search(
        rf"\b{escaped}\s*=\s*(?:\(\s*float\s*\)|static_cast<\s*float\s*>|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?[fF]\b)",
        masked_body,
    ):
        return "float"

    # Check 64-bit integer usage
    if re.search(
        rf"\b{escaped}\s*(?:>>|<<)\s*(?:3[2-9]|[4-6]\d|0x[23][0-9a-fA-F])\b|"
        rf"\b{escaped}\s*=\s*(?:\(\s*(?:std::uint64_t|uint64_t|lbpk::u64)\s*\)|static_cast<\s*std::uint64_t\s*>|0x[0-9a-fA-F]{{9,16}}\b)",
        masked_body,
    ):
        return "std::uint64_t"

    # Check signed 32-bit usage
    if re.search(
        rf"\b{escaped}\s*(?:<\s*0\b|<=\s*-1\b|=\s*-\d+\b)",
        masked_body,
    ):
        return "std::int32_t"

    return "std::uint32_t"


def declare_missing_locals_and_stacks(body: str, params_decl: str = "") -> str:
    """Detect undeclared local_* and *Stack_* variables in body and prepend
    zero-initialized C++20 declarations at the top of body.
    """
    masked = _mask_non_code(body)
    declared = _find_declared_vars(masked, params_decl)

    seen_order: list[str] = []
    seen_set: set[str] = set()
    for m in _UNDECL_VAR_RE.finditer(masked):
        name = m.group(1)
        if name not in declared and name not in seen_set:
            seen_set.add(name)
            seen_order.append(name)

    if not seen_order:
        return body

    # Determine indentation from body lines
    indent = "    "
    for line in body.splitlines():
        stripped = line.lstrip()
        if stripped and not stripped.startswith("{") and not stripped.startswith("}"):
            indent = line[: len(line) - len(stripped)]
            break

    decls = [f"{indent}{_infer_var_type(name, masked)} {name}{{}};" for name in seen_order]
    decl_block = "\n".join(decls) + "\n"

    stripped_body = body.lstrip()
    if stripped_body.startswith("{"):
        brace_idx = body.find("{")
        newline_idx = body.find("\n", brace_idx)
        if newline_idx != -1:
            return body[: newline_idx + 1] + decl_block + body[newline_idx + 1 :]
        return body[: brace_idx + 1] + "\n" + decl_block + body[brace_idx + 1 :]

    return decl_block + body


def _hex8_to_cpp_float(hex8: str) -> str | None:
    try:
        val = struct.unpack(">f", bytes.fromhex(hex8))[0]
    except ValueError:
        return None
    if math.isnan(val) or math.isinf(val):
        return None
    formatted = f"{val:.9g}"
    if "." not in formatted and "e" not in formatted and "E" not in formatted:
        formatted += ".0"
    return f"{formatted}f"


_FLOAT_CAST_HEX_RE = re.compile(
    r"(?:\(\s*float\s*\)|static_cast<\s*float\s*>\s*\()\s*0x([0-9a-fA-F]{8})\b(\s*\))?"
)

_FLOAT_VAR_DECL_RE = re.compile(r"\bfloat\s+([A-Za-z_]\w*)\b")

_FLOAT_LHS_OR_OP_HEX_RE = re.compile(
    r"(?P<lhs>"
    r"\*\s*\(\s*float\s*\*\s*\)\s*(?:\([^)]+\)|[A-Za-z_]\w*)|"
    r"\b(?:f_\d+|afStack_[0-9A-Za-z_]+(?:\s*\[[^\]]+\])?)\b|"
    r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?[fF]\b"
    r")\s*(?P<op>=|==|!=|<=|>=|<|>|\+|-|\*|/)\s*0x(?P<hex>[0-9a-fA-F]{8})(?![0-9a-fA-FuUlL])"
)

_HEX_OP_FLOAT_RHS_RE = re.compile(
    r"(?<![&\^|<>~])\b0x(?P<hex>[0-9a-fA-F]{8})(?![0-9a-fA-FuUlL])\s*"
    r"(?P<op>==|!=|<=|>=|<|>|\+|-|\*|/)\s*"
    r"(?P<rhs>"
    r"\*\s*\(\s*float\s*\*\s*\)\s*(?:\([^)]+\)|[A-Za-z_]\w*)|"
    r"\b(?:f_\d+|afStack_[0-9A-Za-z_]+(?:\s*\[[^\]]+\])?)\b|"
    r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?[fF]\b"
    r")"
)


def rewrite_ieee754_hex_floats(body: str) -> str:
    """Convert unambiguous 32-bit IEEE-754 hex literals in float contexts to C++ float literals."""
    masked = _mask_non_code(body)

    # Collect explicitly declared float variable names to recognize them as float contexts
    float_vars = {m.group(1) for m in _FLOAT_VAR_DECL_RE.finditer(masked)}
    float_var_alt = "|".join(re.escape(v) for v in sorted(float_vars))

    lhs_pattern = _FLOAT_LHS_OR_OP_HEX_RE
    rhs_pattern = _HEX_OP_FLOAT_RHS_RE
    if float_var_alt:
        lhs_pattern = re.compile(
            lhs_pattern.pattern.replace(
                r"\b(?:f_\d+", rf"\b(?:{float_var_alt}|f_\d+"
            )
        )
        rhs_pattern = re.compile(
            rhs_pattern.pattern.replace(
                r"\b(?:f_\d+", rf"\b(?:{float_var_alt}|f_\d+"
            )
        )

    replacements: list[tuple[int, int, str]] = []

    # 1. Explicit (float)0x... or static_cast<float>(0x...)
    for m in _FLOAT_CAST_HEX_RE.finditer(masked):
        is_static = m.group(0).startswith("static_cast")
        if is_static and not m.group(2):
            continue
        if not is_static and m.group(2):
            end_idx = m.end() - len(m.group(2))
        else:
            end_idx = m.end()
        lit = _hex8_to_cpp_float(m.group(1))
        if lit is not None:
            replacements.append((m.start(), end_idx, lit))

    # 2. float_expr <op> 0x...
    for m in lhs_pattern.finditer(masked):
        hex_start = m.start("hex") - 2
        hex_end = m.end("hex")
        # Ensure not followed by bitwise operator
        tail = masked[hex_end:].lstrip()
        if tail and tail[0] in ("&", "|", "^") and not tail.startswith(("&&", "||")):
            continue
        lit = _hex8_to_cpp_float(m.group("hex"))
        if lit is not None:
            replacements.append((hex_start, hex_end, lit))

    # 3. 0x... <op> float_expr
    for m in rhs_pattern.finditer(masked):
        hex_start = m.start("hex") - 2
        hex_end = m.end("hex")
        head = masked[:hex_start].rstrip()
        if head and head[-1] in ("&", "|", "^", "~", "<", ">") and not head.endswith(("&&", "||")):
            continue
        lit = _hex8_to_cpp_float(m.group("hex"))
        if lit is not None:
            replacements.append((hex_start, hex_end, lit))

    if not replacements:
        return body

    # Sort and deduplicate non-overlapping replacements
    replacements.sort(key=lambda r: (r[0], r[1]))
    out: list[str] = []
    cursor = 0
    for start, end, repl in replacements:
        if start < cursor:
            continue
        out.append(body[cursor:start])
        out.append(repl)
        cursor = end
    out.append(body[cursor:])
    return "".join(out)


def apply_pass(body: str, params_decl: str = "") -> str:
    """Apply all deterministic intrinsics, IEEE-754 float, and local/stack passes."""
    result = rewrite_all_ghidra_intrinsics(body)
    result = rewrite_ieee754_hex_floats(result)
    result = declare_missing_locals_and_stacks(result, params_decl=params_decl)
    return result
