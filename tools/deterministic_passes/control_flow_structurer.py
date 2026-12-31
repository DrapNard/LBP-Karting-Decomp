"""Deterministic control-flow structuring and boolean simplification passes for Ghidra C++20 output."""

from __future__ import annotations

import re

_LABEL_DEF_RE = re.compile(r"(?<![A-Za-z0-9_:])(LAB_[A-Za-z0-9_]+)\s*:(?!:)")
_GOTO_RE = re.compile(r"\bgoto\s+(LAB_[A-Za-z0-9_]+)\s*;")
_IF_RE = re.compile(r"\bif\s*\(")
_CASE_OR_DEFAULT_RE = re.compile(r"(?<![A-Za-z0-9_])(?:case\b[^:]*:|default\s*:)")
_LOOP_CTRL_RE = re.compile(r"\b(?:break|continue)\s*;")
_BOOL_OP_RE = re.compile(r"==|!=|<=|>=|&&|\|\||(?<![<>!=])<(?![<=])|(?<![<>!=])>(?![>=])")

_MAX_FIXPOINT_ITERS = 32


def _build_masked_text(text: str) -> str:
    """Return a same-length copy of *text* with strings, chars, comments, and # directives masked to spaces."""
    n = len(text)
    out = list(text)
    i = 0
    while i < n:
        ch = text[i]
        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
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
            continue
        # String or char literal
        if ch in ('"', "'"):
            quote = ch
            out[i] = " "
            i += 1
            while i < n:
                c = text[i]
                if c != "\n":
                    out[i] = " "
                if c == "\\":
                    i += 1
                    if i < n and text[i] != "\n":
                        out[i] = " "
                    i += 1
                    continue
                i += 1
                if c == quote:
                    break
            continue
        # Preprocessor directive at start of line
        if ch == "#":
            line_start = text.rfind("\n", 0, i) + 1
            if text[line_start:i].strip() == "":
                while i < n and text[i] != "\n":
                    if text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
                        out[i] = " "
                        i += 2
                        continue
                    out[i] = " "
                    i += 1
                continue
        i += 1
    return "".join(out)


def _find_matching_delim(masked: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching *close_ch* for *open_ch* at *open_idx*, or -1."""
    depth = 0
    n = len(masked)
    for i in range(open_idx, n):
        c = masked[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _skip_ws(masked: str, idx: int) -> int:
    n = len(masked)
    while idx < n and masked[idx].isspace():
        idx += 1
    return idx


def _prev_non_ws_char(masked: str, idx: int) -> str:
    i = idx - 1
    while i >= 0 and masked[i].isspace():
        i -= 1
    return masked[i] if i >= 0 else ""


def _is_stmt_start(masked: str, idx: int) -> bool:
    """Return True if *idx* begins a standalone statement (not preceded by else, ), do, etc.)."""
    prev = _prev_non_ws_char(masked, idx)
    return prev in ("", ";", "{", "}", ":")


def _line_indent(text: str, idx: int) -> str:
    line_start = text.rfind("\n", 0, idx) + 1
    i = line_start
    while i < len(text) and text[i] in (" ", "\t"):
        i += 1
    return text[line_start:i]


def _reindent_block(block: str, target_indent: str) -> str:
    """Reindent *block* lines so non-empty lines have at least *target_indent*."""
    lines = block.splitlines()
    # Strip leading/trailing blank lines
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return ""
    non_empty = [ln for ln in lines if ln.strip()]
    min_indent = min(len(ln) - len(ln.lstrip(" \t")) for ln in non_empty)
    result = []
    for ln in lines:
        if not ln.strip():
            result.append("")
        else:
            result.append(target_indent + ln[min_indent:])
    return "\n".join(result)


def _collect_labels_and_gotos(
    masked: str,
) -> tuple[dict[str, list[tuple[int, int, bool]]], dict[str, list[tuple[int, int]]]]:
    """Collect label definitions (start, end, has_semi) and goto statements (start, end)."""
    labels: dict[str, list[tuple[int, int, bool]]] = {}
    for m in _LABEL_DEF_RE.finditer(masked):
        name = m.group(1)
        end = m.end()
        after = _skip_ws(masked, end)
        has_semi = after < len(masked) and masked[after] == ";"
        if has_semi:
            end = after + 1
        labels.setdefault(name, []).append((m.start(), end, has_semi))

    gotos: dict[str, list[tuple[int, int]]] = {}
    for m in _GOTO_RE.finditer(masked):
        gotos.setdefault(m.group(1), []).append((m.start(), m.end()))

    return labels, gotos


def _check_block_safety(
    masked: str,
    start: int,
    end: int,
    labels: dict[str, list[tuple[int, int, bool]]],
    gotos: dict[str, list[tuple[int, int]]],
    *,
    reject_top_loop_ctrl: bool = False,
) -> bool:
    """Return True if [start, end) is at a single brace scope and safe to wrap in a new block."""
    if start > end:
        return False
    depth = 0
    top_level_chars: list[str] = []
    for i in range(start, end):
        c = masked[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth < 0:
                return False
        elif depth == 0:
            top_level_chars.append(c)

    if depth != 0:
        return False

    top_level = "".join(top_level_chars)
    if _CASE_OR_DEFAULT_RE.search(top_level):
        return False
    if reject_top_loop_ctrl and _LOOP_CTRL_RE.search(top_level):
        return False

    # Any label defined inside [start, end) must not be jumped to from outside [start, end)
    for name, defs in labels.items():
        for d_start, d_end, _ in defs:
            if start <= d_start and d_end <= end:
                for g_start, g_end in gotos.get(name, ()):
                    if not (start <= g_start and g_end <= end):
                        return False

    return True


def _parse_if_goto(masked: str, if_start: int) -> tuple[int, int, str, int, int] | None:
    """If *if_start* begins `if (cond) goto LAB;` or `if (cond) { goto LAB; }` (with no else),
    return (cond_start, cond_end, label, stmt_end, goto_start).
    """
    open_paren = masked.find("(", if_start)
    if open_paren == -1:
        return None
    close_paren = _find_matching_delim(masked, open_paren, "(", ")")
    if close_paren == -1:
        return None

    after_paren = _skip_ws(masked, close_paren + 1)
    if after_paren >= len(masked):
        return None

    if masked[after_paren] == "{":
        close_brace = _find_matching_delim(masked, after_paren, "{", "}")
        if close_brace == -1:
            return None
        inner = _skip_ws(masked, after_paren + 1)
        m = _GOTO_RE.match(masked, inner)
        if not m or _skip_ws(masked, m.end()) != close_brace:
            return None
        stmt_end = close_brace + 1
        label = m.group(1)
        goto_start = m.start()
    else:
        m = _GOTO_RE.match(masked, after_paren)
        if not m:
            return None
        stmt_end = m.end()
        label = m.group(1)
        goto_start = m.start()

    # Reject if followed by `else`
    after_stmt = _skip_ws(masked, stmt_end)
    if re.match(r"else\b", masked[after_stmt:]):
        return None

    return (open_paren + 1, close_paren, label, stmt_end, goto_start)


def _format_label_replacement(
    text: str,
    prefix_end: int,
    lbl_start: int,
    lbl_end: int,
    replacement: str,
) -> tuple[int, int, str]:
    """Compute (replace_start, replace_end, new_text) preserving clean line endings."""
    # Consume horizontal whitespace before label if label is at start of its line
    line_start = text.rfind("\n", prefix_end, lbl_start)
    replace_end = lbl_end
    after_lbl = text[lbl_end:]
    # If nothing else on the label's line, consume trailing spaces and newline
    m_eol = re.match(r"[ \t]*\n", after_lbl)
    if m_eol and (line_start != -1 or lbl_start == prefix_end):
        replace_end = lbl_end + m_eol.end()
        if not replacement.endswith("\n"):
            replacement += "\n"
    elif not m_eol:
        # Label followed by code on the same line: ensure newline + indent after replacement
        m_hs = re.match(r"[ \t]+", after_lbl)
        if m_hs:
            replace_end = lbl_end + m_hs.end()
        indent = _line_indent(text, prefix_end)
        if not replacement.endswith("\n"):
            replacement += "\n" + indent
    return prefix_end, replace_end, replacement


def _try_forward_skip(
    text: str,
    masked: str,
    labels: dict[str, list[tuple[int, int, bool]]],
    gotos: dict[str, list[tuple[int, int]]],
) -> str | None:
    """Pattern (a): `if (cond) goto LAB_x; <block> LAB_x:` -> `if (!(cond)) { <block> }`."""
    for m in _IF_RE.finditer(masked):
        if_start = m.start()
        if not _is_stmt_start(masked, if_start):
            continue
        parsed = _parse_if_goto(masked, if_start)
        if parsed is None:
            continue
        cond_start, cond_end, label, stmt_end, _ = parsed

        defs = labels.get(label, [])
        refs = gotos.get(label, [])
        if len(defs) != 1 or len(refs) != 1:
            continue
        lbl_start, lbl_end, _ = defs[0]
        if lbl_start < stmt_end:
            continue

        if not _check_block_safety(masked, stmt_end, lbl_start, labels, gotos):
            continue

        indent = _line_indent(text, if_start)
        cond = text[cond_start:cond_end].strip()
        raw_block = text[stmt_end:lbl_start]
        reindented = _reindent_block(raw_block, indent + "    ")
        if reindented:
            new_code = f"if (!({cond})) {{\n{reindented}\n{indent}}}"
        else:
            new_code = f"if (!({cond})) {{}}"

        _, rep_end, rep_text = _format_label_replacement(
            text, if_start, lbl_start, lbl_end, new_code
        )
        return text[:if_start] + rep_text + text[rep_end:]
    return None


def _try_back_edge_loop(
    text: str,
    masked: str,
    labels: dict[str, list[tuple[int, int, bool]]],
    gotos: dict[str, list[tuple[int, int]]],
) -> str | None:
    """Pattern (b): `LAB_x: <block> if (cond) goto LAB_x;` -> `do { <block> } while (cond);`."""
    for m in _IF_RE.finditer(masked):
        if_start = m.start()
        if not _is_stmt_start(masked, if_start):
            continue
        parsed = _parse_if_goto(masked, if_start)
        if parsed is None:
            continue
        cond_start, cond_end, label, stmt_end, _ = parsed

        defs = labels.get(label, [])
        refs = gotos.get(label, [])
        if len(defs) != 1 or len(refs) != 1:
            continue
        lbl_start, lbl_end, _ = defs[0]
        if lbl_end > if_start:
            continue

        if not _check_block_safety(
            masked, lbl_end, if_start, labels, gotos, reject_top_loop_ctrl=True
        ):
            continue

        # Replace from start of label's line if label is alone on its line, so indentation aligns cleanly
        line_start = text.rfind("\n", 0, lbl_start) + 1
        replace_start = line_start if text[line_start:lbl_start].strip() == "" else lbl_start
        indent = _line_indent(text, if_start)
        cond = text[cond_start:cond_end].strip()
        raw_block = text[lbl_end:if_start]
        reindented = _reindent_block(raw_block, indent + "    ")
        prefix = indent if replace_start == line_start else ""
        if reindented:
            new_code = f"{prefix}do {{\n{reindented}\n{indent}}} while ({cond});"
        else:
            new_code = f"{prefix}do {{}} while ({cond});"

        return text[:replace_start] + new_code + text[stmt_end:]
    return None


def _try_early_exit_else(
    text: str,
    masked: str,
    labels: dict[str, list[tuple[int, int, bool]]],
    gotos: dict[str, list[tuple[int, int]]],
) -> str | None:
    """Pattern (c): `if (cond) { <then> goto LAB_end; } <else> LAB_end:` -> `if (cond) { <then> } else { <else> }`."""
    for m in _IF_RE.finditer(masked):
        if_start = m.start()
        if not _is_stmt_start(masked, if_start):
            continue
        open_paren = masked.find("(", if_start)
        if open_paren == -1:
            continue
        close_paren = _find_matching_delim(masked, open_paren, "(", ")")
        if close_paren == -1:
            continue
        open_brace = _skip_ws(masked, close_paren + 1)
        if open_brace >= len(masked) or masked[open_brace] != "{":
            continue
        close_brace = _find_matching_delim(masked, open_brace, "{", "}")
        if close_brace == -1:
            continue

        # Must not already have an `else`
        after_if = _skip_ws(masked, close_brace + 1)
        if re.match(r"else\b", masked[after_if:]):
            continue

        # Find a `goto LAB_end;` that is the final statement inside `{ ... }`
        gotos_in_then = list(_GOTO_RE.finditer(masked, open_brace + 1, close_brace))
        if not gotos_in_then:
            continue
        last_goto = gotos_in_then[-1]
        if not _is_stmt_start(masked, last_goto.start()):
            continue
        if _skip_ws(masked, last_goto.end()) != close_brace:
            continue

        label = last_goto.group(1)
        defs = labels.get(label, [])
        refs = gotos.get(label, [])
        if len(defs) != 1 or len(refs) != 1:
            continue
        lbl_start, lbl_end, _ = defs[0]
        if lbl_start < close_brace + 1:
            continue

        if not _check_block_safety(masked, close_brace + 1, lbl_start, labels, gotos):
            continue

        indent = _line_indent(text, if_start)
        cond = text[open_paren + 1 : close_paren].strip()
        # Remove the trailing `goto LAB_end;` from then-body
        then_raw = text[open_brace + 1 : last_goto.start()]
        then_reindented = _reindent_block(then_raw, indent + "    ")
        else_raw = text[close_brace + 1 : lbl_start]
        else_reindented = _reindent_block(else_raw, indent + "    ")

        if then_reindented:
            then_part = f"if ({cond}) {{\n{then_reindented}\n{indent}}}"
        else:
            then_part = f"if ({cond}) {{}}"

        if else_reindented:
            new_code = f"{then_part} else {{\n{else_reindented}\n{indent}}}"
        else:
            new_code = then_part

        _, rep_end, rep_text = _format_label_replacement(
            text, if_start, lbl_start, lbl_end, new_code
        )
        return text[:if_start] + rep_text + text[rep_end:]
    return None


def _remove_unreferenced_labels(text: str) -> str:
    """Pattern (d): Remove `LAB_...:;` and `LAB_...:` labels that have no references."""
    masked = _build_masked_text(text)
    labels, _ = _collect_labels_and_gotos(masked)
    removals: list[tuple[int, int]] = []
    for name, defs in labels.items():
        # Verify no references anywhere (including computed goto &&LAB_)
        occ = len(re.findall(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", masked))
        if occ > len(defs):
            continue
        for lbl_start, lbl_end, _ in defs:
            line_start = text.rfind("\n", 0, lbl_start) + 1
            after = text[lbl_end:]
            m_eol = re.match(r"[ \t]*\n", after)
            if text[line_start:lbl_start].strip() == "" and m_eol:
                removals.append((line_start, lbl_end + m_eol.end()))
            elif text[line_start:lbl_start].strip() == "" and lbl_end == len(text):
                removals.append((line_start, lbl_end))
            else:
                m_hs = re.match(r"[ \t]+", after)
                removals.append((lbl_start, lbl_end + (m_hs.end() if m_hs else 0)))

    if not removals:
        return text
    removals.sort(key=lambda r: r[0], reverse=True)
    out = text
    for start, end in removals:
        out = out[:start] + out[end:]
    return out


def structure_control_flow(body: str) -> str:
    """Deterministically eliminate common `goto LAB_*` patterns while preserving C++20 semantics."""
    current = body
    for _ in range(_MAX_FIXPOINT_ITERS):
        masked = _build_masked_text(current)
        labels, gotos = _collect_labels_and_gotos(masked)
        nxt = (
            _try_forward_skip(current, masked, labels, gotos)
            or _try_back_edge_loop(current, masked, labels, gotos)
            or _try_early_exit_else(current, masked, labels, gotos)
        )
        if nxt is None:
            break
        current = nxt
    return _remove_unreferenced_labels(current)


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while len(expr) >= 2 and expr[0] == "(" and expr[-1] == ")":
        masked = _build_masked_text(expr)
        if _find_matching_delim(masked, 0, "(", ")") == len(expr) - 1:
            expr = expr[1:-1].strip()
        else:
            break
    return expr


def _is_bool_expr(expr: str) -> bool:
    inner = _strip_outer_parens(expr)
    if inner in ("true", "false"):
        return True
    if inner.startswith("!"):
        return True
    masked = _build_masked_text(inner)
    # Check top-level (depth 0) for comparison or logical operators
    depth = 0
    top_chars: list[str] = []
    for c in masked:
        if c in ("(", "[", "{"):
            depth += 1
        elif c in (")", "]", "}"):
            depth -= 1
        elif depth == 0:
            top_chars.append(c)
    return bool(_BOOL_OP_RE.search("".join(top_chars)))


def _parse_single_stmt(masked: str, text: str, start: int) -> tuple[str, int] | None:
    """Parse either `{ <single_stmt>; }` or `<single_stmt>;` starting at *start*."""
    idx = _skip_ws(masked, start)
    if idx >= len(masked):
        return None
    if masked[idx] == "{":
        close_brace = _find_matching_delim(masked, idx, "{", "}")
        if close_brace == -1:
            return None
        inner = text[idx + 1 : close_brace].strip()
        inner_masked = masked[idx + 1 : close_brace].strip()
        if not inner_masked.endswith(";") or inner_masked.count(";") != 1:
            return None
        return inner[:-1].strip(), close_brace + 1

    semi = masked.find(";", idx)
    if semi == -1:
        return None
    # Ensure no `{` or `}` before `;`
    if "{" in masked[idx:semi] or "}" in masked[idx:semi]:
        return None
    return text[idx:semi].strip(), semi + 1


_ASSIGN_RE = re.compile(r"^(.+?)\s*=\s*(0|1|true|false)$", re.DOTALL)
_RETURN_RE = re.compile(r"^return\s+(0|1|true|false)$")


def _simplify_if_else_assign_and_return(text: str) -> str:
    """Simplify `if (c) { x = 1; } else { x = 0; }` and `if (a) return 0; return 1;` patterns."""
    current = text
    for _ in range(_MAX_FIXPOINT_ITERS):
        masked = _build_masked_text(current)
        changed = False
        for m in _IF_RE.finditer(masked):
            if_start = m.start()
            if not _is_stmt_start(masked, if_start):
                continue
            open_paren = masked.find("(", if_start)
            close_paren = _find_matching_delim(masked, open_paren, "(", ")")
            if close_paren == -1:
                continue
            cond = current[open_paren + 1 : close_paren].strip()

            then_parsed = _parse_single_stmt(masked, current, close_paren + 1)
            if then_parsed is None:
                continue
            then_stmt, then_end = then_parsed

            after_then = _skip_ws(masked, then_end)
            has_else = bool(re.match(r"else\b", masked[after_then:]))
            if has_else:
                else_kw_end = after_then + 4
                # Do not match `else if`
                if re.match(r"if\b", masked[_skip_ws(masked, else_kw_end):]):
                    continue
                else_parsed = _parse_single_stmt(masked, current, else_kw_end)
                if else_parsed is None:
                    continue
                else_stmt, end_pos = else_parsed
            else:
                else_parsed = _parse_single_stmt(masked, current, after_then)
                if else_parsed is None:
                    continue
                else_stmt, end_pos = else_parsed

            # Case 1: if (c) x = 1; else x = 0;
            if has_else:
                m1 = _ASSIGN_RE.match(then_stmt)
                m2 = _ASSIGN_RE.match(else_stmt)
                if m1 and m2 and m1.group(1).strip() == m2.group(1).strip():
                    lhs = m1.group(1).strip()
                    v1, v2 = m1.group(2), m2.group(2)
                    if {v1, v2} in ({"0", "1"}, {"true", "false"}):
                        rep = f"{lhs} = ({cond}) ? {v1} : {v2};"
                        current = current[:if_start] + rep + current[end_pos:]
                        changed = True
                        break

            # Case 2: if (a) return 0; [else] return 1;
            r1 = _RETURN_RE.match(then_stmt)
            r2 = _RETURN_RE.match(else_stmt)
            if r1 and r2:
                v1, v2 = r1.group(1), r2.group(1)
                if {v1, v2} in ({"0", "1"}, {"true", "false"}):
                    if v1 in ("0", "false"):
                        rep = f"return !({cond}) ? {v2} : {v1};"
                    else:
                        rep = f"return ({cond}) ? {v1} : {v2};"
                    current = current[:if_start] + rep + current[end_pos:]
                    changed = True
                    break
        if not changed:
            break
    return current


def _simplify_redundant_bool_ops(text: str) -> str:
    """Clean up `!!(expr)`, `(bool)(expr != 0)`, and redundant `(bool)` / `!!` inside conditions."""
    current = text
    for _ in range(_MAX_FIXPOINT_ITERS):
        masked = _build_masked_text(current)
        changed = False

        # 1. `if (!!(expr))` / `while (!!(expr))` / `if ((bool)(expr))` / `while ((bool)(expr))`
        for m in re.finditer(r"\b(?:if|while)\s*\(", masked):
            open_p = masked.find("(", m.start())
            close_p = _find_matching_delim(masked, open_p, "(", ")")
            if close_p == -1:
                continue
            cond_raw = current[open_p + 1 : close_p]
            cond_strip = cond_raw.strip()
            for prefix in ("!!(", "(bool)("):
                if cond_strip.startswith(prefix) and cond_strip.endswith(")"):
                    inner_masked = _build_masked_text(cond_strip)
                    p_idx = len(prefix) - 1
                    if _find_matching_delim(inner_masked, p_idx, "(", ")") == len(cond_strip) - 1:
                        inner = cond_strip[len(prefix) : -1].strip()
                        current = current[: open_p + 1] + inner + current[close_p:]
                        changed = True
                        break
            if changed:
                break
        if changed:
            continue

        # 2. Standalone `!!(expr)` where expr is already boolean
        for m in re.finditer(r"!!\s*\(", masked):
            open_p = masked.find("(", m.start())
            close_p = _find_matching_delim(masked, open_p, "(", ")")
            if close_p == -1:
                continue
            inner = current[open_p + 1 : close_p].strip()
            if _is_bool_expr(inner):
                already_wrapped = (
                    _prev_non_ws_char(masked, m.start()) == "("
                    and _skip_ws(masked, close_p + 1) < len(masked)
                    and masked[_skip_ws(masked, close_p + 1)] == ")"
                )
                rep = inner if already_wrapped else f"({inner})"
                current = current[: m.start()] + rep + current[close_p + 1 :]
                changed = True
                break
        if changed:
            continue

        # 3. Standalone `(bool)(expr)` where expr is already boolean (e.g. `(bool)(expr != 0)`)
        for m in re.finditer(r"\(\s*bool\s*\)\s*\(", masked):
            open_p = masked.rfind("(", m.start(), m.end())
            close_p = _find_matching_delim(masked, open_p, "(", ")")
            if close_p == -1:
                continue
            inner = current[open_p + 1 : close_p].strip()
            if _is_bool_expr(inner):
                already_wrapped = (
                    _prev_non_ws_char(masked, m.start()) == "("
                    and _skip_ws(masked, close_p + 1) < len(masked)
                    and masked[_skip_ws(masked, close_p + 1)] == ")"
                )
                rep = inner if already_wrapped else f"({inner})"
                current = current[: m.start()] + rep + current[close_p + 1 :]
                changed = True
                break
        if not changed:
            break

    return current


def simplify_boolean_patterns(body: str) -> str:
    """Simplify boolean if-else assignments, boolean returns, and redundant `!!` / `(bool)` casts."""
    out = _simplify_redundant_bool_ops(body)
    out = _simplify_if_else_assign_and_return(out)
    out = _simplify_redundant_bool_ops(out)
    return out


def apply_pass(body: str) -> str:
    """Run deterministic control-flow structuring followed by boolean pattern simplification."""
    return simplify_boolean_patterns(structure_control_flow(body))
