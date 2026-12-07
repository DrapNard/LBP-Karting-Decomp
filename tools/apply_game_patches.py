#!/usr/bin/env python3
"""Apply and verify LBPK generated-code hooks without touching active outputs.

The `apply` command always copies an input lift to a distinct output directory;
it refuses in-place or nested output paths. `verify` is read-only. The bounded
`test-regenerate` command lifts only hook-bearing PPU ranges for lifter levels
0/1/2 and all fingerprinted raw SPU jobs into a temporary directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "registry/generated_patches.json"
PPU_FUNCTION = re.compile(r"(?m)^\s*void\s+(func_[0-9A-Fa-f]{8})\s*\(\s*ppu_context\s*\*\s*ctx\s*\)\s*\{")
INCLUDE = re.compile(r'(?m)^\s*#\s*include\s+["<]([^">]+)[">]')
LIFTER_LEVEL = re.compile(r"(?m)^\s*#\s*define\s+PPU_LIFTER_OPT_LEVEL\s+(\d+)\s*$")
OPEN_CALL = re.compile(r"ctx->lr\s*=\s*0x00202BB8\s*;\s*func_0109B830\s*\(\s*ctx\s*\)\s*;\s*DRAIN_TRAMPOLINE\s*\(\s*ctx\s*\)\s*;")
FRAME_CALL = re.compile(r"ctx->lr\s*=\s*0x01099370\s*;\s*func_010A3740\s*\(\s*ctx\s*\)\s*;\s*DRAIN_TRAMPOLINE\s*\(\s*ctx\s*\)\s*;")

PCM_BODY = {
    "func_00B50188": "lbpk_pcm::open_media((uint32_t)ctx->lr, (uint32_t)ctx->gpr[3], (uint32_t)ctx->gpr[4], (uint32_t)ctx->gpr[6]);",
    "func_00B4B3A0": "lbpk_pcm::publish((uint32_t)ctx->lr, (uint32_t)ctx->gpr[3], (uint32_t)ctx->gpr[4], (uint32_t)ctx->gpr[5], (uint32_t)ctx->gpr[6], (uint32_t)ctx->gpr[7]);",
    "func_00B7741C": "lbpk_pcm::close_media((uint32_t)ctx->gpr[3]);",
    "func_00B773B4": "lbpk_pcm::close_media((uint32_t)ctx->gpr[3]);",
    "func_00B77320": "lbpk_pcm::close_media((uint32_t)ctx->gpr[3]);",
}
TRACE_BODY = {
    "func_00B50188": "lbpk_wwise_trace::header((uint32_t)ctx->lr, (uint32_t)ctx->gpr[3], (uint32_t)ctx->gpr[4], (uint32_t)ctx->gpr[6]);",
    "func_00B4B3A0": "lbpk_wwise_trace::publish((uint32_t)ctx->lr, (uint32_t)ctx->gpr[3], (uint32_t)ctx->gpr[4], (uint32_t)ctx->gpr[5], (uint32_t)ctx->gpr[6], (uint32_t)ctx->gpr[7], (uint32_t)ctx->gpr[8]);",
}
PCM_UNEXPECTED_COLLECT = """if (lbpk_pcm::unexpected_collect((uint32_t)ctx->gpr[3])) {
        vm_write32(ctx->gpr[4] + 0x330, 2);
        return;
    }"""
PCM_PREPARE_NATIVE = """loc_00B778C8:
        {
            uint32_t source = (uint32_t)ctx->gpr[28];
            uint32_t output = (uint32_t)ctx->gpr[25];
            uint32_t buffer = 0;
            uint32_t frames = 0;
            int native = lbpk_pcm::prepare_native(source, output, buffer, frames);
            if (native < 0) {
                vm_write32(output + 0x330, 2);
                goto loc_00B77B28;
            }
            if (native == 1) {
                vm_write16(source + 0x40, frames);
                vm_write16(source + 0x42, 0);
                ctx->gpr[3] = source;
                ctx->gpr[4] = buffer;
                ctx->gpr[5] = frames;
                ctx->gpr[6] = vm_read32(source + 0x118);
                ctx->gpr[7] = vm_read32(source + 0xC4);
                ctx->gpr[8] = output;
                ctx->lr = 0x00B778E4;
                func_00B4B3A0(ctx);
                DRAIN_TRAMPOLINE(ctx);
                goto loc_00B77B28;
            }
        }
        ctx->gpr[0] = vm_read16(ctx->gpr[25] + 0xC);"""
BASIC_PCM_READ = re.compile(
    r"loc_00B778C8:\s*ctx->gpr\[0\]\s*=\s*vm_read16\(\s*ctx->gpr\[25\]\s*\+\s*0xC\s*\)\s*;")
BINK_DECLARATIONS = """/* LBPK_NATIVE_BINK_V4 */
extern \"C\" void lbpk_bink_capture_path(unsigned, char*, unsigned);
extern \"C\" void lbpk_bink_open(unsigned, const char*);
extern \"C\" void lbpk_bink_close(unsigned);
extern \"C\" int lbpk_bink_frame(unsigned, unsigned, unsigned*);
"""


def fail(message: str) -> "NoReturn":
    raise SystemExit(f"[patch-registry] ERROR: {message}")


def read_registry():
    data = json.loads(REGISTRY.read_text())
    if data.get("schema_version") != 1:
        fail(f"unsupported registry schema {data.get('schema_version')!r}")
    ids = {patch["id"] for patch in data.get("patches", [])}
    for patch in data.get("patches", []):
        missing = set(patch.get("dependencies", [])) - ids
        if missing:
            fail(f"{patch['id']}: unknown dependencies {sorted(missing)}")
    return data


def function_spans(text: str):
    """Return spans keyed by lifted function symbol, independent of body layout."""
    matches = list(PPU_FUNCTION.finditer(text))
    out = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        # A generated function ends at the last closing brace before the next
        # top-level generated function; nested blocks stay within that span.
        close = text.rfind("}", match.end(), end)
        if close < match.end():
            continue
        out[match.group(1)] = (match.start(), match.end(), close + 1)
    return out


def ensure_include(text: str, include: str) -> str:
    if include in {m.group(1) for m in INCLUDE.finditer(text)}:
        return text
    return f'#include "{include}"\n' + text


def inject_entry(text: str, symbol: str, body: str) -> tuple[str, bool]:
    spans = function_spans(text)
    if symbol not in spans:
        return text, False
    start, body_start, end = spans[symbol]
    block = text[body_start:end]
    compact = lambda value: re.sub(r"\s+", "", value)
    if compact(body) in compact(block):
        return text, True
    insertion = "\n    " + body + "\n"
    return text[:body_start] + insertion + text[body_start:], True


def inject_after_macro(text: str, symbol: str, macro: str, body: str) -> tuple[str, bool]:
    span = function_spans(text).get(symbol)
    if not span:
        return text, False
    begin, body_start, end = span
    block = text[body_start:end]
    compact = lambda value: re.sub(r"\s+", "", value)
    if compact(body) in compact(block):
        return text, True
    site = re.search(r"(?m)^\s*" + re.escape(macro) + r"\s*$", block)
    if not site:
        fail(f"{symbol}: required prologue marker {macro} missing")
    at = block.find("\n", site.end())
    if at < 0:
        fail(f"{symbol}: malformed prologue marker {macro}")
    insertion = "\n    " + body + "\n"
    return text[:body_start + at + 1] + insertion + text[body_start + at + 1:], True


def patch_pcm_prepare_native(text: str) -> tuple[str, bool]:
    if "lbpk_pcm::prepare_native(" in text:
        return text, True
    updated, count = BASIC_PCM_READ.subn(PCM_PREPARE_NATIVE, text, count=1)
    if count > 1:
        fail("PCM prepare hook matched more than once in one translation unit")
    return updated, count == 1


def function_text(text: str, symbol: str) -> str | None:
    span = function_spans(text).get(symbol)
    return text[span[0]:span[2]] if span else None


def apply_pcm_and_trace(files: list[Path], text_by_path: dict[Path, str]):
    found_pcm, found_trace = set(), set()
    prepare_sites = 0
    for path in files:
        text = text_by_path[path]
        has_pcm, has_trace = False, False
        for symbol, body in PCM_BODY.items():
            text, found = inject_entry(text, symbol, body)
            if found:
                found_pcm.add(symbol)
                has_pcm = True
        for symbol, body in TRACE_BODY.items():
            text, found = inject_entry(text, symbol, body)
            if found:
                found_trace.add(symbol)
                has_trace = True
        text, found = inject_after_macro(
            text, "func_00B775B0", "PPU_MM_SNAP", PCM_UNEXPECTED_COLLECT)
        if found:
            found_pcm.add("func_00B775B0")
            has_pcm = True
        text, found = patch_pcm_prepare_native(text)
        if found:
            found_pcm.add("loc_00B778C8")
            prepare_sites += 1
            has_pcm = True
        if has_pcm:
            text = ensure_include(text, "../../src/hle/wwise_pcm_bridge.hpp")
        if has_trace:
            text = ensure_include(text, "../../src/hle/wwise_media_trace.hpp")
        text_by_path[path] = text
    return found_pcm, found_trace, prepare_sites


def rewrite_bink(files: list[Path], text_by_path: dict[Path, str]):
    open_count = frame_count = close_count = 0
    for path in files:
        text = text_by_path[path]
        has_close = "func_01096FF0" in function_spans(text)
        if "LBPK_NATIVE_BINK_V4" not in text:
            open_matches = list(OPEN_CALL.finditer(text))
            frame_matches = list(FRAME_CALL.finditer(text))
            if open_matches:
                repl = """{
            char _media_path[1024]{};
            lbpk_bink_capture_path((unsigned)ctx->gpr[3], _media_path, sizeof(_media_path));
            ctx->lr = 0x00202BB8;
            func_0109B830(ctx);
            DRAIN_TRAMPOLINE(ctx);
            lbpk_bink_open((unsigned)ctx->gpr[3], _media_path);
        }"""
                text, n = OPEN_CALL.subn(repl, text)
                open_count += n
            if frame_matches:
                repl = """{
            unsigned _media_result = 0;
            ctx->lr = 0x01099370;
            if (lbpk_bink_frame((unsigned)ctx->gpr[22], (unsigned)ctx->gpr[3], &_media_result)) {
                ctx->gpr[3] = _media_result;
            } else {
                func_010A3740(ctx);
                DRAIN_TRAMPOLINE(ctx);
            }
        }"""
                text, n = FRAME_CALL.subn(repl, text)
                frame_count += n
            if open_matches or frame_matches or has_close:
                text = BINK_DECLARATIONS + text
        if has_close:
            body = function_text(text, "func_01096FF0") or ""
            if "lbpk_bink_close(" not in body:
                text, found = inject_entry(
                    text, "func_01096FF0",
                    "lbpk_bink_close((unsigned)ctx->gpr[3]);")
                close_count += int(found)
            else:
                close_count += 1
        text_by_path[path] = text
    # Existing hooks count as found when running idempotently.
    full_text = "\n".join(text_by_path.values())
    open_sites = re.findall(
        r"lbpk_bink_open\s*\(\s*\(unsigned\)\s*ctx->gpr\[3\]\s*,\s*_media_path\s*\)",
        full_text,
    )
    if not open_count and open_sites:
        open_count = len(open_sites)
    if not frame_count and "if (lbpk_bink_frame(" in full_text:
        frame_count = len(re.findall(r"if\s*\(\s*lbpk_bink_frame\s*\(", full_text))
    close_sites = re.findall(
        r"lbpk_bink_close\s*\(\s*\(unsigned\)\s*ctx->gpr\[3\]\s*\)",
        full_text,
    )
    if not close_count and close_sites:
        close_count = len(close_sites)
    return open_count, frame_count, close_count


def _function_body_bounds(text: str, symbol: str):
    spans = function_spans(text)
    span = spans.get(symbol)
    if not span:
        return None
    start, brace_end, end = span
    return start, brace_end, end - 1


def _patch_gcm_label_wait(text: str) -> tuple[str, bool]:
    """Replace LBPK's 300 us label poll with a notified, bounded wait."""
    symbol = "func_00A6F98C"
    bounds = _function_body_bounds(text, symbol)
    if not bounds:
        return text, False
    _start, opening_end, closing = bounds
    body = text[opening_end:closing]
    if "ps3_gcm_wait_label(_lbpk_label_ea, 300u, ctx->thread_id);" in body:
        return text, True

    label_capture = re.compile(
        r"(ctx->gpr\[29\]\s*=\s*ctx->gpr\[3\](?:\s*\|\s*0x0)?\s*;)\s*"
        r"ctx->gpr\[3\]\s*=\s*vm_read32\(ctx->gpr\[29\]\s*\+\s*0x0\s*\);"
    )
    matches = list(label_capture.finditer(body))
    if len(matches) != 1:
        fail(f"{symbol}: expected one label-address capture before the first read; found {len(matches)}")
    body = label_capture.sub(
        r"\1\n        const uint32_t _lbpk_label_ea = (uint32_t)ctx->gpr[29];\n"
        r"        ctx->gpr[3] = vm_read32(_lbpk_label_ea);", body, count=1)

    poll = re.compile(
        r"ctx->gpr\[11\]\s*=\s*[^;]*0x0*8[Dd][^;]*;\s*"
        r"ctx->gpr\[3\]\s*=\s*[^;]*0x0*12[Cc][^;]*;\s*"
        r"lv2_syscall\(ctx\);\s*"
        r"ctx->gpr\[3\]\s*=\s*vm_read32\(ctx->gpr\[29\]\s*\+\s*0x0\);"
    )
    body, count = poll.subn(
        "ps3_gcm_wait_label(_lbpk_label_ea, 300u, ctx->thread_id);\n"
        "        ctx->gpr[3] = vm_read32(_lbpk_label_ea);", body, count=1)
    if count != 1:
        fail(f"{symbol}: 300 us sys_timer_usleep label-poll signature missing")
    body = body.replace("vm_read32(ctx->gpr[29] + 0x0)", "vm_read32(_lbpk_label_ea)")
    text = text[:opening_end] + body + text[closing:]
    text = ensure_include(text, "stdint.h")
    declaration = 'extern "C" void ps3_gcm_wait_label(uint32_t ea, uint32_t timeout_us, uint64_t thread_id);'
    if declaration not in text:
        includes = list(INCLUDE.finditer(text))
        if not includes:
            fail(f"{symbol}: could not find include block for helper declaration")
        insert = includes[-1].end()
        text = text[:insert] + "\n" + declaration + text[insert:]
    return text, True


def _patch_audio_event_flag_backpressure(text: str) -> tuple[str, bool]:
    """Clear the Wwise notification bit before waiting for its next signal.

    LV2 clear takes a keep-mask.  func_00AD3F90 passed 1, which preserves the
    sole bit that AK::EventManager sets and that the following WAIT_OR tests.
    After the first notification, subsequent waits therefore return at once.
    Keep this scoped to the verified guest callsite; do not alter LV2 semantics.
    """
    symbol = "func_00AD3F90"
    bounds = _function_body_bounds(text, symbol)
    if not bounds:
        return text, False
    start, opening_end, closing = bounds
    body = text[opening_end:closing]
    fixed = "ctx->gpr[4] = (int64_t)(-2);"
    if fixed in body:
        return text, True

    one_constant = (
        r"(?:\(int64_t\)\(int32_t\)\(1\)|"
        r"\(int64_t\)UINT64_C\(0x0*1\))"
    )
    wait_syscall = (
        r"(?:\(int64_t\)\(int32_t\)\(0x76\)|"
        r"\(int64_t\)UINT64_C\(0x0*76\))"
    )
    pattern = re.compile(
        r"(ctx->gpr\[4\]\s*=\s*)" + one_constant
        + r"(\s*;[\s\S]*?ctx->gpr\[11\]\s*=\s*"
        + wait_syscall + r"\s*;)"
    )
    body, count = pattern.subn(
        lambda m: m.group(1) + "(int64_t)(-2)" + m.group(2),
        body,
        count=0,
    )
    if count != 1:
        fail(f"{symbol}: expected one clear-mask 1 immediately before syscall 0x76; found {count}")
    return text[:opening_end] + body + text[closing:], True


def _gate_nonlocal_diagnostics(body: str) -> str:
    """Keep the recovery trace available while removing it from ordinary play."""
    body = body.replace("ps3_log_verbose()", "lbpk_nonlocal_trace_enabled()")
    for marker in ("[LBPK NONLOCAL RESUME]", "[LBPK LONGJMP]",
                   "[LBPK NONLOCAL THROW]"):
        marker_at = body.find(marker)
        if marker_at < 0:
            continue
        call_at = body.rfind("fprintf(stderr,", 0, marker_at + len(marker))
        if call_at < 0:
            fail(f"nonlocal diagnostic call missing before {marker}")
        prefix = body[max(0, call_at - 64):call_at]
        if "lbpk_nonlocal_trace_enabled()" not in prefix:
            body = body[:call_at] + "if (lbpk_nonlocal_trace_enabled()) " + body[call_at:]
    if "if (lbpk_nonlocal_trace_enabled()) fflush(stderr);" not in body:
        body = body.replace("fflush(stderr);", "if (lbpk_nonlocal_trace_enabled()) fflush(stderr);")
    return body


def _wrap_nonlocal_caller(text: str, symbol: str) -> tuple[str, bool]:
    bounds = _function_body_bounds(text, symbol)
    if not bounds:
        return text, False
    start, opening_end, closing = bounds
    body = _gate_nonlocal_diagnostics(text[opening_end:closing])
    if "LBPK NONLOCAL RESUME" in body:
        return text[:opening_end] + body + text[closing:], True
    setjmp = re.compile(
        r"ctx->lr\s*=\s*0x009EC040\s*;\s*func_00E1B450\s*\(\s*ctx\s*\)\s*;"
        r"(?:\s*(?P<drain>DRAIN_TRAMPOLINE\s*\(\s*ctx\s*\)\s*;))?")
    matches = list(setjmp.finditer(body))
    if not matches:
        return text, False
    replacement = """_nl_sp = ctx->gpr[1];
        _nl_buffer = ((uint32_t)ctx->gpr[3] + 15u) & ~15u;
        _nl_armed = true;
        ctx->lr = 0x009EC040;
        func_00E1B450(ctx);"""
    body = setjmp.sub(
        lambda match: replacement +
            ("\n        " + match.group("drain") if match.group("drain") else "") +
            "\nloc_LBPK_RESUME_009EC040:\n        ;",
        body)
    marker = body.find("PPU_MM_SNAP")
    if marker < 0:
        fail(f"{symbol}: PPU_MM_SNAP prologue signature missing")
    line_end = body.find("\n", marker)
    if line_end < 0:
        fail(f"{symbol}: malformed PPU_MM_SNAP prologue")
    cursor = line_end + 1
    while cursor < len(body):
        line_end = body.find("\n", cursor)
        if line_end < 0:
            line_end = len(body)
        line = body[cursor:line_end].strip()
        if re.fullmatch(r"(?:uint64_t|int64_t|uint32_t|int32_t)\s+_(?:cs_\d+|ppu_opt_r\d+|ppu_opt_tmp\d+)\s*=.*;", line):
            cursor = min(line_end + 1, len(body))
            continue
        break
    wrapper = """\n        uint64_t _nl_sp = 0;
        uint32_t _nl_buffer = 0;
        bool _nl_armed = false;
        bool _nl_resume = false;
        for (;;) {
            try {
                if (_nl_resume) {
                    _nl_resume = false;
                    goto loc_LBPK_RESUME_009EC040;
                }
"""
    body = body[:cursor] + wrapper + body[cursor:]
    close_catch = """\n            } catch (const LbpkNonlocalJump& jump) {
                if (!_nl_armed || jump.context != ctx ||
                    jump.lr != 0x009EC040u || jump.sp != _nl_sp ||
                    jump.buffer != _nl_buffer) {
                    throw;
                }
                g_trampoline_fn = nullptr;
                if (lbpk_nonlocal_trace_enabled()) fprintf(stderr,
                    "[LBPK NONLOCAL RESUME] lr=0x%08X sp=0x%08X r3=%lld\\n",
                    jump.lr, (uint32_t)jump.sp,
                    (long long)(int64_t)ctx->gpr[3]);
                _nl_resume = true;
                continue;
            }
            return;
        }
"""
    body += close_catch
    return text[:opening_end] + body + text[closing:], True


def _patch_nonlocal_throw(text: str) -> tuple[str, bool]:
    bounds = _function_body_bounds(text, "func_00E1B574")
    if not bounds:
        return text, False
    start, opening_end, closing = bounds
    body = _gate_nonlocal_diagnostics(text[opening_end:closing])
    if "throw LbpkNonlocalJump" in body:
        return text[:opening_end] + body + text[closing:], True
    round_pattern = re.compile(
        r"ctx->gpr\[3\]\s*=\s*ctx->gpr\[3\]\s*\+\s*\(int64_t\)\(0xF\);\s*ctx->gpr\[3\]\s*=\s*ppc_rldicr\(ctx->gpr\[3\],\s*0,\s*59\);")
    body, aligned = round_pattern.subn(
        lambda m: m.group(0) + "\n        const uint32_t _nl_buffer = (uint32_t)ctx->gpr[3];",
        body, count=1)
    if aligned != 1:
        fail("func_00E1B574: expected align-and-mask buffer signature not found")
    snapshot = """{
            uint32_t buf = (uint32_t)ctx->gpr[3];
            if (lbpk_nonlocal_trace_enabled()) fprintf(stderr,
                "\\n[LBPK LONGJMP]\\n"
                "  buffer      = 0x%08X\\n"
                "  source LR   = 0x%08X\\n"
                "  source SP   = 0x%08X\\n"
                "  target LR   = 0x%08X\\n"
                "  target SP   = 0x%08X\\n"
                "  target TOC  = 0x%08X\\n"
                "  return val  = %lld\\n",
                buf, (uint32_t)ctx->lr, (uint32_t)ctx->gpr[1],
                (uint32_t)vm_read64(buf + 0xA8),
                (uint32_t)vm_read64(buf), (uint32_t)vm_read64(buf + 8),
                (long long)(int64_t)ctx->gpr[4]);
            if (lbpk_nonlocal_trace_enabled()) fflush(stderr);
        }
"""
    if "[LBPK LONGJMP]" not in body:
        buffer_capture = re.search(
            r"const uint32_t _nl_buffer\s*=\s*\(uint32_t\)ctx->gpr\[3\];", body)
        if not buffer_capture:
            fail("func_00E1B574: captured buffer diagnostic point missing")
        body = body[:buffer_capture.end()] + "\n        " + snapshot + body[buffer_capture.end():]
    # This is the architectural nonlocal-return path: the lifter's final
    # add-with-carry result is written to r3 immediately before an early
    # generated `return;`. Other returns in this function are ordinary exits.
    return_site = re.search(
        r"(ctx->gpr\[3\]\s*=\s*result;\s*\})\s*return\s*;", body)
    if not return_site:
        fail("func_00E1B574: nonlocal return signature after carry restore not found")
    throw = """if (lbpk_nonlocal_trace_enabled()) fprintf(stderr,
            "[LBPK NONLOCAL THROW] buffer=0x%08X sp=0x%08X lr=0x%08X r3=%lld\\n",
            _nl_buffer, (uint32_t)ctx->gpr[1], (uint32_t)ctx->lr,
            (long long)(int64_t)ctx->gpr[3]);
        g_trampoline_fn = nullptr;
        throw LbpkNonlocalJump{ctx, ctx->gpr[1], (uint32_t)ctx->lr, _nl_buffer};
"""
    body = body[:return_site.start()] + return_site.group(1) + "\n" + throw + body[return_site.end():]
    return text[:opening_end] + body + text[closing:], True


def apply_nonlocal(files: list[Path], text_by_path: dict[Path, str]):
    seen_callers, seen_throw = set(), False
    for path in files:
        text = text_by_path[path]
        for symbol in ("func_009EBFDC", "func_009EBFE8"):
            text, found = _wrap_nonlocal_caller(text, symbol)
            if found:
                seen_callers.add(symbol)
        text, found = _patch_nonlocal_throw(text)
        seen_throw |= found
        if "LBPK NONLOCAL" in text:
            text = ensure_include(text, "lbpk_nonlocal.hpp")
        text_by_path[path] = text
    if not seen_callers:
        # Idempotent current output has the catch marker but no longer the raw
        # setjmp signature.
        seen_callers = {s for s in ("func_009EBFDC", "func_009EBFE8")
                        if any("LBPK NONLOCAL RESUME" in (function_text(t, s) or "")
                               for t in text_by_path.values())}
    return seen_callers, seen_throw


def selected_patch_closure(registry, ids: list[str] | None):
    by_id = {p["id"]: p for p in registry["patches"]}
    if ids is None:
        selected = set(by_id)
    else:
        selected = set(ids)
    todo = list(selected)
    while todo:
        current = todo.pop()
        if current not in by_id:
            fail(f"unknown patch id: {current}")
        for dependency in by_id[current].get("dependencies", []):
            if dependency not in selected:
                selected.add(dependency)
                todo.append(dependency)
    ordered, visited = [], set()

    def visit(patch_id):
        if patch_id in visited:
            return
        visited.add(patch_id)
        for dependency in by_id[patch_id].get("dependencies", []):
            visit(dependency)
        ordered.append(by_id[patch_id])

    for patch in registry["patches"]:
        if patch["id"] in selected:
            visit(patch["id"])
    return ordered


def check_build_integrations():
    registry = read_registry()
    checked = 0
    for patch in registry["patches"]:
        if patch["category"] != "build_integration":
            continue
        for signature in patch.get("signatures", []):
            path = ROOT / signature["file"]
            if not path.is_file():
                fail(f"{patch['id']}: required file missing: {signature['file']}")
            text = path.read_text(errors="replace")
            for marker in signature.get("contains", []):
                if marker not in text:
                    fail(f"{patch['id']}: expected marker missing in {signature['file']}: {marker}")
            checked += len(signature.get("contains", []))
    return checked


def verify_ppu_tree(directory: Path, require_all=True):
    registry = read_registry()
    files = sorted(directory.glob("ppu_recomp_*.cpp"))
    if not files:
        fail(f"no PPU generated C++ files in {directory}")
    present = set()
    functions = {}
    for path in files:
        text = path.read_text(errors="replace")
        spans = function_spans(text)
        for symbol in spans:
            functions[symbol] = text[spans[symbol][0]:spans[symbol][2]]
        present.update(marker for _name, markers in [
            ("PCM", ["lbpk_pcm::open_media", "lbpk_pcm::publish", "lbpk_pcm::close_media",
                     "lbpk_pcm::unexpected_collect", "lbpk_pcm::prepare_native"]),
            ("Wwise trace", ["lbpk_wwise_trace::header", "lbpk_wwise_trace::publish"]),
            ("Bink", ["lbpk_bink_capture_path", "lbpk_bink_open", "lbpk_bink_frame", "lbpk_bink_close"]),
            ("nonlocal", ["LbpkNonlocalJump", "LBPK_RESUME_009EC040", "LBPK NONLOCAL THROW", "LBPK NONLOCAL RESUME", "LBPK LONGJMP"]),
        ] for marker in markers if marker in text)
    required_groups = [
        ("PCM", ["lbpk_pcm::open_media", "lbpk_pcm::publish", "lbpk_pcm::close_media",
                 "lbpk_pcm::unexpected_collect", "lbpk_pcm::prepare_native"]),
        ("Wwise trace", ["lbpk_wwise_trace::header", "lbpk_wwise_trace::publish"]),
        ("Bink", ["lbpk_bink_capture_path", "lbpk_bink_open", "lbpk_bink_frame", "lbpk_bink_close"]),
        ("nonlocal", ["LbpkNonlocalJump", "LBPK_RESUME_009EC040", "LBPK NONLOCAL THROW", "LBPK NONLOCAL RESUME"]),
    ]
    missing = [f"{name}:{marker}" for name, markers in required_groups
               for marker in markers if marker not in present]
    for symbol, call in {**PCM_BODY, **TRACE_BODY}.items():
        # If both hook families share a function, both call sites are checked
        # independently below; the expected body string is the registry ABI.
        if symbol not in functions:
            missing.append(f"function:{symbol}")
        else:
            for expected in (PCM_BODY.get(symbol), TRACE_BODY.get(symbol)):
                if expected and re.sub(r"\s+", "", expected) not in re.sub(r"\s+", "", functions[symbol]):
                    missing.append(f"{symbol}:{expected.split('(')[0]}")
    audio_backpressure = functions.get("func_00AD3F90", "")
    if "ctx->gpr[4] = (int64_t)(-2);" not in audio_backpressure:
        missing.append("func_00AD3F90:clear event bit 1 before WAIT_OR")
    if "lbpk_pcm::unexpected_collect" not in functions.get("func_00B775B0", ""):
        missing.append("func_00B775B0:lbpk_pcm::unexpected_collect")
    if not any("lbpk_pcm::prepare_native" in function for function in functions.values()):
        missing.append("PPU:loc_00B778C8:lbpk_pcm::prepare_native")
    close = functions.get("func_01096FF0", "")
    if "lbpk_bink_close((unsigned)ctx->gpr[3])" not in close:
        missing.append("func_01096FF0:lbpk_bink_close")
    nonlocal_caller_ok = any(
        "LBPK NONLOCAL RESUME" in functions.get(symbol, "")
        and "LBPK_RESUME_009EC040" in functions.get(symbol, "")
        for symbol in ("func_009EBFDC", "func_009EBFE8"))
    if not nonlocal_caller_ok:
        missing.append("nonlocal:setjmp catch/resume function")
    if "throw LbpkNonlocalJump" not in functions.get("func_00E1B574", ""):
        missing.append("func_00E1B574:throw LbpkNonlocalJump")
    if "[LBPK LONGJMP]" not in functions.get("func_00E1B574", ""):
        missing.append("func_00E1B574:LBPK LONGJMP state snapshot")
    for symbol in ("func_009EBFDC", "func_009EBFE8"):
        body = functions.get(symbol, "")
        if "LBPK NONLOCAL RESUME" in body and "lbpk_nonlocal_trace_enabled()" not in body:
            missing.append(f"{symbol}:nonlocal diagnostics must be opt-in")
    throw_body = functions.get("func_00E1B574", "")
    if "LBPK LONGJMP" in throw_body and "lbpk_nonlocal_trace_enabled()" not in throw_body:
        missing.append("func_00E1B574:longjmp diagnostics must be opt-in")
    if missing and require_all:
        fail("generated PPU patch hooks missing before compile: " + ", ".join(missing))
    return {"files": len(files), "missing": missing}


def verify_spu_tree():
    registry = read_registry()
    spu = registry["spu_raw_jobs"]
    eboot_path = ROOT / "game/USRDIR/EBOOT.elf"
    main = (ROOT / "main.cpp").read_text(errors="replace")
    cmake = (ROOT / "CMakeLists.txt").read_text(errors="replace")
    if not eboot_path.is_file():
        fail(f"SPU provenance check requires original ELF: {eboot_path}")
    eboot = eboot_path.read_bytes()
    manifest = json.loads((ROOT / "registry/spu.json").read_text())
    metadata = {p.get("label"): p for p in manifest["programs"] if p.get("kind") == "raw_job"}
    checked = []
    for job in spu:
        label = job["label"]
        image = ROOT / "generated/spu_raw/images" / f"job_{job['fingerprint']}.bin"
        source = ROOT / "generated/spu_raw" / label / f"{label}.c"
        header = ROOT / "generated/spu_raw" / label / f"{label}.h"
        report_path = ROOT / "generated/spu_raw" / label / "report.json"
        record = metadata.get(label)
        if not image.is_file() or not source.is_file() or not header.is_file() or not report_path.is_file():
            fail(f"{label}: generated image/source/header/report missing")
        data = image.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        if len(data) != job["size"] or sha != job["sha256"]:
            fail(f"{label}: image size/hash mismatch (size={len(data)}, sha256={sha})")
        offset = job.get("source_offset")
        if isinstance(offset, int) and offset >= 0:
            if eboot[offset:offset + len(data)] != data:
                fail(f"{label}: raw SPU image does not match registered EBOOT.elf offset {offset!r}")
        else:
            dump_name = job.get("source_dump")
            if not isinstance(dump_name, str) or not dump_name:
                fail(f"{label}: dynamic raw SPU needs a reviewed source_dump or EBOOT source_offset")
            source_dump = ROOT / dump_name
            if not source_dump.is_file() or source_dump.read_bytes() != data:
                fail(f"{label}: runtime dump provenance is missing or differs: {dump_name}")
        if not record or record.get("fingerprint", "").upper() != job["fingerprint"] or record.get("image_id") != job["image_id"]:
            fail(f"{label}: registry/spu.json identity mismatch")
        generated = source.read_text(errors="replace")
        entry = f"lbpk_{label}_spu_func_00000000"
        if entry not in generated or entry not in header.read_text(errors="replace"):
            fail(f"{label}: generated entrypoint missing: {entry}")
        lift_report = json.loads(report_path.read_text())
        unsupported = lift_report.get("unsupported", {})
        if job.get("lift_call_targets"):
            starts = {int(row[0]) for row in lift_report.get("functions", [])}
            code_end = int(job["code_end"], 0)
            entry_targets = {int(target) for target in lift_report.get("call_targets", [])}
            entry_targets.update(
                int(target) for target in lift_report.get("branch_targets", [])
                if 0 <= int(target) < code_end
            )
            missing_targets = sorted(entry_targets - starts)
            if missing_targets:
                fail(f"{label}: call targets lack lifted entries (including direct branches): " +
                     ", ".join(f"0x{target:X}" for target in missing_targets))
            if unsupported:
                fail(f"{label}: call-target lifting requires a complete code range: {unsupported}")
        if label >= "job_g" and unsupported:
            fail(f"{label}: unsupported instructions reported: {unsupported}")
        if label in ("job_a", "job_b"):
            registration_path = ROOT / "src/hle/spu_raw_jobs.c"
            registration_hook = "lbpk_register_raw_jobs();"
        elif label in ("job_c", "job_d", "job_e", "job_f"):
            registration_path = ROOT / "src/hle/spu_stabilization_v2.c"
            registration_hook = "lbpk_register_stabilization_v2();"
        else:
            registration_path = ROOT / "src/hle" / f"spu_{label}.c"
            registration_hook = f"lbpk_register_spu_{label}();"
        registration = registration_path.read_text(errors="replace") if registration_path.is_file() else ""
        if (f"spu_workload_register_img" not in registration or
                f"0x{job['fingerprint']}ULL" not in registration or
                registration_hook not in main):
            fail(f"{label}: HLE registration or main startup hook missing")
        cmake_registration_path = registration_path.relative_to(ROOT).as_posix()
        if cmake_registration_path not in cmake or f"generated/spu_raw/{label}/{label}.c" not in cmake:
            fail(f"{label}: CMake source integration missing")
        checked.append(label)
    return checked


def verify_multi_rx_tree():
    registry = json.loads((ROOT / "registry/spu.json").read_text())
    programs = [p for p in registry["programs"]
                if p.get("kind") == "elf" and p.get("lift_status") == "multi_rx"]
    source_registry = ROOT / "src/hle/spu_multi_rx.c"
    cmake = (ROOT / "CMakeLists.txt").read_text()
    main = (ROOT / "main.cpp").read_text()
    if not source_registry.is_file() or "lbpk_register_multi_rx();" not in main:
        fail("multi-RX HLE registration is missing")
    registration = source_registry.read_text(errors="replace")
    checked = []
    for program in programs:
        fp = program["fingerprint"].lower()
        folder = ROOT / "generated/spu_multi" / f"multi_{fp}"
        image = folder / "rx_image.bin"
        source_elf = ROOT / program["source"]
        source = folder / "spu_recomp.c"
        header = folder / "spu_recomp.h"
        report = folder / "report.json"
        if not all(p.is_file() for p in (image, source, header, report)):
            fail(f"multi-RX {fp}: generated artifacts missing")
        if not source_elf.is_file():
            fail(f"multi-RX {fp}: fingerprinted input ELF missing: {program['source']}")
        data = source_elf.read_bytes()
        if hashlib.sha256(data).hexdigest() != program["sha256"]:
            fail(f"multi-RX {fp}: source ELF SHA-256 mismatch")
        expected = f"lbpk_multi_{fp}_spu_func_{int(program['entry']):08X}"
        if expected not in source.read_text(errors="replace"):
            fail(f"multi-RX {fp}: lifted entrypoint missing: {expected}")
        if expected not in header.read_text(errors="replace"):
            fail(f"multi-RX {fp}: header declaration missing: {expected}")
        if fp not in registration.lower() or f"generated/spu_multi/multi_{fp}/spu_recomp.c" not in cmake:
            fail(f"multi-RX {fp}: HLE/CMake registration missing")
        checked.append(fp)
    return checked


def verify_project():
    ppu = verify_ppu_tree(ROOT / "generated/ppu")
    spu = verify_spu_tree()
    multi_rx = verify_multi_rx_tree()
    integrations = check_build_integrations()
    return {"ppu_files": ppu["files"], "raw_spu_jobs": spu,
            "multi_rx_images": multi_rx, "integration_markers": integrations}


def copy_tree_links(source: Path, target: Path):
    if source.resolve() == target.resolve():
        fail("source and output directories must differ; in-place patching is forbidden")
    if source.resolve() in target.resolve().parents or target.resolve() in source.resolve().parents:
        fail("source and output directories may not be nested")
    if target.exists() and any(target.iterdir()):
        fail(f"output directory must be empty: {target}")
    target.mkdir(parents=True, exist_ok=True)
    for path in source.rglob("*"):
        relative = path.relative_to(source)
        destination = target / relative
        if path.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.link(path, destination)
            except OSError:
                shutil.copy2(path, destination)


def apply_to_tree(source: Path, target: Path, opt_level: int, patch_ids: list[str] | None):
    registry = read_registry()
    if opt_level not in registry["supported_lifter_levels"]:
        fail(f"lifter level {opt_level} is not registered")
    selected = selected_patch_closure(registry, patch_ids)
    check_build_integrations()
    copy_tree_links(source, target)
    files = sorted(target.glob("ppu_recomp_*.cpp"))
    if not files:
        fail(f"no PPU source files to patch in {source}")
    level_markers = set()
    for path in files:
        marks = LIFTER_LEVEL.findall(path.read_text(errors="replace"))
        level_markers.update(int(mark) for mark in marks)
    if len(level_markers) > 1:
        fail(f"mixed PPU lifter level markers in source tree: {sorted(level_markers)}")
    if level_markers and level_markers != {opt_level}:
        fail(f"requested lifter level {opt_level} but source marker is {sorted(level_markers)}")
    if opt_level >= 3 and not level_markers:
        fail(f"lifter level {opt_level} output lacks PPU_LIFTER_OPT_LEVEL marker")
    selected_ids = {p["id"] for p in selected}
    found_pcm, found_trace = set(), set()
    bink_counts = [0, 0, 0]
    nonlocal_callers, nonlocal_throw = set(), False
    gcm_label_wait_found = False
    audio_backpressure_found = False
    for path in files:
        original = path.read_text(errors="replace")
        text_by_path = {path: original}
        pcm_symbols = (set(PCM_BODY) | set(TRACE_BODY) |
                       {"func_00B775B0", "func_00B7787C"})
        if (("native-audio-pcm-hooks-v1" in selected_ids or
             "wwise-output-trace-hooks-v2" in selected_ids) and
                any(symbol in original for symbol in pcm_symbols)):
            pcm, trace, prepare = apply_pcm_and_trace([path], text_by_path)
            found_pcm.update(pcm)
            found_trace.update(trace)
            if prepare:
                found_pcm.add("loc_00B778C8")
        if ("native-media-bink-hooks-v4" in selected_ids and
                ("func_01096FF0" in original or OPEN_CALL.search(original) or
                 FRAME_CALL.search(original) or "lbpk_bink_" in original)):
            counts = rewrite_bink([path], text_by_path)
            bink_counts = [a + b for a, b in zip(bink_counts, counts)]
        if ("game-nonlocal-resume-v1" in selected_ids and
                any(symbol in original for symbol in
                    ("func_009EBFDC", "func_009EBFE8", "func_00E1B574"))):
            callers, throw_found = apply_nonlocal([path], text_by_path)
            nonlocal_callers.update(callers)
            nonlocal_throw |= throw_found
        if ("game-async-gcm-label-wait-v1" in selected_ids and
                "func_00A6F98C" in original):
            updated_text, found = _patch_gcm_label_wait(text_by_path[path])
            text_by_path[path] = updated_text
            gcm_label_wait_found |= found
        if ("game-audio-event-backpressure-v1" in selected_ids and
                "func_00AD3F90" in original):
            updated_text, found = _patch_audio_event_flag_backpressure(text_by_path[path])
            text_by_path[path] = updated_text
            audio_backpressure_found |= found
        updated = text_by_path[path]
        if updated != original:
            tmp = path.with_suffix(path.suffix + ".patch-tmp")
            tmp.write_text(updated)
            os.replace(tmp, path)
    pcm_required = set(PCM_BODY) | {"func_00B775B0", "loc_00B778C8"}
    if "native-audio-pcm-hooks-v1" in selected_ids and pcm_required - found_pcm:
        fail("PCM hook injection sites missing: " + ", ".join(sorted(pcm_required - found_pcm)))
    if "wwise-output-trace-hooks-v2" in selected_ids and set(TRACE_BODY) - found_trace:
        fail("Wwise trace injection sites missing: " + ", ".join(sorted(set(TRACE_BODY) - found_trace)))
    if "native-media-bink-hooks-v4" in selected_ids and min(bink_counts) < 1:
        fail(f"Bink patch sites missing: open={bink_counts[0]}, frame={bink_counts[1]}, close={bink_counts[2]}")
    if "game-nonlocal-resume-v1" in selected_ids and (not nonlocal_callers or not nonlocal_throw):
        fail(f"nonlocal patch incomplete: callers={sorted(nonlocal_callers)}, throw={nonlocal_throw}")
    if "game-nonlocal-resume-v1" in selected_ids:
        # Keep the companion type declaration beside the patched output.
        support = ROOT / "src/hle/lbpk_nonlocal.hpp"
        if not support.is_file():
            fail("game-nonlocal-resume-v1: src/hle/lbpk_nonlocal.hpp missing")
        shutil.copy2(support, target / "lbpk_nonlocal.hpp")
    if "game-async-gcm-label-wait-v1" in selected_ids and not gcm_label_wait_found:
        fail("game-async-gcm-label-wait-v1: func_00A6F98C wait loop missing")
    if "game-audio-event-backpressure-v1" in selected_ids and not audio_backpressure_found:
        fail("game-audio-event-backpressure-v1: func_00AD3F90 clear/wait sequence missing")
    report = verify_ppu_tree(target, require_all=(patch_ids is None))
    return {"output": str(target), "files": len(files), "opt_level": opt_level,
            "patches": [p["id"] for p in selected], "missing": report["missing"]}


def regenerate_spu_temp(temp_root: Path):
    registry = read_registry()
    lifter = ROOT / "ps3recomp/tools/spu_lifter.py"
    generated = temp_root / "generated/spu_raw"
    generated.mkdir(parents=True, exist_ok=True)
    image_dir = temp_root / "raw_spu_images"
    image_dir.mkdir(parents=True, exist_ok=True)
    from spu_raw_job_pipeline import extract_image
    eboot = (ROOT / "game/USRDIR/EBOOT.elf").read_bytes()
    python = sys.executable
    for job in registry["spu_raw_jobs"]:
        label = job["label"]
        image = image_dir / f"job_{job['fingerprint']}.bin"
        image_bytes, _provenance = extract_image(job, eboot, ROOT / "dumps/spu")
        image.write_bytes(image_bytes)
        out = generated / label
        out.mkdir(parents=True)
        args = [python, str(lifter), str(image), "--base", "0x0",
                "--symbol-prefix", f"lbpk_{label}_", "--header-name", f"{label}.h",
                "--source-name", f"{label}.c", "--report", str(out / "report.json"),
                "--output", str(out)]
        if job.get("code_end"):
            args += ["--code-end", job["code_end"]]
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
        source = out / f"{label}.c"
        header = out / f"{label}.h"
        for path in (source, header):
            text = path.read_text(errors="replace")
            text = re.sub(r'#include "(?:\.\./)+runtime/spu/([^\"]+)"', r'#include "\1"', text)
            path.write_text(text)
        if f"lbpk_{label}_spu_func_00000000" not in source.read_text(errors="replace"):
            fail(f"temporary SPU regeneration missing entrypoint for {label}")
        unsupported = json.loads((out / "report.json").read_text()).get("unsupported", {})
        if label >= "job_g" and unsupported:
            fail(f"temporary SPU regeneration has unsupported opcodes in {label}: {unsupported}")
    return len(registry["spu_raw_jobs"])


def regenerate_ppu_temp(temp_root: Path):
    registry = read_registry()
    ranges = registry["ppu_regeneration_test_ranges"]
    ranges_file = temp_root / "ppu-ranges.json"
    ranges_file.write_text(json.dumps(ranges))
    lifter = ROOT / "ps3recomp/tools/ppu_lifter.py"
    produced = []
    for level in registry["supported_lifter_levels"]:
        out = temp_root / f"lift-{level}"
        report = temp_root / f"lift-{level}.json"
        subprocess.run([
            sys.executable, str(lifter), str(ROOT / "game/USRDIR/EBOOT.elf"),
            "--functions", str(ranges_file), "--functions-only", "--jobs", "1",
            "--chunks", "8", "--opt-level", str(level), "--opt-report", str(report),
            "--output", str(out)
        ], check=True, stdout=subprocess.DEVNULL)
        project = temp_root / f"patched-{level}"
        (project / "src").mkdir(parents=True, exist_ok=True)
        (project / "src/hle").symlink_to(ROOT / "src/hle", target_is_directory=True)
        patched = project / "generated/ppu"
        result = apply_to_tree(out, patched, level, patch_ids=None)
        # Full hook validation is possible because the range manifest includes
        # every current PPU patch site, even though unrelated game functions
        # are intentionally not regenerated.
        miss = verify_ppu_tree(patched, require_all=True)["missing"]
        if miss:
            fail(f"lifter level {level} missing hooks: {miss}")
        produced.append({"level": level, "source_files": result["files"],
                         "project_root": project})
    return produced


def syntax_check_ppu(project_root: Path, compiler: str):
    ppu = project_root / "generated/ppu"
    include_dirs = [
        ppu,
        ROOT / "ps3recomp/include",
        ROOT / "ps3recomp/runtime/ppu",
        ROOT / "ps3recomp/runtime/memory",
        ROOT / "ps3recomp/runtime/platform",
    ]
    checked = []
    for source in sorted(ppu.glob("ppu_recomp_*.cpp")):
        text = source.read_text(errors="replace")
        if not any(marker in text for marker in (
                "lbpk_pcm::", "lbpk_wwise_trace::", "lbpk_bink_", "LbpkNonlocalJump")):
            continue
        command = [compiler, "-std=c++20", "-fwrapv", "-fno-strict-aliasing",
                   "-ffp-contract=off", "-fsyntax-only"]
        for include in include_dirs:
            command += ["-I", str(include)]
        command.append(str(source))
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        checked.append(source.name)
    if not checked:
        fail(f"no patched generated PPU translation units found under {ppu}")
    return checked


def syntax_check_spu(temp_root: Path, compiler: str):
    sources = sorted((temp_root / "generated/spu_raw").glob("job_*/job_*.c"))
    include_dirs = [ROOT / "ps3recomp/runtime/spu", ROOT / "ps3recomp/include"]
    for source in sources:
        command = [compiler, "-std=c11", "-fsyntax-only"]
        for include in include_dirs:
            command += ["-I", str(include)]
        command.append(str(source))
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    return [source.parent.name for source in sources]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("verify", help="read-only verify current generated hooks and HLE integration")
    apply = subs.add_parser("apply", help="patch a regenerated PPU directory into a separate output directory")
    apply.add_argument("--source-dir", type=Path, required=True)
    apply.add_argument("--output-dir", type=Path, required=True)
    apply.add_argument("--opt-level", type=int, choices=(0, 1, 2, 3, 4), required=True)
    apply.add_argument("--patch-id", action="append", dest="patch_ids")
    regen = subs.add_parser("test-regenerate", help="temporary PPU levels 0-4 and raw SPU regeneration")
    regen.add_argument("--skip-spu", action="store_true")
    regen.add_argument("--compile", action="store_true",
                       help="syntax-check generated hook TUs and regenerated SPU C before cleanup")
    regen.add_argument("--cxx", default="g++")
    regen.add_argument("--cc", default="gcc")
    regen_spu = subs.add_parser("test-regenerate-spu", help="temporary extraction/lifting of every registered raw SPURS job")
    regen_spu.add_argument("--compile", action="store_true", help="syntax-check generated raw SPU C before cleanup")
    regen_spu.add_argument("--cc", default="gcc")
    args = parser.parse_args()

    if args.command == "verify":
        print(json.dumps(verify_project(), indent=2))
    elif args.command == "apply":
        print(json.dumps(apply_to_tree(args.source_dir, args.output_dir,
                                       args.opt_level, args.patch_ids), indent=2))
    elif args.command == "test-regenerate":
        with tempfile.TemporaryDirectory(prefix="lbpk-patch-recovery-") as temporary:
            temp_root = Path(temporary)
            ppu = regenerate_ppu_temp(temp_root)
            spu_count = 0 if args.skip_spu else regenerate_spu_temp(temp_root)
            compiled = {"ppu": [], "spu": []}
            if args.compile:
                for item in ppu:
                    compiled["ppu"].append({
                        "level": item["level"],
                        "translation_units": syntax_check_ppu(item["project_root"], args.cxx),
                    })
                if not args.skip_spu:
                    compiled["spu"] = syntax_check_spu(temp_root, args.cc)
            print(json.dumps({"temporary_root": str(temp_root),
                              "ppu_levels": [{"level": x["level"], "source_files": x["source_files"]} for x in ppu],
                              "spu_jobs": spu_count,
                              "syntax_checked": compiled,
                              "active_generated_tree_touched": False}, indent=2))
    elif args.command == "test-regenerate-spu":
        with tempfile.TemporaryDirectory(prefix="lbpk-raw-spu-regeneration-") as temporary:
            temp_root = Path(temporary)
            count = regenerate_spu_temp(temp_root)
            checked = syntax_check_spu(temp_root, args.cc) if args.compile else []
            print(json.dumps({"temporary_root": str(temp_root), "raw_spu_jobs": count,
                              "syntax_checked": checked, "active_generated_tree_touched": False}, indent=2))


if __name__ == "__main__":
    main()
