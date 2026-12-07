#!/usr/bin/env python3
"""Regression tests for the audited LBPK Wwise event flag callsite."""
from __future__ import annotations

from pathlib import Path

from apply_game_patches import _patch_audio_event_flag_backpressure, rewrite_bink


ORIGINAL = """void func_00AD3F90(ppu_context* ctx) {
    PPU_MM_SNAP
    ctx->gpr[4] = (int64_t)(int32_t)(1);
    ctx->gpr[11] = (int64_t)(int32_t)(0x76);
    lv2_syscall(ctx);
    ctx->gpr[4] = (int64_t)(int32_t)(1);
    ctx->gpr[5] = (int64_t)(int32_t)(2);
    ctx->gpr[6] = 0;
    ctx->gpr[7] = 0;
    ctx->gpr[11] = (int64_t)(int32_t)(0x55);
    lv2_syscall(ctx);
}
"""


def main() -> int:
    patched, found = _patch_audio_event_flag_backpressure(ORIGINAL)
    assert found
    assert patched.count("ctx->gpr[4] = (int64_t)(-2);") == 1
    assert ";;" not in patched
    assert "ctx->gpr[4] = (int64_t)(int32_t)(1);\n    ctx->gpr[11] = (int64_t)(int32_t)(0x76);" not in patched
    again, found_again = _patch_audio_event_flag_backpressure(patched)
    assert found_again and again == patched

    # Older generated shards emit small constants through UINT64_C instead of
    # the current signed-immediate spelling. The orchestrator must recognize
    # both so a targeted incremental rebuild can reuse the existing lift.
    legacy = ORIGINAL.replace(
        "(int64_t)(int32_t)(1)", "(int64_t)UINT64_C(0x0000000000000001)", 1
    ).replace(
        "(int64_t)(int32_t)(0x76)", "(int64_t)UINT64_C(0x0000000000000076)", 1
    )
    legacy_patched, legacy_found = _patch_audio_event_flag_backpressure(legacy)
    assert legacy_found
    assert "ctx->gpr[4] = (int64_t)(-2);" in legacy_patched
    legacy_again, legacy_found_again = _patch_audio_event_flag_backpressure(legacy_patched)
    assert legacy_found_again and legacy_again == legacy_patched

    wrong = ORIGINAL.replace("0x76", "0x75", 1)
    try:
        _patch_audio_event_flag_backpressure(wrong)
    except SystemExit as error:
        assert "expected one clear-mask 1" in str(error)
    else:
        raise AssertionError("patch accepted an unrecognized syscall sequence")

    bink_already_patched = """/* LBPK_NATIVE_BINK_V4 */
void func_01096FF0(ppu_context* ctx) {
    lbpk_bink_close((unsigned)ctx->gpr[3]);
}
void func_00100000(ppu_context* ctx) {
    lbpk_bink_open(
        (unsigned)ctx->gpr[3],
        _media_path);
    if (lbpk_bink_frame(
            (unsigned)ctx->gpr[22], (unsigned)ctx->gpr[3], &_media_result)) {
        ctx->gpr[3] = _media_result;
    }
}
"""
    counts = rewrite_bink([], {Path("fixture.cpp"): bink_already_patched})
    assert counts == (1, 1, 1), counts
    print("test_audio_event_backpressure: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
