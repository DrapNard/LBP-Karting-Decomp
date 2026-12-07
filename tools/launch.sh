#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(realpath "$0")")/.."
mode=${1:-normal}; shift || true
bin=${LBPK_BINARY:-./build/fast/LBPKRecomp}
eboot=${LBPK_EBOOT:-game/USRDIR/EBOOT.elf}
if [[ ${1:-} == --print-config ]]; then exec "$bin" --print-config; fi
mkdir -p dumps/spu logs
# Keep the Vulkan HLSL -> SPIR-V cache across launches. The translator's
# versioned cache is already validated and invalidates itself when glslang or
# the translator build changes; without this directory every run recompiles
# cold shaders on the FIFO thread and can stall a guest frame for 20-150 ms.
export PS3RECOMP_SPIRV_CACHE="${PS3RECOMP_SPIRV_CACHE:-$PWD/cache/rsx-spirv-v1}"
mkdir -p "$PS3RECOMP_SPIRV_CACHE"
# Rebuild only the cheap index, never the movies. Missing assets fall back to Bink.
if [[ -f cache/videos/manifest.json ]]; then
    python3 tools/refresh_video_index.py || echo '[MEDIA INDEX] refresh failed; retaining previous index' >&2
fi
export DEBUGINFOD_URLS="${DEBUGINFOD_URLS:-}"
# This launcher captures GDB output through `tee`, so stderr is not a terminal.
# ps3_log_verbose() treats redirected output as a request for verbose logging
# unless the caller overrides it; per-task SPURS diagnostics then add tens of
# thousands of writes to an ordinary gameplay run. Keep normal launches quiet,
# while retaining an explicit PS3_VERBOSE=1 opt-in for diagnosis.
export PS3_VERBOSE="${PS3_VERBOSE:-0}"
# The level-4 experimental build benefits from the existing asynchronous
# three-slot Vulkan draw ring. Menu measurements on the same machine were
# about 29.6 FPS with batches capped at 256 draws, versus about 28.3 FPS with
# the default 512 cap. Keep every setting overridable for A/B runs.
case "$bin" in
    *experimental-level4*)
        export VK_DRAW_BATCH="${VK_DRAW_BATCH:-1}"
        export VK_DRAW_BATCH_ASYNC="${VK_DRAW_BATCH_ASYNC:-1}"
        export VK_DRAW_BATCH_MAX="${VK_DRAW_BATCH_MAX:-256}"
        # Reuse the current SPU context's DMA engine on repeated MFC channel
        # accesses. The TLS cache validates a generation before dereferencing
        # its pointer; a 65 s menu A/B cut the dominant workload's CPU share
        # from 68.4% to 50.0% of one core without changing VBlank pacing.
        # Override with SPU_MFC_LOOKUP_CACHE=0 for the uncached path.
        export SPU_MFC_LOOKUP_CACHE="${SPU_MFC_LOOKUP_CACHE:-1}"
        # Keep blocking swapchain acquisition off the frame-clock/FIFO thread.
        # Guest RSX commands and flip callbacks still run in order; only the
        # host display snapshots use the bounded latest-frame staging ring.
        # Set PS3RECOMP_RSX_PRESENT_THREAD=0 to restore the synchronous path.
        export PS3RECOMP_RSX_PRESENT_THREAD="${PS3RECOMP_RSX_PRESENT_THREAD:-1}"
        export PS3RECOMP_RSX_PRESENT_THREAD_REPORT_S="${PS3RECOMP_RSX_PRESENT_THREAD_REPORT_S:-0}"
        ;;
esac
if [[ $mode == debug ]]; then
    export MANGOHUD=${MANGOHUD:-1}
    export MANGOHUD_CONFIG=${MANGOHUD_CONFIG:-fps,frametime,frame_timing,cpu_stats,cpu_temp,gpu_stats,gpu_temp,vram,ram,position=top-left}
fi
# Retain the proven boot workaround; not a genuine RSX synchronization fix.
args=(-q -batch -iex 'set debuginfod enabled off' -ex 'set pagination off' -ex 'set print thread-events off')
if [[ ${LBPK_BOOT_LABEL_WORKAROUND:-1} == 1 ]]; then
    args+=(-ex 'break func_005EB68C' -ex 'run' -ex 'set {unsigned char}((char*)vm_base + 0x20000403) = 1' -ex 'disable 1' -ex 'continue')
else
    args+=(-ex 'run')
fi
if [[ $mode == debug ]]; then args+=(-ex 'bt 40' -ex 'thread apply all bt 4'); fi
# Unique log name even if two tests start in the same second.
gdb "${args[@]}" --args "$bin" "$eboot" "$@" 2>&1 | tee "logs/boot-$(date +%Y%m%d-%H%M%S)-$$.log"
