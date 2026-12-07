#!/usr/bin/env python3
"""Deterministic unit check for exact SPU workload profiling and JSON output."""
import json
import os
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SDK = ROOT / "ps3recomp"


def main():
    with tempfile.TemporaryDirectory(prefix="lbpk-gp-test-") as temp:
        temp = pathlib.Path(temp)
        harness = temp / "harness.c"
        binary = temp / "harness"
        report = temp / "report.json"
        harness.write_text(r'''
#include "runtime/diag/graphics_profile.h"
#include <stdint.h>
#include <time.h>
int main(void) {
    unsigned char context[300];
    for (unsigned i = 0; i < sizeof context; ++i) context[i] = (unsigned char)i;
    lbpk_gp_scope a, b;
    lbpk_gp_scope_begin(&a, 0x1234, 4096, 7, LBPK_GP_RAW_JOB, 0x1000,
                        context, sizeof context, 0, 0);
    lbpk_gp_dma(0x2000, 0x80, 128, LBPK_GP_DMA_GET);
    lbpk_gp_dma(0x3000, 0x100, 64, LBPK_GP_DMA_PUT);
    lbpk_gp_scope_end(&a);
    lbpk_gp_scope_begin(&b, 0x1234, 8192, 7, LBPK_GP_RAW_JOB, 0x1000,
                        context, 16, 0, 0);
    lbpk_gp_scope_end(&b);
    lbpk_gp_scope c;
    lbpk_gp_scope_begin(&c, 0x5678, 1024, 8, LBPK_GP_ASYNC_TASK, 0, 0, 0, 0x4444, 3);
    clock_t until = clock() + CLOCKS_PER_SEC / 50;
    volatile uint32_t spin = 0;
    while (clock() < until) ++spin;
    struct timespec pause = {0, 30000000};
    nanosleep(&pause, 0);
    lbpk_gp_scope_end(&c);
    lbpk_gp_rsx_event(LBPK_GP_RSX_DRAW, 1);
    lbpk_gp_rsx_event(LBPK_GP_RSX_UPLOAD, 192);
    lbpk_gp_write_json("REPORT_PATH");
    return 0;
}
'''.replace("REPORT_PATH", str(report)))
        subprocess.run([
            os.environ.get("CC", "cc"), "-std=c17", "-O2", "-pthread",
            "-I", str(SDK), str(SDK / "runtime/diag/graphics_profile.c"),
            str(harness), "-o", str(binary),
        ], check=True)
        env = os.environ.copy()
        env["LBPK_GRAPHICS_PROFILE"] = "1"
        env["LBPK_GRAPHICS_CAPTURE"] = "1234"
        subprocess.run([str(binary)], env=env, check=True)
        data = json.loads(report.read_text())
        workloads = data["workloads"]
        assert len(workloads) == 3, workloads
        assert {(w["fingerprint"], w["size"], w["image_id"], w["kind"])
                for w in workloads if w["image_id"] == 7} == {
                    ("0000000000001234", 4096, 7, "raw_job"),
                    ("0000000000001234", 8192, 7, "raw_job"),
                }
        first = next(w for w in workloads if w["size"] == 4096)
        assert first["executions"] == 1
        assert first["cpu_ns"]["total"] > 0
        assert first["wall_ns"]["total"] >= first["cpu_ns"]["total"]
        assert first["dma"] == {"get_count": 1, "put_count": 1,
                                "get_bytes": 128, "put_bytes": 64}
        capture = first["captures"][0]
        assert capture["context_bytes"] == 300
        assert capture["context_captured_bytes"] == 256
        assert len(capture["dma_regions"]) == 2
        assert data["rsx_vulkan"]["events"]["draw_calls"]["count"] == 1
        assert data["rsx_vulkan"]["events"]["upload_bytes"]["total"] == 192
        delayed = next(w for w in workloads if w["image_id"] == 8)
        assert delayed["wall_ns"]["total"] - delayed["cpu_ns"]["total"] > 10_000_000
        print("graphics profiler: exact identity, CPU/wall separation, capture, DMA and RSX JSON OK")


if __name__ == "__main__":
    main()
