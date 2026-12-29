import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PpuOverrideTests(unittest.TestCase):
    def test_ppu_override_registration_sealing_and_fallback(self) -> None:
        gxx = shutil.which("g++")
        if not gxx:
            self.skipTest("g++ not available")

        driver = r"""
#include "ppu_override.hpp"
#include <cassert>

static int g_calls = 0;
static void orig_fn(void*) { g_calls += 1; }
static void decomp_fn(void*) { g_calls += 100; }

int main() {
    assert(lbpk::native::register_ppu_override({0x00A5DF74, "RenderQueue::Push", "RSX.Callback", decomp_fn}));
    assert(!lbpk::native::register_ppu_override({0x00A5DF74, "dup", "RSX.Callback", decomp_fn}));
    assert(!lbpk::native::register_ppu_override({0, "null_addr", "RSX.Callback", decomp_fn}));
    assert(lbpk::native::ppu_override_count() == 1);

    // Before sealing/enabling, fallback is returned
    assert(lbpk::native::select_ppu_override(0x00A5DF74, orig_fn) == orig_fn);

    lbpk::native::seal_ppu_overrides(true);
    assert(!lbpk::native::register_ppu_override({0x00A5E054, "after_seal", "RSX.Callback", decomp_fn}));

    auto fn = lbpk::native::select_ppu_override(0x00A5DF74, orig_fn);
    assert(fn == decomp_fn);
    fn(nullptr);
    assert(g_calls == 100);

    auto miss = lbpk::native::select_ppu_override(0x00112233, orig_fn);
    assert(miss == orig_fn);
    miss(nullptr);
    assert(g_calls == 101);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            drv = tmp_dir / "test_driver.cpp"
            exe = tmp_dir / "test_ppu_override"
            drv.write_text(driver, encoding="utf-8")
            subprocess.run(
                [
                    gxx,
                    "-std=c++17",
                    f"-I{ROOT / 'src/native'}",
                    str(ROOT / "src/native/ppu_override.cpp"),
                    str(drv),
                    "-o",
                    str(exe),
                ],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
