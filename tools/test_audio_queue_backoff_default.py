#!/usr/bin/env python3
"""Check that queue-full sleeps are opt-in and explicit config still wins."""
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="lbpk-audio-backoff-") as temp:
    temp = Path(temp)
    harness = temp / "config_probe.cpp"
    harness.write_text(
        '#include "runtime_config.hpp"\n'
        'int main() { return lbpk::native::configure_runtime(true); }\n')
    executable = temp / "config_probe"
    subprocess.run([
        "c++", "-std=c++20", "-Wall", "-Wextra", "-Werror",
        "-I", str(ROOT / "src/native"), str(harness),
        str(ROOT / "src/native/runtime_config.cpp"), "-o", str(executable)
    ], check=True)

    clean_env = {k: v for k, v in os.environ.items()
                 if k not in ("LBPK_CONFIG", "LBPK_AUDIO_QUEUE_BACKOFF")}
    default = subprocess.check_output(
        [executable], env=clean_env, cwd=temp, text=True)
    assert "LBPK_AUDIO_QUEUE_BACKOFF=0\n" in default

    enabled_env = {**clean_env, "LBPK_AUDIO_QUEUE_BACKOFF": "1"}
    enabled = subprocess.check_output(
        [executable], env=enabled_env, cwd=temp, text=True)
    assert "LBPK_AUDIO_QUEUE_BACKOFF=1\n" in enabled

print("PASS: no host sleep on queue full by default; opt-in remains available")
