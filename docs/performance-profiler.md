# Function-level performance profiling

LBPKRecomp can be sampled with Linux `perf`, the open-source profiler shipped
with the Linux kernel tools. Sampling observes the running game without adding
timers to every generated instruction. It can attribute CPU cycles to lifted
PPU/SPU symbols and runtime/backend functions, with call stacks when DWARF
unwinding is available.

## Capture

Start the game using the project launcher so its GDB breakpoint and RSX label
workaround remain active:

```sh
LBPK_BINARY="$PWD/build/experimental-level4/cmake/LBPKRecomp" ./run.sh
```

Once the menu or race scene is visible, run this from a second terminal:

```sh
LBPK_BINARY="$PWD/build/experimental-level4/cmake/LBPKRecomp" \
LBPK_PERF_DURATION_SEC=60 ./tools/profile_game_perf.sh
```

The script attaches to the matching game process, samples user-space CPU cycles
at 99 Hz, and records DWARF call stacks. It saves `perf.data`, build IDs, a
self-cost function report, and an inclusive call-graph report under
`build/perf/`. That directory is already ignored by Git. It does not launch a
second game instance or change the launcher's GDB/RSX setup.

Linux can restrict performance-counter access. If `perf record` reports a
permission error, the host needs per-process perf access (for example through
`CAP_PERFMON` or an administrator-managed `kernel.perf_event_paranoid` setting).
The script reports the current setting and does not change system security
settings itself.

Set `LBPK_PERF_PID` when more than one copy of the same binary is running. Set
`LBPK_PERF_FREQUENCY` to change the sampling rate, or `LBPK_PERF_DIR` to choose
another output directory. Sampling the PPU executable yields symbols such as
`func_00XXXXXX`; SPU symbols and runtime functions appear in their own entries
when they are present in the binary's symbol table.

## Reading the reports

- `*.functions.txt` ranks functions by cycles spent in the function itself.
- `*.callgraph.txt` includes work below each function and shows the sampled
  caller/callee paths.
- `perf.data` can be reopened in the terminal with `perf report -i <file>` or
  in an installed `perf` GUI such as Hotspot.

Treat samples as CPU time, not elapsed time. A function waiting on an event or
GPU fence may have few CPU samples despite delaying a frame; correlate the
capture with `LBPK_GRAPHICS_PROFILE=1` output for fences, Vulkan timing, SPU
workloads, and guest-thread waits. Capture a steady scene separately from boot
and loading screens. Compare the report with profiling disabled as well when
measuring the overhead of diagnostics.

The existing guest sampling hook `PS3_SAMPLE` is implemented only for Windows;
on Linux it is a no-op. Linux `perf` is therefore the function-level sampling
path for this build.
