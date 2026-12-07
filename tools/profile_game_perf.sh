#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$(realpath "$0")")/.." && pwd)
binary=${LBPK_BINARY:-"$repo/build/experimental-level4/cmake/LBPKRecomp"}
binary=$(realpath "$binary")
duration=${LBPK_PERF_DURATION_SEC:-60}
frequency=${LBPK_PERF_FREQUENCY:-99}
output_dir=${LBPK_PERF_DIR:-"$repo/build/perf"}
requested_pid=${LBPK_PERF_PID:-}

usage() {
    cat <<'EOF'
Profile a running LBPKRecomp process with Linux perf (open source).

Launch the game first through run.sh so the usual GDB/RSX boot workaround is
applied, then run this script in another terminal. It attaches to the exact
binary selected by LBPK_BINARY and writes perf.data plus symbolized reports.

Environment:
  LBPK_BINARY             Exact game binary (default: experimental level 4)
  LBPK_PERF_PID           Select a PID if more than one matching game is running
  LBPK_PERF_DURATION_SEC  Capture duration (default: 60)
  LBPK_PERF_FREQUENCY     CPU sample frequency in Hz (default: 99)
  LBPK_PERF_DIR            Output directory (default: build/perf)
EOF
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi
if [[ ! -x "$binary" ]]; then
    echo "[perf] game binary is missing or not executable: $binary" >&2
    exit 2
fi
if ! command -v perf >/dev/null 2>&1; then
    echo "[perf] Linux perf is not installed; install the perf tools for this kernel." >&2
    exit 2
fi
if [[ ! $duration =~ ^[1-9][0-9]*$ || ! $frequency =~ ^[1-9][0-9]*$ ]]; then
    echo "[perf] duration and frequency must be positive integers." >&2
    exit 2
fi

name=$(basename "$binary")
matching=()
if [[ -n $requested_pid ]]; then
    matching=("$requested_pid")
else
    while read -r pid; do
        [[ -n $pid ]] || continue
        [[ -e "/proc/$pid/exe" ]] || continue
        running=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
        [[ $running == "$binary" ]] && matching+=("$pid")
    done < <(pgrep -x "$name" || true)
fi

if [[ ${#matching[@]} -ne 1 ]]; then
    echo "[perf] expected one running $name matching $binary; found ${#matching[@]}." >&2
    echo "[perf] launch it with: LBPK_BINARY=\"$binary\" ./run.sh" >&2
    echo "[perf] if several are running, set LBPK_PERF_PID to the intended PID." >&2
    exit 2
fi
pid=${matching[0]}
[[ -e "/proc/$pid/exe" ]] || { echo "[perf] process $pid exited before capture." >&2; exit 2; }
running=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
if [[ $running != "$binary" ]]; then
    echo "[perf] PID $pid is $running, expected $binary." >&2
    exit 2
fi

mkdir -p "$output_dir"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
prefix="$output_dir/lbpk-${stamp}-pid${pid}"
data="$prefix.data"

echo "[perf] sampling PID $pid ($binary) for ${duration}s at ${frequency}Hz"
echo "[perf] call stacks use DWARF unwinding; this adds less perturbation than per-call instrumentation."
if ! perf record -q -e cycles:u -F "$frequency" --call-graph dwarf,8192 \
    -p "$pid" -o "$data" -- sleep "$duration"; then
    paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo unknown)
    echo "[perf] capture failed (kernel.perf_event_paranoid=$paranoid)." >&2
    echo "[perf] this host must allow per-process perf events, for example via CAP_PERFMON or an administrator-managed kernel setting." >&2
    exit 3
fi

perf buildid-list -i "$data" > "$prefix.buildids.txt"
perf report --stdio -i "$data" --no-children \
    --sort comm,dso,symbol --percent-limit 0.5 > "$prefix.functions.txt"
perf report --stdio -i "$data" --children \
    --call-graph 'graph,0.5,30,callee' --sort comm,dso,symbol \
    --percent-limit 0.5 > "$prefix.callgraph.txt"

echo "[perf] data:      $data"
echo "[perf] functions: $prefix.functions.txt"
echo "[perf] callgraph: $prefix.callgraph.txt"
