#!/usr/bin/env bash
# Reproducibly build the pinned Ghidra-Rare Cell SPU extension and decompile one
# registered raw SPU workload in an isolated copy of Ghidra. The installed
# Ghidra tree and game source files are read-only inputs.
set -euo pipefail

RARE_REPOSITORY=https://github.com/aleph-void/Ghidra-Rare.git
RARE_COMMIT=430a2e3d7e955e49eb54fa4114988d6a7fb95bde
SPU_MODULE_COMMIT=a2efc11569d4a80511416fadaafdbeed15fc81b0
GHIDRA_VERSION=12.1.4
JAVA_MAJOR=21
EXTENSION_SHA256=e21b23441a8e1226752bf08a60a630cb6f4ba7d5e2ff1369f040468d2bffa26a
SPU_FINGERPRINT=DA9ECAE554356967
SPU_SIZE=2320
SPU_SHA256=be6d0dbb5e93916b216c0b3448cf14d6c3c04d996cea66134b201330a2bc159c
SPU_RELATIVE_PATH=generated/spu_raw/images/job_DA9ECAE554356967.bin

usage() {
	cat <<'EOF'
Usage: tools/ghidra_spu_probe.sh OUTPUT_DIR

Required environment:
  GHIDRA_INSTALL_DIR  Ghidra 12.1.4 distribution (used only as a read-only copy source)
  JAVA_HOME           JDK 21 installation

OUTPUT_DIR must be a new directory outside the LBPKRecomp checkout. It retains
the pinned source checkout, temporary Ghidra copy, import project, extension,
logs, and exported summary/listing/decompilation for inspection.
EOF
}

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == -h || ${1:-} == --help ]]; then usage; exit 0; fi
[[ $# == 1 ]] || { usage >&2; exit 2; }

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GHIDRA_INSTALL_DIR=${GHIDRA_INSTALL_DIR:-}
JAVA_HOME=${JAVA_HOME:-}
[[ -n $GHIDRA_INSTALL_DIR && -d $GHIDRA_INSTALL_DIR ]] || fail 'set GHIDRA_INSTALL_DIR to the existing Ghidra 12.1.4 install'
[[ -n $JAVA_HOME && -x $JAVA_HOME/bin/java ]] || fail 'set JAVA_HOME to a JDK 21 directory'

ghidra_version=$(sed -n 's/^application.version=//p' "$GHIDRA_INSTALL_DIR/Ghidra/application.properties")
[[ $ghidra_version == "$GHIDRA_VERSION" ]] || fail "requires Ghidra $GHIDRA_VERSION, found ${ghidra_version:-unknown}"
java_banner=$("$JAVA_HOME/bin/java" -version 2>&1 | head -n 1)
[[ $java_banner =~ version\ \"21\. ]] || fail "requires Java $JAVA_MAJOR; JAVA_HOME reports: $java_banner"

OUT_DIR=$1
[[ $OUT_DIR == /* ]] || OUT_DIR="$PWD/$OUT_DIR"
mkdir -p "$(dirname "$OUT_DIR")"
[[ ! -e $OUT_DIR ]] || fail "output path already exists: $OUT_DIR"
mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
case "$OUT_DIR/" in
	"$REPO_ROOT/"*) fail 'OUTPUT_DIR must be outside the repository' ;;
	"$GHIDRA_INSTALL_DIR/"*) fail 'OUTPUT_DIR must be outside the installed Ghidra tree' ;;
esac

SPU_IMAGE="$REPO_ROOT/$SPU_RELATIVE_PATH"
[[ -f $SPU_IMAGE ]] || fail "registered workload is missing: $SPU_IMAGE"
actual_size=$(wc -c < "$SPU_IMAGE" | tr -d '[:space:]')
actual_sha=$(sha256sum "$SPU_IMAGE" | awk '{print $1}')
[[ $actual_size == "$SPU_SIZE" ]] || fail "workload size mismatch: expected $SPU_SIZE, got $actual_size"
[[ $actual_sha == "$SPU_SHA256" ]] || fail "workload hash mismatch: expected $SPU_SHA256, got $actual_sha"

WORK="$OUT_DIR/work"
RARE="$WORK/Ghidra-Rare"
GHIDRA_COPY="$WORK/ghidra-$GHIDRA_VERSION"
mkdir -p "$WORK" "$OUT_DIR/artifacts" "$OUT_DIR/outputs" "$OUT_DIR/home" "$OUT_DIR/config"
export JAVA_HOME
export PATH="$JAVA_HOME/bin:$PATH"
export HOME="$OUT_DIR/home"
export XDG_CONFIG_HOME="$OUT_DIR/config"

git init -q "$RARE"
git -C "$RARE" remote add origin "$RARE_REPOSITORY"
git -C "$RARE" fetch --depth 1 origin "$RARE_COMMIT"
git -C "$RARE" checkout -q --detach FETCH_HEAD
[[ $(git -C "$RARE" rev-parse HEAD) == "$RARE_COMMIT" ]] || fail 'Ghidra-Rare commit pin mismatch'
git -C "$RARE" submodule update --init --depth 1 community/AV-Ghidra-SLEIGH-IBM-CellSPU
[[ $(git -C "$RARE/community/AV-Ghidra-SLEIGH-IBM-CellSPU" rev-parse HEAD) == "$SPU_MODULE_COMMIT" ]] || fail 'Cell SPU submodule pin mismatch'
[[ -f $RARE/community/AV-Ghidra-SLEIGH-IBM-CellSPU/LICENSE ]] || fail 'Cell SPU module license file is missing'
if ! rg -q 'Apache License|Version 2\.0' "$RARE/community/AV-Ghidra-SLEIGH-IBM-CellSPU/LICENSE"; then
	fail 'Cell SPU module license is not the expected Apache-2.0 text'
fi

# Do not install the extension in the user's Ghidra tree. The official build
# script compiles against this isolated distribution copy.
cp -a "$GHIDRA_INSTALL_DIR" "$GHIDRA_COPY"
if ! GHIDRA_INSTALL_DIR="$GHIDRA_COPY" "$RARE/tools/build-module.sh" \
	--standard --name GhidraSPU "$GHIDRA_COPY" \
	"$RARE/community/AV-Ghidra-SLEIGH-IBM-CellSPU" "$OUT_DIR/artifacts" \
	2>&1 | tee "$OUT_DIR/build.log"; then
	fail "Cell SPU extension build failed; see $OUT_DIR/build.log"
fi

extension_zip=$(find "$OUT_DIR/artifacts" -maxdepth 1 -type f -name "ghidra_${GHIDRA_VERSION}_PUBLIC_*_GhidraSPU.zip" -print -quit)
[[ -n $extension_zip ]] || fail 'official build completed without producing the expected extension zip'
extension_sha=$(sha256sum "$extension_zip" | awk '{print $1}')
[[ $extension_sha == "$EXTENSION_SHA256" ]] || fail "extension artifact hash mismatch: expected $EXTENSION_SHA256, got $extension_sha"
mkdir -p "$WORK/extension"
unzip -q "$extension_zip" -d "$WORK/extension"
cp -a "$WORK/extension/GhidraSPU" "$GHIDRA_COPY/Ghidra/Processors/GhidraSPU"

cp "$SPU_IMAGE" "$WORK/workload.bin"
mkdir -p "$WORK/project"
if ! "$GHIDRA_COPY/support/analyzeHeadless" "$WORK/project" lbpk-spu \
	-import "$WORK/workload.bin" -loader BinaryLoader \
	-processor SPU:BE:32:default -noanalysis \
	-scriptPath "$RARE/community/AV-Ghidra-SLEIGH-IBM-CellSPU/test" \
	-preScript RawEntry.java \
	-postScript RealCheck.java "$OUT_DIR/outputs/summary.txt" \
	"$OUT_DIR/outputs/listing.txt" "$OUT_DIR/outputs/decomp.txt" 60 \
	-overwrite >"$OUT_DIR/headless.log" 2>&1; then
	tail -80 "$OUT_DIR/headless.log" >&2
	fail "headless SPU import/decompilation failed; see $OUT_DIR/headless.log"
fi

grep -q "language: SPU:BE:32:default" "$OUT_DIR/outputs/summary.txt" || fail 'unexpected processor language in result'
grep -q 'decompile: 1 ok, 0 failed, 0 timed out' "$OUT_DIR/outputs/summary.txt" || fail 'the workload entry did not decompile successfully'

LBPK_PROBE_OUT="$OUT_DIR" LBPK_PROBE_EXT_SHA="$extension_sha" \
LBPK_PROBE_JAVA="$java_banner" LBPK_PROBE_GHIDRA="$ghidra_version" \
python3 - <<'PY'
import json
import os
from pathlib import Path

out = Path(os.environ["LBPK_PROBE_OUT"])
summary = (out / "outputs/summary.txt").read_text()
manifest = {
    "schema": 1,
    "ghidra_version": os.environ["LBPK_PROBE_GHIDRA"],
    "java": os.environ["LBPK_PROBE_JAVA"],
    "ghidra_rare_commit": "430a2e3d7e955e49eb54fa4114988d6a7fb95bde",
    "cell_spu_module_commit": "a2efc11569d4a80511416fadaafdbeed15fc81b0",
    "cell_spu_module_license": "Apache-2.0",
    "extension_sha256": os.environ["LBPK_PROBE_EXT_SHA"],
    "workload_fingerprint": "DA9ECAE554356967",
    "workload_bytes": 2320,
    "workload_sha256": "be6d0dbb5e93916b216c0b3448cf14d6c3c04d996cea66134b201330a2bc159c",
    "summary": summary.splitlines(),
    "outputs": [
        "outputs/summary.txt", "outputs/listing.txt", "outputs/decomp.txt",
        "build.log", "headless.log"
    ],
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY

cat "$OUT_DIR/outputs/summary.txt"
printf '\nDiagnostic outputs: %s\n' "$OUT_DIR"
