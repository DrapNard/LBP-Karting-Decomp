#!/usr/bin/env python3
"""Validated extraction and lifting for raw SPURS job images.

SPURS jobs can be raw local-store images embedded in the EBOOT or loaded from
game data. They are not SPU ELF files, so the ELF image discovery pipeline does
not see them. Runtime dumps use spujob_<FNV64>_<size>.bin and can be ingested
after their code/data layout has been reviewed and recorded in the registry.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def fnv1a64(data: bytes) -> int:
    value = 1469598103934665603
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


def exact_occurrences(haystack: bytes, needle: bytes) -> list[int]:
    if not needle:
        return []
    result: list[int] = []
    cursor = 0
    while True:
        offset = haystack.find(needle, cursor)
        if offset < 0:
            return result
        result.append(offset)
        cursor = offset + 1


def inspect_runtime_dump(path: Path, data: bytes, eboot: bytes,
                         registered_fingerprints: set[str]) -> dict:
    match = re.fullmatch(r"spujob_([0-9A-Fa-f]{16})_(\d+)\.bin", path.name)
    if not match:
        raise ValueError(f"not a canonical SPURS job dump name: {path.name}")
    named_fp, named_size = match.group(1).upper(), int(match.group(2))
    actual_fp = f"{fnv1a64(data):016X}"
    if len(data) != named_size or actual_fp != named_fp:
        return {"file": path.name, "status": "invalid", "named_fingerprint": named_fp,
                "actual_fingerprint": actual_fp, "named_size": named_size, "actual_size": len(data)}
    offsets = exact_occurrences(eboot, data)
    is_elf = data.startswith(b"\x7fELF")
    if is_elf:
        kind = "embedded_spu_elf" if offsets else "dynamic_or_relocated_spu_elf"
    else:
        kind = "embedded_raw_spurs_job" if offsets else "dynamic_or_relocated_raw_spurs_job"
    return {"file": path.name, "fingerprint": actual_fp, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "kind": kind,
            "source_offsets": offsets, "registered": actual_fp in registered_fingerprints,
            "status": "registered" if actual_fp in registered_fingerprints else "unregistered_candidate"}


def verify_image(record: dict, data: bytes) -> None:
    expected_fp = int(record["fingerprint"], 16)
    expected_size = int(record["size"])
    if len(data) != expected_size:
        raise ValueError(f"{record['label']}: expected {expected_size} bytes, got {len(data)}")
    if fnv1a64(data) != expected_fp:
        raise ValueError(f"{record['label']}: runtime FNV fingerprint mismatch")
    expected_sha = record.get("sha256")
    actual_sha = hashlib.sha256(data).hexdigest()
    if expected_sha and actual_sha.lower() != expected_sha.lower():
        raise ValueError(f"{record['label']}: SHA-256 mismatch")


def extract_image(record: dict, eboot: bytes, dump_root: Path | None = None) -> tuple[bytes, str]:
    """Resolve one registry entry from pinned EBOOT bytes or an exact runtime dump."""
    expected_fp = int(record["fingerprint"], 16)
    dump_candidates: list[Path] = []
    if dump_root and dump_root.is_dir():
        dump_candidates.extend(sorted(dump_root.glob(f"spujob_{expected_fp:016X}_*.bin")))
        dump_candidates.extend(sorted(dump_root.glob(f"recovered_{expected_fp:016X}_*.bin")))
    if record.get("source_dump"):
        dump_candidates.insert(0, (ROOT / record["source_dump"]).resolve())
    offset = record.get("source_offset")
    size = int(record["size"])
    if offset is not None:
        data = eboot[offset:offset + size]
        if len(data) != size:
            raise ValueError(f"{record['label']}: EBOOT source offset is out of range: 0x{offset:X}")
        verify_image(record, data)
        for path in dump_candidates:
            if not path.is_file():
                continue
            dumped = path.read_bytes()
            verify_image(record, dumped)
            if dumped != data:
                raise ValueError(f"{record['label']}: runtime dump differs from pinned EBOOT bytes")
        return data, f"EBOOT+0x{offset:X}"
    for path in dump_candidates:
        if not path.is_file():
            continue
        data = path.read_bytes()
        verify_image(record, data)
        return data, f"runtime-dump:{path}"

    expected_sha = record.get("sha256", "").lower()
    matches = []
    # Fingerprint check is deliberately performed after the size-bounded scan;
    # registry inputs are reviewed and this path is only for dynamic dumps.
    for candidate in (dump_root.glob("spujob_*_*.bin") if dump_root and dump_root.is_dir() else []):
        data = candidate.read_bytes()
        if len(data) == size and fnv1a64(data) == expected_fp:
            matches.append((candidate, data))
    if len(matches) == 1:
        verify_image(record, matches[0][1])
        return matches[0][1], f"runtime-dump:{matches[0][0]}"
    if len(matches) > 1:
        hashes = {hashlib.sha256(data).hexdigest() for _, data in matches}
        if len(hashes) != 1:
            raise ValueError(f"{record['label']}: ambiguous dumps share an FNV fingerprint")
        verify_image(record, matches[0][1])
        return matches[0][1], f"runtime-dumps:{len(matches)} identical copies"
    raise ValueError(f"{record['label']}: no exact EBOOT source or matching runtime dump")


def normalize_includes(path: Path) -> None:
    text = path.read_text(errors="replace")
    text = re.sub(r'#include "(?:\.\./)+runtime/spu/([^\"]+)"', r'#include "\1"', text)
    path.write_text(text)


def reviewed_call_targets(record: dict, report: dict) -> list[int]:
    """Return direct-call roots only when they fit the reviewed code range."""
    if not record.get("lift_call_targets"):
        return []
    code_end = int(record["code_end"], 0)
    targets = sorted({int(x) for x in report.get("call_targets", [])})
    invalid = [target for target in targets
               if target & 3 or target < 0 or target >= code_end]
    if invalid:
        raise ValueError(f"{record['label']}: call targets outside reviewed code range: "
                         + ", ".join(f"0x{x:X}" for x in invalid))
    return targets


def reviewed_entry_roots(record: dict, report: dict) -> list[int]:
    """Return in-image call/branch destinations that need dispatcher entries."""
    if not record.get("lift_call_targets"):
        return []
    code_end = int(record["code_end"], 0)
    roots = set(reviewed_call_targets(record, report))
    for raw_target in report.get("branch_targets", []):
        target = int(raw_target)
        if target & 3:
            raise ValueError(f"{record['label']}: unaligned branch target 0x{target:X}")
        if 0 <= target < code_end:
            roots.add(target)
    return sorted(roots)


def validate_call_target_entries(label: str, targets: list[int], report: dict) -> None:
    starts = {int(row[0]) for row in report.get("functions", [])}
    missing = sorted(set(targets) - starts)
    if missing:
        raise ValueError(f"{label}: lifted call-target entries missing: "
                         + ", ".join(f"0x{x:X}" for x in missing))


def registration_source(record: dict) -> str:
    label = record["label"]
    fp = record["fingerprint"]
    image_id = record["image_id"]
    name = record.get("name", f"LBPK raw SPURS {label}")
    prefix = f"lbpk_{label}"
    return f'''#include <stdio.h>
#include <stdlib.h>
#include "spu_workload.h"

extern void spu_begin_image(int image_id);
extern void {prefix}_spu_recomp_register(void);
extern void {prefix}_spu_func_00000000(spu_context*);

void lbpk_register_spu_{label}(void)
{{
    spu_begin_image({image_id});
    {prefix}_spu_recomp_register();
    spu_workload_register_img(0x{fp}ULL, {prefix}_spu_func_00000000,
                              {image_id}, "{name}");
    spu_begin_image(0);
    int id = 0;
    if (spu_workload_find_img(0x{fp}ULL, &id) != {prefix}_spu_func_00000000 ||
        id != {image_id}) {{
        fprintf(stderr, "[LBPK SPU] {label} registration failed\\n");
        abort();
    }}
}}
'''


def build_job(record: dict, *, eboot_path: Path | None = None,
              dump_root: Path | None = None, output_root: Path | None = None,
              lifter: Path | None = None,
              registration_root: Path | None = None) -> dict:
    if not re.fullmatch(r"job_[a-z][a-z0-9_]*", record.get("label", "")):
        raise ValueError("raw job label must use job_<lowercase-name>")
    if not record.get("code_end"):
        raise ValueError(f"{record['label']}: code_end must be reviewed before lifting")
    eboot_path = eboot_path or ROOT / "game/USRDIR/EBOOT.elf"
    dump_root = dump_root or ROOT / "dumps/spu"
    output_root = output_root or ROOT / "generated/spu_raw"
    lifter = lifter or ROOT / "ps3recomp/tools/spu_lifter.py"
    registration_root = registration_root or ROOT
    eboot = eboot_path.read_bytes()
    data, provenance = extract_image(record, eboot, dump_root)
    output_root.mkdir(parents=True, exist_ok=True)
    image = output_root / "images" / f"job_{record['fingerprint']}.bin"
    image.parent.mkdir(parents=True, exist_ok=True)
    image.write_bytes(data)

    label = record["label"]
    out = output_root / label
    out.mkdir(parents=True, exist_ok=True)
    # Generate into a private staging directory. In particular, the optional
    # second lift pass below must never leave a half-written C file in the
    # currently working generated tree if validation fails.
    import tempfile
    with tempfile.TemporaryDirectory(prefix=f".{label}-", dir=output_root) as tmp:
        stage = Path(tmp)
        report_path = stage / "report.json"
        args = [sys.executable, str(lifter), str(image), "--base", "0x0",
                "--code-end", record["code_end"], "--symbol-prefix", f"lbpk_{label}_",
                "--header-name", f"{label}.h", "--source-name", f"{label}.c",
                "--report", str(report_path), "--output", str(stage)]
        roots: set[int] = set()
        for _ in range(16):
            lift_args = args + (["--extra-funcs", ",".join(hex(x) for x in sorted(roots))]
                                if roots else [])
            subprocess.run(lift_args, check=True)
            report = json.loads(report_path.read_text())
            discovered = set(reviewed_entry_roots(record, report))
            starts = {int(row[0]) for row in report.get("functions", [])}
            missing = discovered - starts
            if not missing:
                validate_call_target_entries(label, sorted(discovered), report)
                break
            roots.update(missing)
        else:
            raise ValueError(f"{label}: entry-point closure did not converge after 16 lifts")
        source, header = stage / f"{label}.c", stage / f"{label}.h"
        normalize_includes(source)
        normalize_includes(header)
        entry = f"lbpk_{label}_spu_func_00000000"
        if entry not in source.read_text(errors="replace") or entry not in header.read_text(errors="replace"):
            raise ValueError(f"{label}: lifted entrypoint missing")
        if report.get("unsupported"):
            raise ValueError(f"{label}: unsupported SPU instructions: {report['unsupported']}")
        # Move only validated files into the output tree.
        for name in (f"{label}.c", f"{label}.h", "report.json"):
            (stage / name).replace(out / name)
    registration = registration_root / "src/hle" / f"spu_{label}.c"
    registration.parent.mkdir(parents=True, exist_ok=True)
    registration.write_text(registration_source({**record, "label": f"{label}"}))
    return {"label": label, "fingerprint": record["fingerprint"], "size": len(data),
            "source": provenance, "source_offset": record.get("source_offset"),
            "code_end": record["code_end"], "functions": len(report.get("functions", [])),
            "call_targets": len(report.get("call_targets", [])),
            "entry_roots": len(reviewed_entry_roots(record, report)),
            "unsupported": report.get("unsupported", {})}


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("label", help="registry label, e.g. job_n")
    parser.add_argument("--registry", type=Path, default=ROOT / "registry/generated_patches.json")
    args = parser.parse_args()
    registry = json.loads(args.registry.read_text())
    records = [job for job in registry["spu_raw_jobs"] if job["label"] == args.label]
    if len(records) != 1:
        parser.error(f"registry must contain exactly one entry for {args.label}")
    print(json.dumps(build_job(records[0]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
