#!/usr/bin/env python3
"""Correlate exact saved Ghidra SPU function ranges with decoder coverage.

This does not promote linear decoder matches to code. ELF images are bounded
by SHF_EXECINSTR; raw jobs remain whole-blob scans with unknown code/data
boundaries. The report keeps function-body bytes, locally decoded bytes, and
undecoded words as separate intersecting evidence sets.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from inventory_spu import fnv1a64  # type: ignore  # noqa: E402
from verify_spu_decode import analyze  # type: ignore  # noqa: E402


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if start < 0 or end <= start:
            raise ValueError("address ranges must be nonempty and nonnegative")
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def size(ranges: Iterable[tuple[int, int]]) -> int:
    return sum(end - start for start, end in ranges)


def intersect(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    i = j = 0
    while i < len(a) and j < len(b):
        start, end = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if start < end:
            out.append((start, end))
        if a[i][1] <= b[j][1]:
            i += 1
        else:
            j += 1
    return out


def read_function_ranges(path: Path) -> list[tuple[int, int]]:
    with path.open(newline="", encoding="utf-8") as f:
        rows = csv.DictReader(f, delimiter="\t")
        required = {"entry_exec", "range_min", "range_max"}
        if not rows.fieldnames or not required.issubset(rows.fieldnames):
            raise ValueError(f"Ghidra range export lacks columns {sorted(required)}: {path}")
        ranges = []
        for row in rows:
            if row["entry_exec"] != "1":
                continue
            start, end = int(row["range_min"], 16), int(row["range_max"], 16) + 1
            if end <= start:
                raise ValueError(f"invalid Ghidra function range in {path}")
            ranges.append((start, end))
    return merge_ranges(ranges)


def read_function_entries(path: Path) -> set[int]:
    with path.open(newline="", encoding="utf-8") as f:
        rows = csv.DictReader(f, delimiter="\t")
        required = {"entry", "entry_exec"}
        if not rows.fieldnames or not required.issubset(rows.fieldnames):
            raise ValueError(f"Ghidra range export lacks columns {sorted(required)}: {path}")
        return {int(row["entry"], 16) for row in rows if row["entry_exec"] == "1"}


def classify_image(data: bytes, kind: str, body_ranges: list[tuple[int, int]],
                   fingerprint: str, sha: str, entry_offset: int | None = None,
                   function_entries: set[int] | None = None) -> dict[str, Any]:
    decode = analyze(data, fingerprint, sha, scan_raw_blob=(kind == "raw_job"))
    scan_ranges = merge_ranges(
        (int(section["address"]), int(section["address"]) + int(section["aligned_bytes_scanned"]))
        for section in decode["sections"] if section["aligned_bytes_scanned"]
    )
    unknown_ranges = merge_ranges(
        (int(row["address"]), int(row["address"]) + int(row["size_bytes"]))
        for section in decode["sections"] for row in section["undecoded_ranges"]
        if int(row["size_bytes"]) >= 4
    )
    unknown_ranges = intersect(scan_ranges, unknown_ranges)
    decoded_ranges: list[tuple[int, int]] = []
    for scan_start, scan_end in scan_ranges:
        cursor = scan_start
        for unknown_start, unknown_end in unknown_ranges:
            if unknown_end <= cursor or unknown_start >= scan_end:
                continue
            if cursor < unknown_start:
                decoded_ranges.append((cursor, unknown_start))
            cursor = max(cursor, unknown_end)
        if cursor < scan_end:
            decoded_ranges.append((cursor, scan_end))
    decoded_ranges = merge_ranges(decoded_ranges)
    body_in_scan = intersect(body_ranges, scan_ranges)
    body_decoded = intersect(body_in_scan, decoded_ranges)
    body_unknown = intersect(body_in_scan, unknown_ranges)
    return {
        "fingerprint": fingerprint,
        "kind": kind,
        "scanned_bytes": size(scan_ranges),
        "ghidra_function_body_union_bytes": size(body_ranges),
        "body_bytes_inside_scan": size(body_in_scan),
        "decoded_bytes": size(decoded_ranges),
        "undecoded_word_bytes": size(unknown_ranges),
        "decoded_bytes_inside_function_bodies": size(body_decoded),
        "undecoded_bytes_inside_function_bodies": size(body_unknown),
        "decoded_bytes_outside_function_bodies": size(decoded_ranges) - size(body_decoded),
        "undecoded_bytes_outside_function_bodies": size(unknown_ranges) - size(body_unknown),
        "decode_basis": "SHF_EXECINSTR" if kind == "elf" else "whole_blob_code_data_unknown",
        "entry_offset": entry_offset,
        "entry_exact_ghidra_function_match": entry_offset is not None and entry_offset in (function_entries or set()),
        "entry_inside_ghidra_function_body": entry_offset is not None and any(
            start <= entry_offset < end for start, end in body_ranges),
    }


def build_report(root: Path, registry_path: Path, range_manifest: Path) -> dict[str, Any]:
    root = root.resolve()
    registry_path, range_manifest = registry_path.resolve(), range_manifest.resolve()
    registry_doc = json.loads(registry_path.read_text(encoding="utf-8"))
    manifest = json.loads(range_manifest.read_text(encoding="utf-8"))
    actual_registry_sha = sha256(registry_path)
    if manifest.get("registry_sha256") != actual_registry_sha:
        raise ValueError("Ghidra range manifest registry SHA-256 mismatch")
    records = registry_doc.get("programs")
    results = manifest.get("results")
    if not isinstance(records, list) or not isinstance(results, list):
        raise ValueError("SPU registry or Ghidra range manifest has invalid structure")
    by_fp = {str(row.get("fingerprint", "")).upper(): row for row in results}
    if len(by_fp) != len(results) or set(by_fp) != {
        str(row.get("fingerprint", "")).upper() for row in records
    }:
        raise ValueError("Ghidra range manifest fingerprints do not exactly match the registry")
    images = []
    for row in records:
        fp = str(row["fingerprint"]).upper()
        exported = by_fp[fp]
        if exported.get("status") != "ok" or not exported.get("ranges"):
            raise ValueError(f"Ghidra function-range export is incomplete for {fp}")
        image_path = (root / row["source"]).resolve()
        if not image_path.is_relative_to(root):
            raise ValueError(f"SPU image path escapes repository for {fp}")
        data = image_path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != row.get("size") or fnv1a64(data) != fp:
            raise ValueError(f"SPU image identity mismatch for {fp}")
        if row.get("sha256") and row["sha256"].lower() != digest:
            raise ValueError(f"SPU SHA-256 mismatch for {fp}")
        range_file = Path(exported["ranges"]).resolve()
        body = read_function_ranges(range_file)
        entry_offset = None
        if row["kind"] == "elf":
            if len(data) < 28 or data[:4] != b"\x7fELF" or data[4:6] != b"\x01\x02":
                raise ValueError(f"SPU ELF header is invalid for {fp}")
            entry_offset = struct.unpack_from(">I", data, 24)[0]
        elif isinstance(row.get("entry"), int) and row["entry"] >= 0:
            entry_offset = row["entry"]
        function_entries = read_function_entries(range_file)
        if entry_offset is not None and entry_offset >= len(data):
            raise ValueError(f"SPU entry offset exceeds image for {fp}")
        images.append(classify_image(data, str(row["kind"]), body, fp, digest,
                                     entry_offset, function_entries) | {
            "image_sha256": digest,
            "range_export_sha256": sha256(range_file),
        })
    images.sort(key=lambda x: (x["kind"], x["fingerprint"]))
    totals: dict[str, dict[str, int]] = {}
    for kind in ("elf", "raw_job"):
        group = [row for row in images if row["kind"] == kind]
        fields = ("scanned_bytes", "ghidra_function_body_union_bytes", "body_bytes_inside_scan",
                  "decoded_bytes", "undecoded_word_bytes", "decoded_bytes_inside_function_bodies",
                  "undecoded_bytes_inside_function_bodies", "decoded_bytes_outside_function_bodies",
                  "undecoded_bytes_outside_function_bodies")
        totals[kind] = {field: sum(row[field] for row in group) for field in fields}
        totals[kind]["images"] = len(group)
        entry_rows = [row for row in group if row["entry_offset"] is not None]
        totals[kind]["entry_offset_present_images"] = len(entry_rows)
        totals[kind]["entry_exact_ghidra_function_matches"] = sum(
            row["entry_exact_ghidra_function_match"] for row in entry_rows)
        totals[kind]["entry_inside_ghidra_function_bodies"] = sum(
            row["entry_inside_ghidra_function_body"] for row in entry_rows)
    return {
        "schema": "lbpk.spu-body-decode-correlation.v1",
        "inputs": {"registry_sha256": actual_registry_sha,
                   "range_manifest_sha256": sha256(range_manifest)},
        "totals": totals,
        "limitations": [
            "Ghidra function bodies are structural ranges, not semantic comprehension.",
            "Decoder-valid bytes outside function bodies are candidates, not confirmed code.",
            "Raw-job bytes outside bodies may be code, data, padding, or undiscovered functions.",
            "Undecoded raw words outside bodies are not classified as data.",
        ],
        "images": images,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=ROOT)
    p.add_argument("--registry", type=Path, default=ROOT / "registry/spu.json")
    p.add_argument("--range-manifest", type=Path, required=True,
                   help="private JSON manifest returned by the batched Ghidra range export")
    p.add_argument("--output", type=Path, default=ROOT / "build/private/spu_body_decode_correlation.json")
    a = p.parse_args(argv)
    root, output = a.root.resolve(), a.output.resolve()
    if not output.is_relative_to(root / "build/private"):
        p.error("report must be written under ROOT/build/private")
    try:
        report = build_report(root, a.registry, a.range_manifest)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
        p.error(str(e))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), "totals": report["totals"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
