#!/usr/bin/env python3
"""Aggregate SPU lift ranges and byte-decode coverage without semantic claims.

Consumes the registered SPU images and saved lift reports. ELF coverage is
measured only over file-backed executable sections. Raw jobs are scanned as
whole blobs because their code/data boundaries are unknown. This tool reports
decoder recognition, not reachability, semantic understanding, or equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from inventory_spu import fnv1a64, load_json, report_path  # type: ignore  # noqa: E402
from verify_spu_decode import analyze  # type: ignore  # noqa: E402

SCHEMA = "lbpk.spu-structural-coverage.v1"


def _function_range_summary(lift: Any) -> dict[str, Any]:
    rows = lift.get("functions", []) if isinstance(lift, dict) else []
    if not isinstance(rows, list):
        return {"reported_range_count": None, "valid_range_count": 0,
                "span_bytes_sum": 0, "range_union_bytes": 0,
                "invalid_range_count": 0}

    intervals: list[tuple[int, int]] = []
    invalid = 0
    span_sum = 0
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) < 2:
            invalid += 1
            continue
        try:
            start, end = int(row[0]), int(row[1])
        except (TypeError, ValueError):
            invalid += 1
            continue
        if start < 0 or end <= start:
            invalid += 1
            continue
        intervals.append((start, end))
        span_sum += end - start

    union = 0
    if intervals:
        intervals.sort()
        start, end = intervals[0]
        for next_start, next_end in intervals[1:]:
            if next_start <= end:
                end = max(end, next_end)
            else:
                union += end - start
                start, end = next_start, next_end
        union += end - start
    return {
        "reported_range_count": len(rows),
        "valid_range_count": len(intervals),
        "span_bytes_sum": span_sum,
        "range_union_bytes": union,
        "overlap_bytes": span_sum - union,
        "invalid_range_count": invalid,
    }


def _decode_summary(decode: dict[str, Any], kind: str) -> dict[str, Any]:
    summary = decode["summary"]
    if kind == "elf":
        scanned = int(summary["bytes_scanned"])
        decoded = int(summary["decoded_instruction_count"])
        unknown = int(summary["undecoded_word_count"])
        aligned = decoded * 4 + unknown * 4
        return {
            "basis": "file_backed_executable_sections",
            "executable_section_count": int(summary["executable_section_count"]),
            "bytes_scanned": scanned,
            "aligned_instruction_bytes": aligned,
            "decoded_instruction_count": decoded,
            "undecoded_word_count": unknown,
            "trailing_bytes": max(0, scanned - aligned),
            "decoded_word_percent": round(100 * decoded / (decoded + unknown), 6)
            if decoded + unknown else None,
            "code_data_boundary_known": True,
        }
    scanned = int(summary["bytes_scanned"])
    decoded = int(summary["decoded_instruction_count"])
    unknown = int(summary["undecoded_word_count"])
    aligned = decoded * 4 + unknown * 4
    return {
        "basis": "whole_raw_blob_code_data_boundary_unknown",
        "blob_bytes": scanned,
        "aligned_instruction_bytes": aligned,
        "decoded_instruction_count": decoded,
        "undecoded_word_count": unknown,
        "trailing_bytes": max(0, scanned - aligned),
        "decoded_word_percent": round(100 * decoded / (decoded + unknown), 6)
        if decoded + unknown else None,
        "code_data_boundary_known": False,
    }


def _summary_by_kind(images: list[dict[str, Any]], kind: str) -> dict[str, Any]:
    subset = [row for row in images if row["kind"] == kind]
    scanned_key = "bytes_scanned" if kind == "elf" else "blob_bytes"
    scanned = sum(int(row["decode"][scanned_key]) for row in subset)
    decoded = sum(int(row["decode"]["decoded_instruction_count"]) for row in subset)
    unknown = sum(int(row["decode"]["undecoded_word_count"]) for row in subset)
    return {
        "image_count": len(subset),
        "hash_verified_images": sum(bool(row["identity"]["hash_verified"]) for row in subset),
        "lifter_reported_ranges": sum(int(row["lifter_ranges"]["reported_range_count"] or 0)
                                      for row in subset),
        "registry_registered_entries": sum(int(row["registry_registered_entries"] or 0)
                                            for row in subset),
        "lifter_reported_range_union_bytes": sum(int(row["lifter_ranges"]["range_union_bytes"])
                                                  for row in subset),
        "decode_basis": "file_backed_executable_sections" if kind == "elf"
        else "whole_raw_blob_code_data_boundary_unknown",
        "scanned_bytes": scanned,
        "decoded_instruction_count": decoded,
        "undecoded_word_count": unknown,
        "decoded_word_percent": round(100 * decoded / (decoded + unknown), 6)
        if decoded + unknown else None,
        "boundary_note": "ELF metrics exclude non-executable sections."
        if kind == "elf" else "Full blob scanned; this is not executable-code coverage.",
    }


def build_report(root: Path, registry_path: Path | None = None) -> dict[str, Any]:
    root = root.resolve()
    registry_path = (registry_path or root / "registry/spu.json").resolve()
    if not registry_path.is_relative_to(root):
        raise ValueError("SPU registry must be inside the repository root")
    registry = load_json(registry_path)
    annotations_path = root / "registry/spu_annotations.json"
    annotations_doc = load_json(annotations_path) if annotations_path.is_file() else {}
    annotations = annotations_doc.get("annotations", {})
    if not isinstance(annotations, dict):
        annotations = {}
    records = registry.get("programs")
    if not isinstance(records, list):
        raise ValueError("SPU registry must contain a programs array")

    images: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        fp = str(record.get("fingerprint", "")).upper()
        if not fp or fp in seen:
            raise ValueError("SPU registry contains an empty or duplicate fingerprint")
        seen.add(fp)
        source_value = record.get("source")
        if not isinstance(source_value, str) or not source_value:
            raise ValueError(f"SPU image {fp} has no source path")
        source = (root / source_value).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            raise ValueError(f"SPU image source missing or outside repository: {source_value}")
        data = source.read_bytes()
        expected_size = record.get("size")
        expected_fnv = fp
        expected_sha = record.get("sha256")
        if len(data) != expected_size or fnv1a64(data) != expected_fnv:
            raise ValueError(f"SPU image identity mismatch for fingerprint {fp}")
        actual_sha = hashlib.sha256(data).hexdigest()
        if expected_sha and actual_sha.lower() != str(expected_sha).lower():
            raise ValueError(f"SPU SHA-256 mismatch for fingerprint {fp}")

        kind = str(record.get("kind", "unknown"))
        if kind not in {"elf", "raw_job"}:
            raise ValueError(f"unsupported SPU artifact kind for fingerprint {fp}: {kind}")
        decode = analyze(data, fp, actual_sha, scan_raw_blob=(kind == "raw_job"))
        lift_file = report_path(root, record)
        lift = load_json(lift_file) if lift_file and lift_file.is_file() else {}
        ranges = _function_range_summary(lift)
        images.append({
            "fingerprint": fp,
            "kind": kind,
            "registry_registered_entries": record.get("registered_entries"),
            "semantic_classification": annotations.get(fp, {
                "domain": "unknown", "confidence": "unclassified"
            }),
            "identity": {"size_bytes": len(data), "sha256": actual_sha,
                         "hash_verified": True},
            "lifter_ranges": ranges,
            "lifter_report_present": bool(lift_file and lift_file.is_file()),
            "decode": _decode_summary(decode, kind),
            "interpretation_limits": [
                "Decoder recognition does not establish semantic understanding or reachability.",
                "Raw-job scans do not distinguish code from data.",
                "Lifter ranges are not merged with decode-byte totals.",
            ],
        })

    images.sort(key=lambda row: (row["kind"], row["fingerprint"]))
    return {
        "schema": SCHEMA,
        "tool": "tools/audit_spu_structural_coverage.py",
        "inputs": {"registry": str(registry_path.relative_to(root)),
                   "registry_sha256": hashlib.sha256(registry_path.read_bytes()).hexdigest()},
        "definitions": {
            "lifter_ranges": "Function spans emitted by saved SPU lift reports; not semantic labels.",
            "elf_decode": "Words decoded in file-backed SHF_EXECINSTR sections only.",
            "raw_decode": "Whole raw artifact scan; no code/data boundary is asserted.",
        },
        "summary": {
            "registered_image_count": len(images),
            "identity_verified_count": sum(bool(row["identity"]["hash_verified"]) for row in images),
            "elf": _summary_by_kind(images, "elf"),
            "raw_job": _summary_by_kind(images, "raw_job"),
            "semantic_classified_images": sum(
                row["semantic_classification"].get("domain", "unknown") != "unknown"
                for row in images if isinstance(row["semantic_classification"], dict)
            ),
        },
        "images": images,
    }


def validate_output_path(root: Path, output: Path) -> Path:
    root, output = root.resolve(), output.resolve()
    if not output.is_relative_to(root):
        raise ValueError("private SPU coverage report must be under ROOT/build")
    relative = output.relative_to(root)
    if len(relative.parts) < 3 or relative.parts[0] != "build" or relative.parts[1] not in {
        "private", "analysis"
    }:
        raise ValueError("SPU coverage report must be under ROOT/build/private or ROOT/build/analysis")
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--registry", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    output = args.output or root / "build/analysis/spu_structural_coverage.json"
    try:
        output = validate_output_path(root, output)
        report = build_report(root, args.registry)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(2, f"audit_spu_structural_coverage: {exc}\n")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = report["summary"]
    print(json.dumps({
        "output": str(output),
        "images": summary["registered_image_count"],
        "identity_verified": summary["identity_verified_count"],
        "elf_decode": summary["elf"],
        "raw_decode": summary["raw_job"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
