#!/usr/bin/env python3
"""Emit a compact, hash-verified inventory of registered LBPK SPU images.

This consumes the factual registry and lift reports already produced by the
extraction/lifting pipeline. It deliberately does not infer a job's semantic
role from its instructions or from whether it has been observed at runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


def fnv1a64(data: bytes) -> str:
    value = 1469598103934665603
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016X}"


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read JSON {path}: {exc}") from exc


def report_path(root: Path, record: dict[str, Any]) -> Path | None:
    fp = str(record["fingerprint"]).upper()
    if record.get("kind") == "raw_job":
        label = record.get("label")
        if label:
            return root / "generated/spu_raw" / str(label) / "report.json"
    if record.get("kind") == "elf":
        multi = root / "generated/spu_multi" / f"multi_{fp.lower()}" / "report.json"
        if multi.is_file():
            return multi
        source = (root / str(record.get("source", ""))).resolve()
        lift_report = source.parent / "lift.json"
        return lift_report if lift_report.is_file() else None
    return None


def inventory(root: Path, registry_path: Path,
              annotations_path: Path | None = None) -> dict[str, Any]:
    registry = load_json(registry_path)
    records = registry.get("programs")
    if not isinstance(records, list):
        raise ValueError(f"{registry_path}: expected a 'programs' array")

    annotations: dict[str, Any] = {}
    if annotations_path and annotations_path.exists():
        annotations = load_json(annotations_path).get("annotations", {})

    images: list[dict[str, Any]] = []
    seen: set[str] = set()
    for record in records:
        fp = str(record.get("fingerprint", "")).upper()
        if not re.fullmatch(r"[0-9A-F]{16}", fp):
            raise ValueError(f"invalid SPU fingerprint in registry row: {record!r}")
        if fp in seen:
            raise ValueError(f"duplicate SPU fingerprint in registry: {fp}")
        seen.add(fp)

        rel_source = record.get("source")
        source = (root / rel_source).resolve() if rel_source else None
        exists = bool(source and source.is_file())
        data = source.read_bytes() if exists and source else b""
        actual_fp = fnv1a64(data) if exists else None
        actual_sha = hashlib.sha256(data).hexdigest() if exists else None
        actual_size = len(data) if exists else None
        hash_ok = bool(exists and actual_fp == fp
                       and actual_size == record.get("size")
                       and (not record.get("sha256")
                            or actual_sha == str(record["sha256"]).lower()))

        lift_file = report_path(root, record)
        lift = load_json(lift_file) if lift_file else {}
        function_ranges = lift.get("functions", []) if isinstance(lift, dict) else []
        function_count = len(function_ranges) if isinstance(function_ranges, list) else None
        call_targets = lift.get("call_targets", []) if isinstance(lift, dict) else []
        branch_targets = lift.get("branch_targets", []) if isinstance(lift, dict) else []

        annotation = annotations.get(fp, {})
        code_end = record.get("code_end")
        code_bytes = None
        if code_end is not None:
            try:
                code_bytes = int(str(code_end), 0)
            except ValueError:
                pass

        if not exists:
            status = "source_missing"
        elif not hash_ok:
            status = "source_mismatch"
        elif not record.get("registered", False):
            status = "unregistered"
        else:
            status = "verified_registered"

        images.append({
            "fingerprint": fp,
            "kind": record.get("kind", "unknown"),
            "label": record.get("label"),
            "image_id": record.get("image_id"),
            "entry": record.get("entry"),
            "size_bytes": record.get("size"),
            "sha256": record.get("sha256"),
            "source": rel_source,
            "source_offset": record.get("source_offset"),
            "provenance": {
                "source_present": exists,
                "hash_verified": hash_ok,
                "confidence": "high" if hash_ok else ("unknown" if not exists else "mismatch"),
            },
            "registration": {
                "registered": bool(record.get("registered", False)),
                "status": status,
                "lift_status": record.get("lift_status"),
                "registered_entries": record.get("registered_entries"),
                "aliases": record.get("aliases", []),
            },
            "lift": {
                "report": str(lift_file.relative_to(root)) if lift_file else None,
                "detected_function_ranges": function_count,
                "call_targets": len(call_targets) if isinstance(call_targets, list) else None,
                "branch_targets": len(branch_targets) if isinstance(branch_targets, list) else None,
                "unsupported_instruction_kinds": len(lift.get("unsupported", {}))
                if isinstance(lift, dict) and isinstance(lift.get("unsupported", {}), dict) else None,
            },
            "code_bytes": code_bytes,
            "semantic_classification": {
                "name": annotation.get("name"),
                "domain": annotation.get("domain", "unknown"),
                "confidence": annotation.get("confidence", "unclassified"),
                "notes": annotation.get("notes", []),
            },
            "observed_artifact": {
                "size_bytes": actual_size,
                "fnv1a64": actual_fp,
                "sha256": actual_sha,
            },
        })

    images.sort(key=lambda item: item["fingerprint"])
    statuses: dict[str, int] = {}
    kinds: dict[str, int] = {}
    for item in images:
        status = item["registration"]["status"]
        kind = str(item["kind"])
        statuses[status] = statuses.get(status, 0) + 1
        kinds[kind] = kinds.get(kind, 0) + 1
    return {
        "schema": 1,
        "tool": "tools/inventory_spu.py",
        "registry": str(registry_path.relative_to(root)) if registry_path.is_relative_to(root) else str(registry_path),
        "summary": {
            "images": len(images),
            "kinds": kinds,
            "statuses": statuses,
            "semantically_classified": sum(
                image["semantic_classification"]["domain"] != "unknown" for image in images),
            "total_registered_entries": sum(
                int(image["registration"]["registered_entries"] or 0) for image in images),
        },
        "images": images,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="LBPKRecomp repository root")
    parser.add_argument("--registry", type=Path, default=None,
                        help="SPU registry (default: ROOT/registry/spu.json)")
    parser.add_argument("--annotations", type=Path, default=None,
                        help="semantic annotations (default: ROOT/registry/spu_annotations.json)")
    parser.add_argument("--output", type=Path,
                        help="write JSON here; default writes JSON to stdout")
    parser.add_argument("--strict", action="store_true",
                        help="return failure if an image source is missing or hash-mismatched")
    args = parser.parse_args()
    root = args.root.resolve()
    registry_path = args.registry or root / "registry/spu.json"
    annotations_path = args.annotations or root / "registry/spu_annotations.json"
    try:
        result = inventory(root, registry_path.resolve(), annotations_path.resolve())
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if args.strict and result["summary"]["statuses"].get("source_missing", 0):
        return 2
    if args.strict and result["summary"]["statuses"].get("source_mismatch", 0):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
