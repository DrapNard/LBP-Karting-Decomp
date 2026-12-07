#!/usr/bin/env python3
"""Verify registered SPU image identities and exact byte-identical duplicates.

The report contains provenance and byte-level identity only. It does not infer
program roles, runtime use, or semantic equivalence from similar hashes or
metadata. Real reports are written under build/private by default.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


def fnv1a64(data: bytes) -> str:
    value = 1469598103934665603
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return f"{value:016X}"


def _safe_source(root: Path, source: str) -> Path:
    path = (root / source).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"SPU source escapes repository root: {source}") from exc
    return path


def verify_image_set(root: Path, registry_path: Path) -> dict[str, Any]:
    root = root.resolve()
    try:
        registry_path.resolve().relative_to(root)
    except ValueError as exc:
        raise ValueError("SPU registry must be inside repository root") from exc
    try:
        document = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read SPU registry: {exc}") from exc
    if document.get("schema") != 1 or not isinstance(document.get("programs"), list):
        raise ValueError("unsupported SPU registry schema")

    rows: list[dict[str, Any]] = []
    exact_buckets: dict[tuple[int, str], list[tuple[int, bytes]]] = {}
    for index, record in enumerate(document["programs"]):
        if not isinstance(record, dict):
            raise ValueError(f"registry row {index} is not an object")
        rel_source = record.get("source")
        if not isinstance(rel_source, str) or not rel_source:
            raise ValueError(f"registry row {index} has no source path")
        expected_fp = str(record.get("fingerprint", "")).upper()
        expected_sha = str(record.get("sha256", "")).lower()
        source = _safe_source(root, rel_source)
        row: dict[str, Any] = {
            "registry_index": index,
            "kind": record.get("kind", "unknown"),
            "label": record.get("label"),
            "image_id": record.get("image_id"),
            "fingerprint": expected_fp,
            "source": rel_source,
            "expected_size_bytes": record.get("size"),
            "expected_sha256": expected_sha or None,
            "source_present": source.is_file(),
            "identity_verified": False,
            "duplicate_group": None,
        }
        if source.is_file():
            data = source.read_bytes()
            actual_fp = fnv1a64(data)
            actual_sha = hashlib.sha256(data).hexdigest()
            actual_size = len(data)
            checks = {
                "size": record.get("size") == actual_size,
                "fingerprint": expected_fp == actual_fp,
                "sha256": not expected_sha or expected_sha == actual_sha,
            }
            row.update({
                "actual_size_bytes": actual_size,
                "actual_fingerprint": actual_fp,
                "actual_sha256": actual_sha,
                "checks": checks,
                "identity_verified": all(checks.values()),
            })
            # Digest buckets are only a search optimization: bytes are compared
            # directly before any pair is called a duplicate.
            exact_buckets.setdefault((actual_size, actual_sha), []).append((index, data))
        else:
            row.update({"actual_size_bytes": None, "actual_fingerprint": None,
                        "actual_sha256": None,
                        "checks": {"size": False, "fingerprint": False, "sha256": False}})
        rows.append(row)

    duplicate_groups = []
    group_number = 1
    for bucket in exact_buckets.values():
        partitions: list[list[int]] = []
        representatives: list[bytes] = []
        for index, data in bucket:
            for partition_index, representative in enumerate(representatives):
                if data == representative:
                    partitions[partition_index].append(index)
                    break
            else:
                representatives.append(data)
                partitions.append([index])
        for members in partitions:
            if len(members) < 2:
                continue
            group_id = f"spu-exact-{group_number:04d}"
            group_number += 1
            for index in members:
                rows[index]["duplicate_group"] = group_id
            first = rows[members[0]]
            duplicate_groups.append({
                "id": group_id,
                "byte_identical": True,
                "size_bytes": first["actual_size_bytes"],
                "sha256": first["actual_sha256"],
                "registry_indices": members,
                "sources": [rows[index]["source"] for index in members],
            })

    missing = sum(not row["source_present"] for row in rows)
    mismatched = sum(row["source_present"] and not row["identity_verified"] for row in rows)
    return {
        "schema": "lbpk.spu-image-set-verification.v1",
        "method": "registry metadata plus exact source hashes; duplicate claims also compare bytes",
        "semantic_roles_inferred": False,
        "source_registry": str(registry_path.resolve().relative_to(root)),
        "summary": {
            "registry_rows": len(rows),
            "present": len(rows) - missing,
            "missing": missing,
            "identity_verified": sum(row["identity_verified"] for row in rows),
            "identity_mismatched": mismatched,
            "exact_duplicate_groups": len(duplicate_groups),
            "rows_in_exact_duplicate_groups": sum(len(group["registry_indices"]) for group in duplicate_groups),
        },
        "images": rows,
        "exact_duplicate_groups": duplicate_groups,
    }


def _private_output(root: Path, path: Path) -> Path:
    resolved = path.resolve()
    private_root = (root / "build/private").resolve()
    try:
        resolved.relative_to(private_root)
    except ValueError as exc:
        raise ValueError("real SPU reports must be written under ROOT/build/private") from exc
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--registry", type=Path, help="default: ROOT/registry/spu.json")
    parser.add_argument("--output", type=Path,
                        help="default: ROOT/build/private/spu_image_set.json")
    parser.add_argument("--strict", action="store_true", help="fail on missing/mismatched sources")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    registry = (args.registry or root / "registry/spu.json").resolve()
    output = (args.output or root / "build/private/spu_image_set.json")
    try:
        output = _private_output(root, output)
        report = verify_image_set(root, registry)
    except (OSError, ValueError, KeyError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    print(json.dumps(report["summary"], sort_keys=True))
    if args.strict and (report["summary"]["missing"] or report["summary"]["identity_mismatched"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
