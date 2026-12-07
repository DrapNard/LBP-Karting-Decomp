#!/usr/bin/env python3
"""Compare hash-matched SPU CFG reports without promoting code boundaries."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


class ComparisonError(ValueError):
    pass


def load_report(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema") != "lbpk.spu-entry-cfg-coverage.v1":
        raise ComparisonError(f"unsupported SPU CFG report: {path}")
    return value


def kind_metrics(report: dict[str, Any], kind: str) -> dict[str, int]:
    rows = [row for row in report.get("images", []) if row.get("kind") == kind]
    if not rows:
        raise ComparisonError(f"SPU CFG report has no {kind} images")
    keys = ("reachable_instruction_count", "reachable_instruction_bytes",
            "reachable_bytes_outside_saved_function_bodies", "unresolved_or_indirect_flow_count",
            "missing_instruction_count", "out_of_scope_target_count",
            "reachable_unowned_instruction_count")
    totals = {key: 0 for key in keys}
    for row in rows:
        for key in keys:
            value = row.get(key)
            if not isinstance(value, int) or value < 0:
                raise ComparisonError(f"invalid {key} in {kind} image {row.get('fingerprint')}")
            totals[key] += value
    summary = report.get("summary", {}).get("by_kind", {}).get(kind, {})
    summary_keys = {
        "unresolved_or_indirect_flow_count": "indirect_or_unresolved_flows",
    }
    if any(summary.get(summary_keys.get(key, key)) != value for key, value in totals.items()):
        raise ComparisonError(f"{kind} aggregate does not match per-image rows")
    totals["images"] = len(rows)
    return totals


def compare(baseline: dict[str, Any], candidate: dict[str, Any],
            body_decode: dict[str, Any]) -> dict[str, Any]:
    for key in ("registry_sha256", "range_manifest_sha256"):
        if baseline.get("inputs", {}).get(key) != candidate.get("inputs", {}).get(key):
            raise ComparisonError(f"baseline and candidate use different {key}")
    if not baseline.get("settings", {}).get("all_function_roots"):
        raise ComparisonError("baseline must use all saved Ghidra function roots")
    if not candidate.get("settings", {}).get("all_function_roots"):
        raise ComparisonError("candidate must use all saved Ghidra function roots")
    baseline_images = {row.get("fingerprint"): row for row in baseline.get("images", [])}
    candidate_images = {row.get("fingerprint"): row for row in candidate.get("images", [])}
    if None in baseline_images or None in candidate_images or baseline_images.keys() != candidate_images.keys():
        raise ComparisonError("baseline and candidate image sets differ")
    for fingerprint, base in baseline_images.items():
        new = candidate_images[fingerprint]
        if base.get("source_sha256") != new.get("source_sha256") or base.get("kind") != new.get("kind"):
            raise ComparisonError(f"image identity changed for {fingerprint}")

    baseline_elf = kind_metrics(baseline, "elf")
    candidate_elf = kind_metrics(candidate, "elf")
    body_totals = body_decode.get("totals", {}).get("elf", {})
    body_bytes = body_totals.get("ghidra_function_body_union_bytes")
    decoded_bytes = body_totals.get("decoded_bytes")
    if not isinstance(body_bytes, int) or not isinstance(decoded_bytes, int) or body_bytes <= 0 or decoded_bytes <= 0:
        raise ComparisonError("SPU body/decode report has invalid ELF denominators")
    delta_keys = tuple(key for key in baseline_elf if key != "images")
    return {
        "schema": "lbpk.spu-cfg-run-comparison.v1",
        "registry_sha256": candidate["inputs"]["registry_sha256"],
        "range_manifest_sha256": candidate["inputs"]["range_manifest_sha256"],
        "same_hash_verified_image_set": True,
        "elf_image_count": candidate_elf["images"],
        "baseline_elf": baseline_elf,
        "candidate_elf": candidate_elf,
        "delta_candidate_minus_baseline": {
            key: candidate_elf[key] - baseline_elf[key] for key in delta_keys
        },
        "candidate_reachable_percent_of_saved_ghidra_function_body_union": round(
            100 * candidate_elf["reachable_instruction_bytes"] / body_bytes, 6),
        "candidate_reachable_percent_of_locally_decoder_recognized_bytes": round(
            100 * candidate_elf["reachable_instruction_bytes"] / decoded_bytes, 6),
        "denominators": {
            "ghidra_function_body_union_bytes": body_bytes,
            "local_decoder_recognized_elf_bytes": decoded_bytes,
        },
        "interpretation_limits": [
            "Reachability from saved function entries does not establish semantic understanding or runtime execution.",
            "This report does not promote reachable instructions or lifter chunks into new function boundaries.",
            "Decoder-recognized bytes are not asserted to be code when outside a saved function body.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--body-decode", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / "build/private").resolve()):
        parser.error("comparison report must stay under ROOT/build/private")
    try:
        result = compare(load_report(args.baseline), load_report(args.candidate),
                         json.loads(args.body_decode.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ComparisonError, TypeError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "elf_reachable_bytes_delta": result["delta_candidate_minus_baseline"]["reachable_instruction_bytes"],
        "elf_out_of_scope_target_delta": result["delta_candidate_minus_baseline"]["out_of_scope_target_count"],
        "candidate_reachable_percent_of_ghidra_function_body_union": result["candidate_reachable_percent_of_saved_ghidra_function_body_union"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
