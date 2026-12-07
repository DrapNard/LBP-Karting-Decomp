#!/usr/bin/env python3
"""Compare saved Ghidra PPU structure reports for the same ELF bytes."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ps3recomp/tools"))
from elf_parser import ELFFile, PT_LOAD  # noqa: E402


class ComparisonError(ValueError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ComparisonError(f"expected JSON object: {path}")
    return value


def pf_x_file_bytes(elf_path: Path) -> int:
    elf = ELFFile(str(elf_path))
    elf.load()
    return sum(
        ph.p_filesz for ph in elf.program_headers
        if ph.p_type == PT_LOAD and (ph.p_flags & 1) and ph.p_filesz
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def function_starts(path: Path) -> set[int]:
    report = load_json(path)
    rows = report.get("functions")
    if not isinstance(rows, list):
        raise ComparisonError(f"function inventory has no functions array: {path}")
    starts = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("addr"), str):
            raise ComparisonError(f"invalid function entry in {path}")
        starts.add(int(row["addr"], 16))
    if len(starts) != len(rows):
        raise ComparisonError(f"duplicate function entry in {path}")
    return starts


def profile(report: dict[str, Any], starts: set[int], pf_x_bytes: int) -> dict[str, Any]:
    totals = report.get("totals", {})
    fields = ("executable_bytes", "instruction_bytes", "defined_data_bytes",
              "unclassified_bytes", "function_range_union_bytes", "function_count")
    values = {key: totals.get(key) for key in fields}
    if not all(isinstance(value, int) and value >= 0 for value in values.values()):
        raise ComparisonError("Ghidra listing totals are incomplete")
    if values["function_count"] != len(starts):
        raise ComparisonError("Ghidra function total disagrees with function inventory")
    if values["instruction_bytes"] + values["defined_data_bytes"] + values["unclassified_bytes"] != values["executable_bytes"]:
        raise ComparisonError("Ghidra executable byte buckets do not partition")
    if values["function_range_union_bytes"] > values["instruction_bytes"]:
        raise ComparisonError("function body union exceeds decoded instruction bytes")
    return {
        **values,
        "function_start_count": len(starts),
        "instruction_percent_of_ghidra_executable_bytes": round(
            100 * values["instruction_bytes"] / values["executable_bytes"], 6
        ) if values["executable_bytes"] else None,
        "function_body_percent_of_ghidra_executable_bytes": round(
            100 * values["function_range_union_bytes"] / values["executable_bytes"], 6
        ) if values["executable_bytes"] else None,
        "function_body_percent_of_elf_pf_x_file_backed_bytes": round(
            100 * values["function_range_union_bytes"] / pf_x_bytes, 6
        ) if pf_x_bytes else None,
    }


def compare(
    elf_path: Path,
    baseline_ranges_path: Path,
    baseline_functions_path: Path,
    candidate_ranges_path: Path,
    candidate_functions_path: Path,
    generated_inventory_path: Path | None = None,
    overlay_manifest_path: Path | None = None,
) -> dict[str, Any]:
    baseline_ranges = load_json(baseline_ranges_path)
    candidate_ranges = load_json(candidate_ranges_path)
    baseline_sha = baseline_ranges.get("elf_sha256")
    candidate_sha = candidate_ranges.get("elf_sha256")
    if not isinstance(baseline_sha, str) or baseline_sha != candidate_sha:
        raise ComparisonError("baseline and candidate ranges use different ELF hashes")
    actual_sha = sha256_file(elf_path)
    if actual_sha != baseline_sha:
        raise ComparisonError("ranges do not match the supplied ELF hash")
    base_starts = function_starts(baseline_functions_path)
    candidate_starts = function_starts(candidate_functions_path)
    pf_x_bytes = pf_x_file_bytes(elf_path)
    baseline = profile(baseline_ranges, base_starts, pf_x_bytes)
    candidate = profile(candidate_ranges, candidate_starts, pf_x_bytes)
    if baseline["executable_bytes"] != candidate["executable_bytes"]:
        raise ComparisonError("Ghidra executable memory size changed between runs")

    delta_keys = (
        "instruction_bytes", "defined_data_bytes", "unclassified_bytes",
        "function_range_union_bytes", "function_count",
    )
    deltas = {key: candidate[key] - baseline[key] for key in delta_keys}
    generated_stats = None
    if generated_inventory_path:
        inventory = load_json(generated_inventory_path)
        rows = inventory.get("ppu_functions")
        if not isinstance(rows, list):
            raise ComparisonError("generated inventory lacks ppu_functions")
        generated = {int(row["address"], 16) for row in rows if row.get("generated_definition")}
        generated_stats = {
            "generated_definition_starts": len(generated),
            "baseline_exact_start_matches": len(generated & base_starts),
            "candidate_exact_start_matches": len(generated & candidate_starts),
            "candidate_generated_only_starts": len(generated - candidate_starts),
            "candidate_exact_start_match_percent": round(100 * len(generated & candidate_starts) / len(generated), 6) if generated else None,
        }
    overlay = load_json(overlay_manifest_path) if overlay_manifest_path else None
    return {
        "schema": "lbpk.ghidra-reanalysis-comparison.v1",
        "elf_sha256": baseline_sha,
        "elf_pf_x_file_backed_bytes": pf_x_bytes,
        "baseline": baseline,
        "candidate": candidate,
        "delta_candidate_minus_baseline": deltas,
        "function_start_partition": {
            "starts_added": len(candidate_starts - base_starts),
            "starts_removed": len(base_starts - candidate_starts),
            "starts_in_both": len(base_starts & candidate_starts),
        },
        "generated_start_alignment": generated_stats,
        "cell_vmx_overlay": {
            "compiled_sla_sha256": overlay.get("compiled_sla_sha256"),
            "cell_only_opcodes": overlay.get("cell_only_opcodes"),
            "semantics": overlay.get("semantics"),
        } if overlay else None,
        "interpretation_limits": [
            "This compares Ghidra's byte classification and function-body unions, not behavioral equivalence.",
            "The Cell VMX overlay uses decode-only unimpl semantics; vector p-code semantics are not validated.",
            "An expanded function body is a Ghidra analysis result, not a proof of every function boundary.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--baseline-ranges", type=Path, required=True)
    parser.add_argument("--baseline-functions", type=Path, required=True)
    parser.add_argument("--candidate-ranges", type=Path, required=True)
    parser.add_argument("--candidate-functions", type=Path, required=True)
    parser.add_argument("--generated-inventory", type=Path)
    parser.add_argument("--overlay-manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / "build/private").resolve()):
        parser.error("comparison report must stay under ROOT/build/private")
    try:
        report = compare(args.elf, args.baseline_ranges, args.baseline_functions,
                         args.candidate_ranges, args.candidate_functions,
                         args.generated_inventory, args.overlay_manifest)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(output),
        "function_body_union_bytes": report["candidate"]["function_range_union_bytes"],
        "function_body_percent_of_ghidra_executable_bytes": report["candidate"]["function_body_percent_of_ghidra_executable_bytes"],
        "instruction_bytes_delta": report["delta_candidate_minus_baseline"]["instruction_bytes"],
        "function_starts_added": report["function_start_partition"]["starts_added"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
