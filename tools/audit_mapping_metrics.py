#!/usr/bin/env python3
"""Audit mapping metrics across inventory, binary coverage, evidence, and unknowns.

Consumes saved reports only. It never launches Ghidra or edits game registries.
Byte coverage means the union of exact Ghidra Function.getBody().getAddressRanges()
from the private listing export. It is not a claim that every byte is semantically
understood. Cross-disassembler agreement is reported separately as a verified
decode sample, not extrapolated to all PPU.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def address_range_bytes(ranges: Any) -> int:
    if not isinstance(ranges, list):
        raise ValueError("exact Ghidra AddressRange array is missing")
    total = 0
    previous_end = None
    for row in ranges:
        start, end = parse_int(row["start"]), parse_int(row["end"])
        if end < start or (previous_end is not None and start <= previous_end):
            raise ValueError("exact Ghidra AddressRanges must be sorted, nonempty, and nonoverlapping")
        total += end - start + 1
        previous_end = end
    return total


def exact_body_coverage(range_report: dict, functions: list[dict], expected_elf_hash: str) -> dict:
    if range_report.get("schema") != 1 or range_report.get("mode") != "existing_project_read_only_no_analysis":
        raise ValueError("unsupported or non-read-only Ghidra AddressRange export")
    if range_report.get("elf_sha256") != expected_elf_hash:
        raise ValueError("exact Ghidra AddressRange export ELF SHA-256 mismatch")
    ranges = range_report.get("ranges", {})
    totals = range_report.get("totals", {})
    body_union = address_range_bytes(ranges.get("function_bodies"))
    executable_bytes = address_range_bytes(ranges.get("memory_executable"))
    if body_union != totals.get("function_range_union_bytes"):
        raise ValueError("exact function body AddressRanges disagree with Ghidra body union total")
    if executable_bytes != totals.get("executable_bytes"):
        raise ValueError("executable AddressRanges disagree with Ghidra executable byte total")
    body_bytes_sum = 0
    for row in functions:
        size = row.get("size_bytes")
        if not isinstance(size, int) or size <= 0:
            raise ValueError("Ghidra function inventory has invalid size_bytes")
        body_bytes_sum += size
    if len(functions) != totals.get("function_count"):
        raise ValueError("Ghidra function inventory count disagrees with AddressRange export")
    return {
        "executable_bytes_from_exact_listing_ranges": executable_bytes,
        "function_body_bytes_sum_per_function_including_overlap": body_bytes_sum,
        "function_body_address_union_bytes_exact": body_union,
        "function_body_address_union_percent_of_executable_bytes": round(100 * body_union / executable_bytes, 6) if executable_bytes else None,
        "function_count_from_exact_listing_export": int(totals["function_count"]),
    }


def executable_file_backed_bytes(section_report: dict, expected_elf_hash: str) -> int:
    """Read the exact PF_X file-backed VA union from the section audit."""
    if section_report.get("schema") != "lbpk.ppu-section-coverage.v1":
        raise ValueError("unsupported PPU section coverage report")
    if section_report.get("source", {}).get("elf_sha256") != expected_elf_hash:
        raise ValueError("PPU section coverage report ELF SHA-256 mismatch")
    value = section_report.get("coverage", {}).get("bytes", {}).get(
        "pt_load_pf_x_file_backed_union")
    if not isinstance(value, int) or value <= 0:
        raise ValueError("PPU section report lacks executable PT_LOAD PF_X byte union")
    return value


def unmapped_pf_x_section_metrics(section_report: dict, expected_elf_hash: str) -> dict[str, int]:
    executable_file_backed_bytes(section_report, expected_elf_hash)
    byte_rows = section_report.get("coverage", {}).get("bytes", {})
    keys = {
        "pt_load_pf_x_outside_ghidra_executable_memory_bytes":
            "pt_load_pf_x_outside_ghidra_executable_memory",
        "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_section_bytes":
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections",
        "pt_load_pf_x_outside_ghidra_inside_exec_section_bytes":
            "pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr",
        "pt_load_pf_x_outside_ghidra_outside_allocated_sections_bytes":
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections",
    }
    result = {output: byte_rows.get(source) for output, source in keys.items()}
    if not all(isinstance(value, int) and value >= 0 for value in result.values()):
        raise ValueError("PPU section report lacks complete unmapped PF_X section categories")
    if result["pt_load_pf_x_outside_ghidra_executable_memory_bytes"] != sum(
            result[key] for key in (
                "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_section_bytes",
                "pt_load_pf_x_outside_ghidra_inside_exec_section_bytes",
                "pt_load_pf_x_outside_ghidra_outside_allocated_sections_bytes")):
        raise ValueError("unmapped PF_X bytes do not partition by ELF section flags")
    return result


def engine_evidence(report: dict) -> dict:
    rows = report.get("functions", [])
    verified_rows = []
    for row in rows:
        engines = row.get("engines", {})
        cap = engines.get("capstone", {})
        r2 = engines.get("radare2", {})
        rz = engines.get("rizin", {})
        passed = all(
            engine.get("available") and engine.get("matches_elf_bytes")
            and engine.get("matches_ghidra_instruction_count") and engine.get("covers_exact_range")
            for engine in (cap, r2, rz)
        )
        if passed:
            verified_rows.append(row)
    return {
        "verification_kind": "cross_disassembler_decode_concordance",
        "functions_checked": len(rows),
        "functions_with_capstone_radare2_rizin_and_elf_byte_concordance": len(verified_rows),
        "verified_sample_range_bytes": sum(int(row.get("size_bytes", 0)) for row in verified_rows),
        "total_sample_range_bytes": sum(int(row.get("size_bytes", 0)) for row in rows),
        "call_target_sets_matching_cached_ghidra": report.get("summary", {}).get("all_available_engine_call_sets_match_ghidra"),
        "scope_warning": "sample only; verifies decoding/range coverage, not PPU semantics or the full inventory",
    }


def summarize(ppu: dict, spu: dict, engines: dict, elf: bytes,
              input_paths: dict[str, Path]) -> dict:
    ppu_summary = ppu.get("summary", {})
    spu_images = spu.get("images", [])
    actual_elf_hash = hashlib.sha256(elf).hexdigest()
    engine_elf_hash = engines.get("source", {}).get("sha256")
    if engine_elf_hash and engine_elf_hash != actual_elf_hash:
        raise ValueError("cross-disassembler report was generated from a different ELF SHA-256")
    ghidra_functions = read_json(input_paths["ghidra_functions"])["functions"]
    range_coverage = exact_body_coverage(read_json(input_paths["ghidra_ranges"]),
                                         ghidra_functions, actual_elf_hash)
    section_report = read_json(input_paths["section_report"])
    pf_x_bytes = executable_file_backed_bytes(section_report, actual_elf_hash)
    range_coverage["executable_file_backed_bytes"] = pf_x_bytes
    range_coverage.update(unmapped_pf_x_section_metrics(section_report, actual_elf_hash))
    range_coverage["function_body_address_union_percent_of_elf_pf_x_file_backed_bytes"] = round(
        100 * range_coverage["function_body_address_union_bytes_exact"] / pf_x_bytes, 6)
    input_hashes = {name: {"path": str(path.resolve()), "sha256": sha256_file(path)}
                    for name, path in input_paths.items()}
    input_hashes["source_elf"] = {"path": str(input_paths["elf"].resolve()),
                                  "sha256": actual_elf_hash}
    spu_registration = Counter(str(row.get("registration", {}).get("status", "unknown"))
                                for row in spu_images)
    spu_kinds = Counter(str(row.get("kind", "unknown")) for row in spu_images)
    spu_hash_verified = sum(row.get("provenance", {}).get("hash_verified") is True for row in spu_images)
    return {
        "schema": "lbpk.mapping-metric-audit.v1",
        "inputs": input_hashes,
        "coverage": {
            "inventory": {
                "ppu_function_denominator": ppu_summary.get("ppu_function_count"),
                "ppu_generated_definitions": ppu_summary.get("ppu_generated_function_count"),
                "ppu_ghidra_ranges": ppu_summary.get("ppu_ghidra_function_count"),
                "spu_image_denominator": len(spu_images),
                "spu_image_kinds": dict(sorted(spu_kinds.items())),
                "spu_registration_status_counts": dict(sorted(spu_registration.items())),
                "spu_hash_verified_images": spu_hash_verified,
            },
            "binary_ranges": range_coverage,
        },
        "verified_evidence": {
            "ppu_decode_crosscheck": engine_evidence(engines),
        },
        "limitations": [
            "The body-byte sum is a sum of per-function body sizes and may count overlapping bytes more than once; the AddressRange union counts each address once.",
            "Exact Ghidra AddressRange union coverage is structural listing coverage, not semantic understanding or proof that all bytes decode as instructions.",
            "Cross-disassembler agreement proves decoder/range concordance for the selected sample only, not functional equivalence.",
            "No unobserved function is declared dead, replaceable, or understood.",
        ],
    }


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ppu-inventory", required=True, type=Path,
                        help="full evidence-tagged output of tools/build_code_inventory.py")
    parser.add_argument("--ghidra-functions", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--ghidra-ranges", type=Path,
                        default=root / "build/private/ghidra_listing_ranges.json",
                        help="private saved-project export containing exact function_bodies AddressRanges")
    parser.add_argument("--spu-inventory", type=Path,
                        default=root / "build/analysis/spu_inventory.json")
    parser.add_argument("--engine-report", type=Path,
                        default=root / "build/analysis/registry_engine_concordance.json")
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--section-report", type=Path,
                        default=root / "build/private/ppu_section_coverage.json",
                        help="private ELF PF_X/SHF_EXECINSTR intersection report")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    paths = {"ppu_inventory": args.ppu_inventory, "ghidra_functions": args.ghidra_functions,
             "ghidra_ranges": args.ghidra_ranges,
             "spu_inventory": args.spu_inventory, "engine_report": args.engine_report,
             "section_report": args.section_report, "elf": args.elf}
    for name, path in paths.items():
        if not path.is_file():
            parser.error(f"{name} input not found: {path}")
    report = summarize(read_json(args.ppu_inventory), read_json(args.spu_inventory),
                       read_json(args.engine_report), args.elf.read_bytes(), paths)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(args.output),
        "ppu_inventory_functions": report["coverage"]["inventory"]["ppu_function_denominator"],
        "ghidra_range_union_bytes": report["coverage"]["binary_ranges"]["function_body_address_union_bytes_exact"],
        "cross_checked_functions": report["verified_evidence"]["ppu_decode_crosscheck"]["functions_with_capstone_radare2_rizin_and_elf_byte_concordance"],
        "spu_images": report["coverage"]["inventory"]["spu_image_denominator"],
        "spu_hash_verified": report["coverage"]["inventory"]["spu_hash_verified_images"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
