#!/usr/bin/env python3
"""Synthetic tests for exact Ghidra body AddressRange metrics."""
import importlib.util
import json
import tempfile
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools/audit_mapping_metrics.py"
SPEC = importlib.util.spec_from_file_location("audit_mapping_metrics", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def test_uses_exact_address_union_and_keeps_body_sum_separate():
    ppu = {"summary": {"ppu_function_count": 4, "ppu_generated_function_count": 3,
                        "ppu_ghidra_function_count": 3}}
    # These three function body sizes sum to 20 bytes, with overlaps, but the
    # true exported AddressRange union is 12 bytes and is supplied separately.
    ghidra_functions = {"functions": [
        {"addr": "0x1000", "size_bytes": 8},
        {"addr": "0x1004", "size_bytes": 8},
        {"addr": "0x1014", "size_bytes": 4},
    ]}
    spu = {"images": [
        {"kind": "elf", "registration": {"status": "verified_registered"},
         "provenance": {"hash_verified": True}},
        {"kind": "raw_job", "registration": {"status": "verified_registered"},
         "provenance": {"hash_verified": True}},
    ]}
    elf = b"synthetic-elf-bytes"
    elf_sha = API.hashlib.sha256(elf).hexdigest()
    engine_rows = [{
        "size_bytes": 8,
        "engines": {name: {"available": True, "matches_elf_bytes": True,
                           "matches_ghidra_instruction_count": True, "covers_exact_range": True}
                    for name in ("capstone", "radare2", "rizin")},
    }, {"size_bytes": 4, "engines": {"capstone": {"available": True}}}]
    engines = {"source": {"sha256": elf_sha}, "functions": engine_rows,
               "summary": {"all_available_engine_call_sets_match_ghidra": 1}}
    ranges = {
        "schema": 1,
        "mode": "existing_project_read_only_no_analysis",
        "elf_sha256": elf_sha,
        "totals": {"executable_bytes": 16, "function_range_union_bytes": 12,
                   "function_count": 3, "functions_with_executable_bytes": 2},
        "ranges": {
            "memory_executable": [{"start": "0x1000", "end": "0x100F"}],
            "function_bodies": [{"start": "0x1000", "end": "0x100B"}],
        },
    }
    section_report = {
        "schema": "lbpk.ppu-section-coverage.v1",
        "source": {"elf_sha256": elf_sha},
        "coverage": {"bytes": {
            "pt_load_pf_x_file_backed_union": 20,
            "pt_load_pf_x_outside_ghidra_executable_memory": 4,
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections": 3,
            "pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr": 0,
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections": 1,
        }},
    }
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        data = {"ppu_inventory": ppu, "ghidra_functions": ghidra_functions,
                "spu_inventory": spu, "engine_report": engines, "ghidra_ranges": ranges,
                "section_report": section_report}
        paths = {}
        for name, value in data.items():
            path = root / f"{name}.json"
            path.write_text(json.dumps(value), encoding="utf-8")
            paths[name] = path
        elf_path = root / "image.elf"
        elf_path.write_bytes(elf)
        paths["elf"] = elf_path
        report = API.summarize(ppu, spu, engines, elf, paths)

    coverage = report["coverage"]
    assert coverage["inventory"]["ppu_function_denominator"] == 4
    assert coverage["binary_ranges"]["executable_bytes_from_exact_listing_ranges"] == 16
    assert coverage["binary_ranges"]["function_body_bytes_sum_per_function_including_overlap"] == 20
    assert coverage["binary_ranges"]["function_body_address_union_bytes_exact"] == 12
    assert coverage["binary_ranges"]["function_body_address_union_percent_of_executable_bytes"] == 75.0
    assert coverage["binary_ranges"]["executable_file_backed_bytes"] == 20
    assert coverage["binary_ranges"]["function_body_address_union_percent_of_elf_pf_x_file_backed_bytes"] == 60.0
    assert coverage["binary_ranges"]["pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_section_bytes"] == 3
    assert report["verified_evidence"]["ppu_decode_crosscheck"]["functions_with_capstone_radare2_rizin_and_elf_byte_concordance"] == 1
    assert coverage["inventory"]["spu_image_denominator"] == 2
    assert coverage["inventory"]["spu_image_kinds"] == {"elf": 1, "raw_job": 1}
    assert coverage["inventory"]["spu_hash_verified_images"] == 2


def test_rejects_range_report_from_another_elf_and_invalid_address_ranges():
    base = {"schema": 1, "mode": "existing_project_read_only_no_analysis",
            "elf_sha256": "0" * 64, "totals": {}, "ranges": {}}
    try:
        API.exact_body_coverage(base, [], "1" * 64)
    except ValueError as exc:
        assert "ELF SHA-256 mismatch" in str(exc)
    else:
        raise AssertionError("mismatched range report accepted")
    try:
        API.address_range_bytes([{"start": "0x1000", "end": "0x1004"},
                                 {"start": "0x1004", "end": "0x1008"}])
    except ValueError as exc:
        assert "nonoverlapping" in str(exc)
    else:
        raise AssertionError("overlapping AddressRanges accepted")
    try:
        API.executable_file_backed_bytes(
            {"schema": "lbpk.ppu-section-coverage.v1", "source": {"elf_sha256": "0" * 64},
             "coverage": {"bytes": {"pt_load_pf_x_file_backed_union": 100}}}, "1" * 64)
    except ValueError as exc:
        assert "ELF SHA-256 mismatch" in str(exc)
    else:
        raise AssertionError("stale PF_X section report accepted")
    malformed_sections = {
        "schema": "lbpk.ppu-section-coverage.v1", "source": {"elf_sha256": "1" * 64},
        "coverage": {"bytes": {
            "pt_load_pf_x_file_backed_union": 20,
            "pt_load_pf_x_outside_ghidra_executable_memory": 4,
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_sections": 2,
            "pt_load_pf_x_outside_ghidra_memory_inside_shf_execinstr": 0,
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections": 1,
        }},
    }
    try:
        API.unmapped_pf_x_section_metrics(malformed_sections, "1" * 64)
    except ValueError as exc:
        assert "do not partition" in str(exc)
    else:
        raise AssertionError("incomplete PF_X section partition accepted")


if __name__ == "__main__":
    test_uses_exact_address_union_and_keeps_body_sum_separate()
    test_rejects_range_report_from_another_elf_and_invalid_address_ranges()
    print("PASS: exact AddressRanges, per-function body sum, and count metrics are separate")
