#!/usr/bin/env python3
"""Publish an aggregate-only structural coverage snapshot in README.md.

The source report is generated locally from the game ELF and saved analysis.
Only explicitly allowlisted counts and percentages are exported; addresses,
fingerprints, file hashes, symbols, and game-derived paths are omitted.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
START = "<!-- structural-coverage:start -->"
END = "<!-- structural-coverage:end -->"
STATUS_SCHEMA = "lbpk.public-structural-coverage.v1"
CURRENT_SUMMARY = "build/analysis/module_coverage_summary_with_ila_indirect_20261208_hle_stubs.json"


class CoverageFormatError(ValueError):
    pass


def _integer(row: dict[str, Any], key: str) -> int:
    value = row.get(key)
    if not isinstance(value, int) or value < 0:
        raise CoverageFormatError(f"missing or invalid nonnegative integer: {key}")
    return value


def _percent(numerator: int, denominator: int) -> float | None:
    return round(100 * numerator / denominator, 6) if denominator else None


def public_metrics(report: dict[str, Any]) -> dict[str, Any]:
    """Project a private analysis report onto a small public numeric schema."""
    if report.get("schema") != "lbpk.structural-coverage-summary.v1":
        raise CoverageFormatError("unsupported structural coverage summary schema")
    ppu = report.get("ppu", {})
    checks = ppu.get("generated_only_start_entry_word_checks", {})
    cfg = checks.get("generated_entry_cfg_reachability", {})
    bounded_switch = checks.get("bounded_switch_table_reachability", {})
    indirect_switches = ppu.get("reachable_indirect_switches", {})
    accounting = ppu.get("structural_byte_accounting", {})
    start_provenance = ppu.get("function_start_provenance", {})
    supplementary_boundaries = ppu.get("supplementary_function_boundary_candidates", {})
    hle_stub_boundaries = ppu.get("supplementary_hle_stub_function_boundaries", {})
    spu = report.get("spu", {}).get("structural_byte_coverage", {})
    spu_elf, spu_raw = spu.get("elf", {}), spu.get("raw_job", {})
    spu_candidates = report.get("spu", {}).get("candidate_body_cfg_closure")
    spu_reachable = report.get("spu", {}).get("direct_flow_target_instruction_bytes")
    spu_ila = report.get("spu", {}).get("ila_indirect_branch_reachability")
    spu_literal = report.get("spu", {}).get("literal_read_evidence")
    spu_unowned_cfg = report.get("spu", {}).get("all_roots_unowned_instruction_evidence")
    hle = report.get("hle_imports", {})

    generated_ppu = _integer(ppu, "generated_functions")
    ppu_total = _integer(ppu, "functions_total")
    ppu_exec_bytes = _integer(ppu, "ghidra_listing_executable_block_bytes")
    ppu_instruction_bytes = _integer(accounting, "ghidra_instruction_bytes")
    base_reachable_cfg_bytes = _integer(cfg, "reachable_all_three_decoder_bytes")
    bounded_switch_bytes = _integer(bounded_switch, "newly_reachable_instruction_bytes") if bounded_switch else 0
    bounded_switch_data_bytes = _integer(
        bounded_switch, "newly_classified_unclassified_table_data_bytes") if bounded_switch else 0
    indirect_switch_bytes = _integer(
        indirect_switches, "new_disjoint_instruction_bytes") if indirect_switches else 0
    indirect_switch_data_bytes = _integer(
        indirect_switches, "newly_classified_unclassified_table_data_bytes") if indirect_switches else 0
    evidence_bytes = _integer(cfg, "instruction_evidence_bytes_including_reachable_cfg")
    unclassified_key = ("remaining_ghidra_unclassified_bytes_after_cfg_and_switch_data"
                        if indirect_switches else "remaining_ghidra_unclassified_bytes_after_cfg")
    unclassified_after_cfg = _integer(cfg, unclassified_key)
    elf_pf_x_bytes = _integer(accounting, "total_bytes")
    start_total = _integer(start_provenance, "generated_candidate_denominator")
    opd_starts = _integer(start_provenance, "opd_confirmed_starts")
    ghidra_additional_starts = _integer(start_provenance, "ghidra_additional_starts_not_in_opd")
    generated_only_starts = _integer(start_provenance, "generated_only_unconfirmed_candidates")
    generated_only_hle_table_starts = _integer(
        start_provenance, "generated_only_hle_import_stubs_with_exact_elf_table_evidence")
    supplementary_boundary_count = _integer(
        supplementary_boundaries, "accepted_supplementary_function_boundaries") if supplementary_boundaries else 0
    supplementary_inventory_matches = _integer(
        supplementary_boundaries, "accepted_generated_inventory_starts") if supplementary_boundaries else 0
    supplementary_noninventory = _integer(
        supplementary_boundaries, "accepted_starts_outside_generated_inventory") if supplementary_boundaries else 0
    supplementary_hle_stub_count = _integer(
        hle_stub_boundaries, "validated_supplementary_function_boundaries") if hle_stub_boundaries else 0
    supplementary_hle_stub_body_bytes = _integer(
        hle_stub_boundaries, "validated_import_stub_body_bytes") if hle_stub_boundaries else 0
    supplementary_confirmed_total = (
        _integer(start_provenance, "generated_only_candidates_with_supplementary_boundary_proof")
        if "generated_only_candidates_with_supplementary_boundary_proof" in start_provenance
        else supplementary_boundary_count + supplementary_hle_stub_count)
    supplementary_remaining_unconfirmed = (
        _integer(start_provenance,
                 "generated_only_candidates_remaining_unconfirmed_after_supplementary_boundaries")
        if "generated_only_candidates_remaining_unconfirmed_after_supplementary_boundaries" in start_provenance
        else generated_only_starts - supplementary_confirmed_total)

    if generated_ppu > ppu_total or ppu_instruction_bytes > ppu_exec_bytes:
        raise CoverageFormatError("PPU coverage counts exceed their denominators")
    if (start_total != generated_ppu or start_provenance.get("partition_complete") is not True
            or opd_starts + ghidra_additional_starts + generated_only_starts != start_total
            or generated_only_hle_table_starts > generated_only_starts):
        raise CoverageFormatError("PPU generated-start provenance partition is inconsistent")
    if evidence_bytes != (ppu_instruction_bytes + base_reachable_cfg_bytes
                          + bounded_switch_bytes + indirect_switch_bytes):
        raise CoverageFormatError("PPU supplemental CFG byte total is inconsistent")
    if bounded_switch:
        if (bounded_switch.get("function_boundaries_promoted") != 0
                or cfg.get("additional_bounded_switch_cfg_bytes") != bounded_switch_bytes
                or cfg.get("combined_reachable_cfg_bytes") != (
                    base_reachable_cfg_bytes + bounded_switch_bytes + indirect_switch_bytes)
                or _integer(bounded_switch, "prior_cfg_overlap_instruction_count") != 0):
            raise CoverageFormatError("bounded-switch CFG union or boundary policy is inconsistent")
    if indirect_switches:
        if (indirect_switch_bytes != 4 * _integer(
                indirect_switches, "new_disjoint_instruction_count")
                or indirect_switches.get("canonical_function_boundaries_promoted") != 0
                or cfg.get("reachable_indirect_switch_bytes") != indirect_switch_bytes
                or _integer(indirect_switches, "validated_switch_table_count") < 1):
            raise CoverageFormatError("reachable indirect-switch byte union or boundary policy is inconsistent")
    if evidence_bytes > ppu_exec_bytes or evidence_bytes > elf_pf_x_bytes:
        raise CoverageFormatError("PPU instruction evidence exceeds its executable-byte scope")
    if supplementary_boundaries:
        supplementary_body_bytes = _integer(
            supplementary_boundaries, "accepted_supplementary_body_bytes")
        if (supplementary_boundary_count != supplementary_inventory_matches + supplementary_noninventory
                or supplementary_inventory_matches > generated_only_starts
                or supplementary_boundaries.get("canonical_function_boundaries_promoted") != 0
                or supplementary_boundaries.get("new_disjoint_instruction_bytes") != 0
                or _integer(supplementary_boundaries,
                            "body_bytes_already_in_verified_cfg_instruction_union") != supplementary_body_bytes):
            raise CoverageFormatError("supplementary PPU boundary evidence is inconsistent")
    if hle_stub_boundaries:
        if (hle_stub_boundaries.get("canonical_function_boundaries_promoted") != 0
                or hle_stub_boundaries.get("new_instruction_bytes") != 0
                or hle_stub_boundaries.get("disjoint_from_other_supplementary_boundary_audits") is not True
                or _integer(hle_stub_boundaries, "validated_import_stub_body_bytes")
                   != _integer(hle_stub_boundaries, "body_bytes_already_in_ghidra_instruction_ranges")
                   + _integer(hle_stub_boundaries, "body_bytes_in_ghidra_unclassified_ranges")
                or _integer(hle_stub_boundaries,
                            "unclassified_body_bytes_already_reachable_in_generated_cfg")
                   != _integer(hle_stub_boundaries, "body_bytes_in_ghidra_unclassified_ranges")):
            raise CoverageFormatError("supplementary HLE import-stub boundary evidence is inconsistent")
    expected_supplementary = supplementary_boundary_count + supplementary_hle_stub_count
    if (supplementary_confirmed_total != expected_supplementary
            or supplementary_remaining_unconfirmed != generated_only_starts - expected_supplementary):
        raise CoverageFormatError("combined supplementary PPU boundary counts do not reconcile")
    if ppu_exec_bytes != ppu_instruction_bytes + _integer(accounting, "ghidra_defined_data_bytes") + _integer(accounting, "ghidra_unclassified_bytes"):
        raise CoverageFormatError("Ghidra executable block byte partition is inconsistent")

    def spu_metrics(row: dict[str, Any], prefix: str) -> dict[str, Any]:
        scanned = _integer(row, "scanned_bytes")
        body = _integer(row, "ghidra_function_body_union_bytes")
        decoded = _integer(row, "decoder_recognized_bytes")
        if body > scanned or decoded > scanned:
            raise CoverageFormatError(f"{prefix} SPU counts exceed their scanned-byte scope")
        return {
            "images": _integer(row, "images"),
            "function_body_bytes": body,
            "scanned_bytes": scanned,
            "function_body_percent": _percent(body, scanned),
            "decoder_recognized_bytes": decoded,
            "decoder_recognized_percent": _percent(decoded, scanned),
        }

    stubs = _integer(hle, "stubs")
    generated_imports = _integer(hle, "generated_inventory_entries")
    ghidra_imports = _integer(hle, "exact_ghidra_start_count")
    if generated_imports > stubs or ghidra_imports > stubs:
        raise CoverageFormatError("HLE counts exceed the import-stub population")
    if ghidra_imports + generated_only_hle_table_starts != stubs:
        raise CoverageFormatError("HLE Ghidra/table evidence does not cover the exact import inventory")

    spu_reachable_public = None
    if spu_candidates is not None or spu_reachable is not None:
        if not isinstance(spu_candidates, dict) or not isinstance(spu_reachable, dict):
            raise CoverageFormatError("SPU supplementary union requires both CFG candidate and reachable-byte reports")
        scanned = _integer(spu_elf, "scanned_bytes")
        candidate_union = _integer(
            spu_candidates, "supplementary_instruction_byte_union_with_code_initialized_entry_fragments")
        reachable_new = _integer(spu_reachable, "reachable_unowned_new_supplemental_instruction_bytes")
        reported_union = _integer(spu_reachable,
                                  "candidate_union_plus_new_reachable_unowned_instructions_bytes")
        reachable_count = _integer(spu_reachable, "reachable_unowned_instruction_count")
        reachable_bytes = _integer(spu_reachable, "reachable_unowned_instruction_bytes")
        if (reachable_bytes != reachable_count * 4 or candidate_union + reachable_new != reported_union
                or reported_union > scanned):
            raise CoverageFormatError("SPU supplementary reachable-instruction union is inconsistent")
        spu_reachable_public = {
            "instruction_bytes": reported_union,
            "scanned_bytes": scanned,
            "instruction_percent": _percent(reported_union, scanned),
            "reachable_unowned_instruction_count": reachable_count,
            "reachable_unowned_instruction_bytes": reachable_bytes,
            "new_bytes_after_candidate_cfg_union": reachable_new,
            "function_boundaries_promoted": _integer(spu_reachable, "function_boundaries_promoted"),
        }
        if spu_reachable_public["function_boundaries_promoted"] != 0:
            raise CoverageFormatError("SPU supplementary metric must not promote function boundaries")
        if spu_ila is not None:
            ila_bytes = _integer(spu_ila, "reachable_unowned_instruction_bytes")
            ila_union = _integer(spu_ila, "supplementary_instruction_evidence_union_with_ila_fragments_bytes")
            prior_union = _integer(spu_ila, "prior_supplementary_instruction_evidence_union_bytes")
            site_count = _integer(spu_ila, "exact_ila_indirect_branch_sites")
            if (ila_bytes % 4 or ila_union != prior_union + ila_bytes
                    or prior_union < reported_union or ila_union > scanned
                    or _integer(spu_ila, "function_boundaries_promoted") != 0
                    or (site_count == 0) != (ila_bytes == 0)):
                raise CoverageFormatError("SPU ila indirect-branch union is inconsistent")
            spu_reachable_public.update({
                "instruction_bytes": ila_union,
                "instruction_percent": _percent(ila_union, scanned),
                "new_bytes_after_candidate_cfg_union": ila_union - candidate_union,
                "ila_indirect_branch_fragment_bytes": ila_bytes,
                "ila_indirect_branch_sites": site_count,
                "prior_supplementary_instruction_evidence_union_bytes": prior_union,
            })

    metrics = {
        "schema": STATUS_SCHEMA,
        "ppu": {
            "generated_definitions": generated_ppu,
            "inventory_functions": ppu_total,
            "generated_emission_percent": _percent(generated_ppu, ppu_total),
            "exact_ghidra_start_matches": opd_starts + ghidra_additional_starts,
            "exact_ghidra_start_match_percent": _percent(opd_starts + ghidra_additional_starts, start_total),
            "generated_only_unconfirmed_starts": generated_only_starts,
            "supplementary_validated_boundaries": supplementary_boundary_count,
            "supplementary_boundaries_in_generated_inventory": supplementary_inventory_matches,
            "supplementary_boundaries_outside_generated_inventory": supplementary_noninventory,
            "supplementary_boundary_percent_of_generated_only_starts": _percent(
                supplementary_inventory_matches, generated_only_starts),
            "supplementary_boundary_body_bytes": (
                _integer(supplementary_boundaries, "accepted_supplementary_body_bytes")
                if supplementary_boundaries else 0),
            "supplementary_boundary_new_instruction_bytes": (
                _integer(supplementary_boundaries, "new_disjoint_instruction_bytes")
                if supplementary_boundaries else 0),
            "supplementary_hle_stub_boundaries": supplementary_hle_stub_count,
            "supplementary_hle_stub_body_bytes": supplementary_hle_stub_body_bytes,
            "supplementary_confirmed_generated_only_starts": supplementary_confirmed_total,
            "remaining_unconfirmed_generated_only_starts": supplementary_remaining_unconfirmed,
            "ghidra_executable_block_bytes": ppu_exec_bytes,
            "ghidra_instruction_bytes": ppu_instruction_bytes,
            "verified_instruction_evidence_bytes": evidence_bytes,
            "bounded_switch_table_reachable_bytes": bounded_switch_bytes + indirect_switch_bytes,
            "bounded_switch_table_count": (
                (_integer(bounded_switch, "resolved_switch_table_count") if bounded_switch else 0)
                + (_integer(indirect_switches, "validated_switch_table_count")
                   if indirect_switches else 0)),
            "bounded_switch_table_data_bytes": bounded_switch_data_bytes + indirect_switch_data_bytes,
            "verified_instruction_evidence_percent_of_ghidra_blocks": _percent(evidence_bytes, ppu_exec_bytes),
            "verified_instruction_evidence_percent_of_elf_pf_x": _percent(evidence_bytes, elf_pf_x_bytes),
            "elf_pf_x_bytes": elf_pf_x_bytes,
            "ghidra_unclassified_bytes_after_cfg": unclassified_after_cfg,
        },
        "spu": {
            "elf_images": spu_metrics(spu_elf, "ELF"),
            "raw_job_images": spu_metrics(spu_raw, "raw-job"),
        },
        "hle_import_stubs": {
            "total": stubs,
            "generated_inventory_entries": generated_imports,
            "generated_inventory_percent": _percent(generated_imports, stubs),
            "exact_ghidra_starts": ghidra_imports,
            "exact_ghidra_start_percent": _percent(ghidra_imports, stubs),
            "exact_elf_table_starts_outside_ghidra": generated_only_hle_table_starts,
            "identified_import_starts": ghidra_imports + generated_only_hle_table_starts,
            "identified_import_start_percent": _percent(ghidra_imports + generated_only_hle_table_starts, stubs),
        },
    }
    if spu_reachable_public is not None:
        metrics["spu"]["elf_reachable_cfg_union"] = spu_reachable_public
    if spu_literal is not None:
        literal_bytes = _integer(spu_literal, "literal_data_read_bytes_outside_saved_code_evidence")
        literal_refs = _integer(spu_literal, "lqr_instruction_references")
        literal_images = _integer(spu_literal, "raw_job_images")
        if (spu_literal.get("exclusive_data_or_code_free_classification") is not False
                or _integer(spu_literal, "function_boundaries_promoted") != 0):
            raise CoverageFormatError("SPU LQR reads must remain separate from code/data classification")
        metrics["spu"]["raw_job_literal_read_evidence"] = {
            "read_window_bytes": literal_bytes,
            "lqr_instruction_references": literal_refs,
            "images": literal_images,
        }
    if spu_unowned_cfg is not None:
        unowned_bytes = _integer(spu_unowned_cfg, "reachable_unowned_instruction_bytes")
        unowned_count = _integer(spu_unowned_cfg, "reachable_unowned_instruction_count")
        direct_targets = _integer(spu_unowned_cfg, "direct_flow_target_count_in_unowned")
        unowned_images = _integer(spu_unowned_cfg, "elf_images")
        candidate_overlap = _integer(
            spu_unowned_cfg, "unowned_instructions_overlapping_candidate_cfg_count")
        new_count = _integer(
            spu_unowned_cfg, "new_unowned_instructions_beyond_candidate_cfg_count")
        new_bytes = _integer(
            spu_unowned_cfg, "new_unowned_instruction_bytes_beyond_candidate_cfg")
        combined_union = _integer(
            spu_unowned_cfg, "candidate_cfg_plus_all_roots_new_instruction_bytes")
        if (unowned_bytes != unowned_count * 4 or unowned_bytes > _integer(spu_elf, "scanned_bytes")
                or direct_targets > unowned_count
                or candidate_overlap + new_count != unowned_count or new_bytes != new_count * 4
                or combined_union > _integer(spu_elf, "scanned_bytes")
                or _integer(spu_unowned_cfg, "function_boundaries_promoted") != 0
                or spu_unowned_cfg.get("semantic_code_data_classification") is not False):
            raise CoverageFormatError("SPU all-roots CFG fragments must remain byte-verified and nonboundary evidence")
        metrics["spu"]["all_roots_unowned_instruction_evidence"] = {
            "instruction_bytes": unowned_bytes,
            "instruction_count": unowned_count,
            "overlap_with_candidate_cfg_bytes": candidate_overlap * 4,
            "new_disjoint_instruction_bytes": new_bytes,
            "candidate_cfg_plus_reachable_union_bytes": combined_union,
            "direct_flow_targets": direct_targets,
            "images": unowned_images,
        }
    return metrics


def render_section(metrics: dict[str, Any]) -> str:
    if metrics.get("schema") != STATUS_SCHEMA:
        raise CoverageFormatError("unsupported public coverage snapshot schema")
    ppu, spu, hle = metrics["ppu"], metrics["spu"], metrics["hle_import_stubs"]
    elf, raw = spu["elf_images"], spu["raw_job_images"]
    return "\n".join([
        START,
        "### Structural coverage snapshot",
        "",
        "These are separate evidence populations, **not a single decompilation or gameplay-completeness percentage**.",
        "This aggregate snapshot is generated locally from the selected hash-pinned analysis report; GitHub Actions verifies it against the versioned numeric snapshot. CI does not need or analyze the game ELF.",
        "",
        "| Population | Current evidence | Scope and meaning |",
        "|---|---:|---|",
        f"| PPU instruction evidence | {ppu['verified_instruction_evidence_percent_of_ghidra_blocks']:.2f}% | {ppu['verified_instruction_evidence_bytes']:,} bytes / {ppu['ghidra_executable_block_bytes']:,} saved Ghidra executable-block bytes; adds {ppu['bounded_switch_table_reachable_bytes']:,} reachable instruction bytes and separately validates {ppu['bounded_switch_table_data_bytes']:,} table-data bytes from {ppu['bounded_switch_table_count']} bounded switches |",
        f"| PPU evidence / executable ELF bytes | {ppu['verified_instruction_evidence_percent_of_elf_pf_x']:.2f}% | Same instruction-evidence bytes / {ppu['elf_pf_x_bytes']:,} file-backed ELF `PT_LOAD PF_X` bytes; {ppu['ghidra_unclassified_bytes_after_cfg']:,} Ghidra-block bytes remain unclassified after CFG and switch-table evidence |",
        f"| PPU generated definitions | {ppu['generated_emission_percent']:.4f}% | {ppu['generated_definitions']:,} / {ppu['inventory_functions']:,} inventory entries emitted; this is not function-boundary confirmation |",
        f"| PPU generated starts matched by Ghidra | {ppu['exact_ghidra_start_match_percent']:.2f}% | {ppu['exact_ghidra_start_matches']:,} / {ppu['generated_definitions']:,} exact start matches; {ppu['generated_only_unconfirmed_starts']:,} lack a Ghidra boundary, of which {ppu['supplementary_confirmed_generated_only_starts']:,} have separate boundary proof and {ppu['remaining_unconfirmed_generated_only_starts']:,} remain unconfirmed |",
        f"| PPU supplementary function boundaries | {ppu['supplementary_boundaries_in_generated_inventory']:,} validated | {ppu['supplementary_boundary_percent_of_generated_only_starts']:.2f}% of generated starts without a Ghidra boundary; {ppu['supplementary_boundary_body_bytes']:,} body bytes already overlap verified instruction evidence; no canonical boundary promotion |",
        f"| HLE import-stub boundaries missing from Ghidra | {ppu['supplementary_hle_stub_boundaries']:,} validated | Exact ELF import tuples and 14-word PPC64 stubs; {ppu['supplementary_hle_stub_body_bytes']:,} body bytes already in instruction/CFG evidence; no new bytes or canonical boundary promotion |",
        f"| SPU ELF function-body union | {elf['function_body_percent']:.2f}% | {elf['function_body_bytes']:,} / {elf['scanned_bytes']:,} executable-section bytes across {elf['images']} images, using saved Ghidra body ranges |",
        *([f"| SPU ELF union with supplementary reachable instructions | {spu['elf_reachable_cfg_union']['instruction_percent']:.2f}% | {spu['elf_reachable_cfg_union']['instruction_bytes']:,} / {spu['elf_reachable_cfg_union']['scanned_bytes']:,} bytes; adds {spu['elf_reachable_cfg_union']['new_bytes_after_candidate_cfg_union']:,} verified reachable instruction bytes after CFG candidates, including {spu['elf_reachable_cfg_union'].get('ila_indirect_branch_fragment_bytes', 0):,} from {spu['elf_reachable_cfg_union'].get('ila_indirect_branch_sites', 0)} exact `ila`/branch fragments; {spu['elf_reachable_cfg_union']['function_boundaries_promoted']} function boundaries promoted |"] if "elf_reachable_cfg_union" in spu else []),
        f"| SPU raw-job body union | {raw['function_body_percent']:.2f}% | {raw['function_body_bytes']:,} / {raw['scanned_bytes']:,} blob bytes across {raw['images']} jobs; code/data boundaries are unknown |",
        *([f"| SPU ELF all-roots unowned CFG evidence | {spu['all_roots_unowned_instruction_evidence']['instruction_bytes']:,} bytes observed | {spu['all_roots_unowned_instruction_evidence']['instruction_count']:,} reachable candidate instructions beyond saved bodies across {spu['all_roots_unowned_instruction_evidence']['images']} images; {spu['all_roots_unowned_instruction_evidence']['overlap_with_candidate_cfg_bytes']:,} bytes overlap the existing candidate CFG union, so {spu['all_roots_unowned_instruction_evidence']['new_disjoint_instruction_bytes']:,} bytes are new; combined candidate CFG union {spu['all_roots_unowned_instruction_evidence']['candidate_cfg_plus_reachable_union_bytes']:,} bytes; may include decoded data, no function boundaries promoted |"] if "all_roots_unowned_instruction_evidence" in spu else []),
        *([f"| SPU raw-job literal-read evidence | {spu['raw_job_literal_read_evidence']['read_window_bytes']:,} bytes | Exact LQR read windows from {spu['raw_job_literal_read_evidence']['lqr_instruction_references']:,} instructions across {spu['raw_job_literal_read_evidence']['images']} images; separate evidence, not code coverage or proof of exclusive data |"] if "raw_job_literal_read_evidence" in spu else []),
        f"| HLE import stubs in generated inventory | {hle['generated_inventory_percent']:.2f}% | {hle['generated_inventory_entries']:,} / {hle['total']:,}; separate from game-owned PPU coverage |",
        f"| HLE import stubs with exact Ghidra starts | {hle['exact_ghidra_start_percent']:.2f}% | {hle['exact_ghidra_starts']:,} / {hle['total']:,} exact entry starts |",
        f"| HLE import starts with exact address evidence | {hle['identified_import_start_percent']:.2f}% | {hle['exact_ghidra_starts']:,} Ghidra starts + {hle['exact_elf_table_starts_outside_ghidra']:,} exact ELF import-table addresses outside Ghidra; no body-coverage claim |",
        "",
        "Decoder agreement and byte coverage do not establish semantic understanding. Supplementary PPU boundaries and SPU instruction evidence remain separate from canonical Ghidra function ranges; the PPU bodies overlap verified instruction bytes, and SPU raw-job scans may include data. The versioned snapshot is refreshed from a local report with `python3 tools/update_readme_coverage.py --summary " + CURRENT_SUMMARY + "`.",
        END,
    ])


def replace_section(readme: str, section: str) -> str:
    if readme.count(START) != 1 or readme.count(END) != 1:
        raise CoverageFormatError("README must contain exactly one structural coverage marker pair")
    start = readme.index(START)
    end = readme.index(END) + len(END)
    if end < start:
        raise CoverageFormatError("README structural coverage markers are out of order")
    return readme[:start] + section + readme[end:]


def atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as stream:
        stream.write(data)
        temporary = Path(stream.name)
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--summary", type=Path, help="local sanitized structural coverage summary JSON")
    parser.add_argument("--status-json", type=Path, default=ROOT / "docs/coverage_metrics.json",
                        help="versioned aggregate-only metric snapshot")
    parser.add_argument("--readme", type=Path, default=ROOT / "README.md")
    parser.add_argument("--check", action="store_true", help="verify README matches the versioned snapshot")
    args = parser.parse_args(argv)
    try:
        if args.check and args.summary:
            parser.error("--check cannot be combined with --summary")
        if args.summary:
            metrics = public_metrics(json.loads(args.summary.read_text(encoding="utf-8")))
            atomic_write(args.status_json, json.dumps(metrics, indent=2, sort_keys=True) + "\n")
        else:
            metrics = json.loads(args.status_json.read_text(encoding="utf-8"))
            if metrics.get("schema") != STATUS_SCHEMA:
                raise CoverageFormatError("unsupported public coverage snapshot schema")
        original = args.readme.read_text(encoding="utf-8")
        updated = replace_section(original, render_section(metrics))
        if args.check:
            if original != updated:
                print("README structural coverage section is out of date")
                return 1
            print("README structural coverage section matches the public snapshot")
            return 0
        atomic_write(args.readme, updated)
        print(f"Updated {args.readme} from {args.status_json}")
        return 0
    except (OSError, KeyError, TypeError, json.JSONDecodeError, CoverageFormatError) as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
