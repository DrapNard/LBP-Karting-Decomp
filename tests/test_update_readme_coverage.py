from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools/update_readme_coverage.py"
SPEC = importlib.util.spec_from_file_location("update_readme_coverage", MODULE)
API = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = API
SPEC.loader.exec_module(API)


def sample_report():
    return {
        "schema": "lbpk.structural-coverage-summary.v1",
        "ppu": {
            "generated_functions": 9,
            "functions_total": 10,
            "ghidra_listing_executable_block_bytes": 1000,
            "structural_byte_accounting": {
                "ghidra_instruction_bytes": 700,
                "ghidra_defined_data_bytes": 50,
                "ghidra_unclassified_bytes": 250,
                "total_bytes": 2000,
            },
            "generated_only_start_entry_word_checks": {
                "generated_entry_cfg_reachability": {
                    "instruction_evidence_bytes_including_reachable_cfg": 900,
                    "reachable_all_three_decoder_bytes": 200,
                    "remaining_ghidra_unclassified_bytes_after_cfg": 50,
                },
            },
            "function_start_provenance": {
                "generated_candidate_denominator": 9,
                "opd_confirmed_starts": 5,
                "ghidra_additional_starts_not_in_opd": 2,
                "generated_only_unconfirmed_candidates": 2,
                "generated_only_hle_import_stubs_with_exact_elf_table_evidence": 1,
                "partition_complete": True,
            },
        },
        "spu": {"structural_byte_coverage": {
            "elf": {"images": 2, "scanned_bytes": 100, "ghidra_function_body_union_bytes": 60,
                    "decoder_recognized_bytes": 100},
            "raw_job": {"images": 1, "scanned_bytes": 20, "ghidra_function_body_union_bytes": 10,
                        "decoder_recognized_bytes": 18},
        }},
        "hle_imports": {
            "stubs": 4,
            "generated_inventory_entries": 4,
            "exact_ghidra_start_count": 3,
        },
    }


class PublicCoverageReadmeTests(unittest.TestCase):
    def test_sanitizes_and_preserves_distinct_populations(self):
        metrics = API.public_metrics(sample_report())
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_percent_of_ghidra_blocks"], 90.0)
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_percent_of_elf_pf_x"], 45.0)
        self.assertEqual(metrics["ppu"]["exact_ghidra_start_matches"], 7)
        self.assertEqual(metrics["ppu"]["generated_only_unconfirmed_starts"], 2)
        self.assertEqual(metrics["spu"]["elf_images"]["function_body_percent"], 60.0)
        self.assertEqual(metrics["hle_import_stubs"]["exact_ghidra_start_percent"], 75.0)
        self.assertEqual(metrics["hle_import_stubs"]["identified_import_start_percent"], 100.0)
        serialized = json.dumps(metrics)
        self.assertNotIn("addresses", serialized)
        self.assertNotIn("fingerprint", serialized)
        section = API.render_section(metrics)
        self.assertIn("not a single decompilation", section)
        self.assertIn("60.00%", section)
        self.assertIn("77.78%", section)
        self.assertIn("4 exact entry starts", section)
        self.assertIn(API.CURRENT_SUMMARY, section)
        self.assertIn("lack a Ghidra boundary", section)

    def test_publishes_lqr_read_evidence_without_claiming_data_exclusivity(self):
        report = sample_report()
        report["spu"]["literal_read_evidence"] = {
            "literal_data_read_bytes_outside_saved_code_evidence": 1984,
            "lqr_instruction_references": 170,
            "raw_job_images": 15,
            "exclusive_data_or_code_free_classification": False,
            "function_boundaries_promoted": 0,
        }
        metrics = API.public_metrics(report)
        literal = metrics["spu"]["raw_job_literal_read_evidence"]
        self.assertEqual(literal["read_window_bytes"], 1984)
        self.assertEqual(literal["lqr_instruction_references"], 170)
        section = API.render_section(metrics)
        self.assertIn("1,984 bytes", section)
        self.assertIn("not code coverage or proof of exclusive data", section)

    def test_publishes_all_roots_spu_fragments_without_promoting_boundaries(self):
        report = sample_report()
        report["spu"]["all_roots_unowned_instruction_evidence"] = {
            "reachable_unowned_instruction_bytes": 88,
            "reachable_unowned_instruction_count": 22,
            "direct_flow_target_count_in_unowned": 3,
            "unowned_instructions_overlapping_candidate_cfg_count": 10,
            "new_unowned_instructions_beyond_candidate_cfg_count": 12,
            "new_unowned_instruction_bytes_beyond_candidate_cfg": 48,
            "candidate_cfg_plus_all_roots_new_instruction_bytes": 88,
            "elf_images": 25,
            "function_boundaries_promoted": 0,
            "semantic_code_data_classification": False,
        }
        metrics = API.public_metrics(report)
        metric = metrics["spu"]["all_roots_unowned_instruction_evidence"]
        self.assertEqual(metric["instruction_bytes"], 88)
        self.assertEqual(metric["instruction_count"], 22)
        self.assertEqual(metric["new_disjoint_instruction_bytes"], 48)
        self.assertEqual(metric["candidate_cfg_plus_reachable_union_bytes"], 88)
        section = API.render_section(metrics)
        self.assertIn("88 bytes", section)
        self.assertIn("may include decoded data", section)
        self.assertIn("no function boundaries promoted", section)

    def test_rejects_inconsistent_function_start_partition(self):
        report = sample_report()
        report["ppu"]["function_start_provenance"]["generated_only_unconfirmed_candidates"] = 1
        with self.assertRaisesRegex(API.CoverageFormatError, "provenance partition"):
            API.public_metrics(report)

    def test_publishes_supplementary_ppu_boundaries_without_counting_new_bytes(self):
        report = sample_report()
        report["ppu"]["supplementary_function_boundary_candidates"] = {
            "accepted_supplementary_function_boundaries": 2,
            "accepted_generated_inventory_starts": 2,
            "accepted_starts_outside_generated_inventory": 0,
            "accepted_supplementary_body_bytes": 16,
            "body_bytes_already_in_verified_cfg_instruction_union": 16,
            "new_disjoint_instruction_bytes": 0,
            "canonical_function_boundaries_promoted": 0,
            "verified_callsite_count": 3,
            "rejected_candidates": 0,
        }
        metrics = API.public_metrics(report)
        ppu = metrics["ppu"]
        self.assertEqual(ppu["supplementary_boundaries_in_generated_inventory"], 2)
        self.assertEqual(ppu["supplementary_boundary_percent_of_generated_only_starts"], 100.0)
        self.assertEqual(ppu["supplementary_boundary_body_bytes"], 16)
        self.assertEqual(ppu["supplementary_boundary_new_instruction_bytes"], 0)
        self.assertIn("2 validated", API.render_section(metrics))
        self.assertIn("16 body bytes already overlap verified instruction evidence", API.render_section(metrics))

    def test_publishes_hle_stub_boundaries_without_inflating_instruction_bytes(self):
        report = sample_report()
        ppu = report["ppu"]
        ppu["supplementary_function_boundary_candidates"] = {
            "accepted_supplementary_function_boundaries": 1,
            "accepted_generated_inventory_starts": 1,
            "accepted_starts_outside_generated_inventory": 0,
            "accepted_supplementary_body_bytes": 8,
            "body_bytes_already_in_verified_cfg_instruction_union": 8,
            "new_disjoint_instruction_bytes": 0,
            "canonical_function_boundaries_promoted": 0,
        }
        ppu["supplementary_hle_stub_function_boundaries"] = {
            "validated_supplementary_function_boundaries": 1,
            "validated_import_stub_body_bytes": 56,
            "body_bytes_already_in_ghidra_instruction_ranges": 0,
            "body_bytes_in_ghidra_unclassified_ranges": 56,
            "unclassified_body_bytes_already_reachable_in_generated_cfg": 56,
            "new_instruction_bytes": 0,
            "canonical_function_boundaries_promoted": 0,
            "disjoint_from_other_supplementary_boundary_audits": True,
        }
        ppu["function_start_provenance"].update({
            "generated_only_candidates_with_supplementary_boundary_proof": 2,
            "generated_only_candidates_remaining_unconfirmed_after_supplementary_boundaries": 0,
        })
        metrics = API.public_metrics(report)
        self.assertEqual(metrics["ppu"]["supplementary_hle_stub_boundaries"], 1)
        self.assertEqual(metrics["ppu"]["supplementary_hle_stub_body_bytes"], 56)
        self.assertEqual(metrics["ppu"]["supplementary_confirmed_generated_only_starts"], 2)
        self.assertEqual(metrics["ppu"]["remaining_unconfirmed_generated_only_starts"], 0)
        self.assertIn("14-word PPC64 stubs", API.render_section(metrics))

    def test_rejects_supplementary_ppu_byte_or_boundary_promotion(self):
        report = sample_report()
        report["ppu"]["supplementary_function_boundary_candidates"] = {
            "accepted_supplementary_function_boundaries": 1,
            "accepted_generated_inventory_starts": 1,
            "accepted_starts_outside_generated_inventory": 0,
            "accepted_supplementary_body_bytes": 8,
            "body_bytes_already_in_verified_cfg_instruction_union": 0,
            "new_disjoint_instruction_bytes": 8,
            "canonical_function_boundaries_promoted": 1,
        }
        with self.assertRaisesRegex(API.CoverageFormatError, "supplementary PPU boundary evidence"):
            API.public_metrics(report)

    def test_rejects_inconsistent_cfg_byte_total(self):
        report = sample_report()
        report["ppu"]["generated_only_start_entry_word_checks"][
            "generated_entry_cfg_reachability"]["reachable_all_three_decoder_bytes"] = 199
        with self.assertRaisesRegex(API.CoverageFormatError, "inconsistent"):
            API.public_metrics(report)

    def test_publishes_separate_supplementary_spu_union_without_promoting_functions(self):
        report = sample_report()
        report["spu"]["candidate_body_cfg_closure"] = {
            "saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes": 70,
            "supplementary_instruction_byte_union_with_code_initialized_entry_fragments": 75,
        }
        report["spu"]["direct_flow_target_instruction_bytes"] = {
            "candidate_union_plus_new_reachable_unowned_instructions_bytes": 82,
            "reachable_unowned_instruction_count": 3,
            "reachable_unowned_instruction_bytes": 12,
            "reachable_unowned_new_supplemental_instruction_bytes": 7,
            "function_boundaries_promoted": 0,
        }
        metrics = API.public_metrics(report)
        self.assertEqual(metrics["spu"]["elf_reachable_cfg_union"]["instruction_percent"], 82.0)
        self.assertEqual(metrics["spu"]["elf_reachable_cfg_union"]["new_bytes_after_candidate_cfg_union"], 7)
        rendered = API.render_section(metrics)
        self.assertIn("supplementary reachable instructions", rendered)
        self.assertIn("adds 7 verified reachable instruction bytes", rendered)
        self.assertIn("0 function boundaries promoted", rendered)

    def test_prefers_disjoint_ila_fragments_in_the_supplementary_spu_union(self):
        report = sample_report()
        report["spu"]["candidate_body_cfg_closure"] = {
            "supplementary_instruction_byte_union_with_code_initialized_entry_fragments": 75,
        }
        report["spu"]["direct_flow_target_instruction_bytes"] = {
            "candidate_union_plus_new_reachable_unowned_instructions_bytes": 82,
            "reachable_unowned_instruction_count": 3,
            "reachable_unowned_instruction_bytes": 12,
            "reachable_unowned_new_supplemental_instruction_bytes": 7,
            "function_boundaries_promoted": 0,
        }
        report["spu"]["ila_indirect_branch_reachability"] = {
            "exact_ila_indirect_branch_sites": 1,
            "reachable_unowned_instruction_bytes": 4,
            "prior_supplementary_instruction_evidence_union_bytes": 82,
            "supplementary_instruction_evidence_union_with_ila_fragments_bytes": 86,
            "function_boundaries_promoted": 0,
        }
        metrics = API.public_metrics(report)
        union = metrics["spu"]["elf_reachable_cfg_union"]
        self.assertEqual(union["instruction_bytes"], 86)
        self.assertEqual(union["ila_indirect_branch_fragment_bytes"], 4)
        self.assertEqual(union["new_bytes_after_candidate_cfg_union"], 11)
        self.assertIn("including 4 from 1 exact `ila`/branch fragments", API.render_section(metrics))

    def test_includes_bounded_switch_cfg_without_claiming_boundaries(self):
        report = sample_report()
        cfg = report["ppu"]["generated_only_start_entry_word_checks"]["generated_entry_cfg_reachability"]
        cfg["instruction_evidence_bytes_including_reachable_cfg"] = 920
        cfg["additional_bounded_switch_cfg_bytes"] = 20
        cfg["combined_reachable_cfg_bytes"] = 220
        cfg["remaining_ghidra_unclassified_bytes_after_cfg"] = 30
        report["ppu"]["generated_only_start_entry_word_checks"]["bounded_switch_table_reachability"] = {
            "newly_reachable_instruction_bytes": 20,
            "newly_classified_unclassified_table_data_bytes": 8,
            "resolved_switch_table_count": 2,
            "prior_cfg_overlap_instruction_count": 0,
            "function_boundaries_promoted": 0,
        }
        metrics = API.public_metrics(report)
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_bytes"], 920)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_reachable_bytes"], 20)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_count"], 2)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_data_bytes"], 8)
        serialized = json.dumps(metrics)
        self.assertNotIn("dispatch_pc", serialized)
        self.assertIn("adds 20 reachable instruction bytes and separately validates 8 table-data bytes",
                      API.render_section(metrics))

    def test_includes_reachable_indirect_switch_cfg_in_union(self):
        report = sample_report()
        cfg = report["ppu"]["generated_only_start_entry_word_checks"][
            "generated_entry_cfg_reachability"]
        cfg.update({
            "instruction_evidence_bytes_including_reachable_cfg": 932,
            "additional_bounded_switch_cfg_bytes": 20,
            "combined_reachable_cfg_bytes": 232,
            "reachable_indirect_switch_bytes": 12,
            "remaining_ghidra_unclassified_bytes_after_cfg_and_switch_data": 25,
        })
        report["ppu"]["generated_only_start_entry_word_checks"][
            "bounded_switch_table_reachability"] = {
                "newly_reachable_instruction_bytes": 20,
                "newly_classified_unclassified_table_data_bytes": 8,
                "resolved_switch_table_count": 2,
                "prior_cfg_overlap_instruction_count": 0,
                "function_boundaries_promoted": 0,
            }
        report["ppu"]["reachable_indirect_switches"] = {
            "new_disjoint_instruction_bytes": 12,
            "new_disjoint_instruction_count": 3,
            "newly_classified_unclassified_table_data_bytes": 4,
            "validated_switch_table_count": 1,
            "canonical_function_boundaries_promoted": 0,
        }
        metrics = API.public_metrics(report)
        self.assertEqual(metrics["ppu"]["verified_instruction_evidence_bytes"], 932)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_reachable_bytes"], 32)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_count"], 3)
        self.assertEqual(metrics["ppu"]["bounded_switch_table_data_bytes"], 12)
        self.assertEqual(metrics["ppu"]["ghidra_unclassified_bytes_after_cfg"], 25)
        self.assertIn("adds 32 reachable instruction bytes and separately validates 12 table-data bytes",
                      API.render_section(metrics))

    def test_rejects_bounded_switch_cfg_boundary_claim(self):
        report = sample_report()
        checks = report["ppu"]["generated_only_start_entry_word_checks"]
        checks["bounded_switch_table_reachability"] = {
            "newly_reachable_instruction_bytes": 20,
            "newly_classified_unclassified_table_data_bytes": 8,
            "resolved_switch_table_count": 2,
            "prior_cfg_overlap_instruction_count": 0,
            "function_boundaries_promoted": 1,
        }
        checks["generated_entry_cfg_reachability"].update({
            "instruction_evidence_bytes_including_reachable_cfg": 920,
            "additional_bounded_switch_cfg_bytes": 20,
            "combined_reachable_cfg_bytes": 220,
        })
        with self.assertRaisesRegex(API.CoverageFormatError, "bounded-switch CFG"):
            API.public_metrics(report)

    def test_replaces_only_one_marker_pair(self):
        status = API.public_metrics(sample_report())
        original = "# Title\n\n<!-- structural-coverage:start -->\nold\n<!-- structural-coverage:end -->\n\nend\n"
        updated = API.replace_section(original, API.render_section(status))
        self.assertIn("# Title", updated)
        self.assertTrue(updated.endswith("\n\nend\n"))
        with self.assertRaisesRegex(API.CoverageFormatError, "exactly one"):
            API.replace_section(original + "\n" + API.START + "\n" + API.END, "x")

    def test_cli_writes_snapshot_and_check_detects_stale_readme(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            tmp = Path(temp_dir)
            report_path = tmp / "report.json"
            status_path = tmp / "status.json"
            readme_path = tmp / "README.md"
            report_path.write_text(json.dumps(sample_report()))
            readme_path.write_text(f"# Test\n\n{API.START}\nold\n{API.END}\n")
            self.assertEqual(API.main(["--summary", str(report_path), "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 0)
            self.assertEqual(API.main(["--check", "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 0)
            readme_path.write_text(readme_path.read_text().replace("90.00%", "89.00%"))
            self.assertEqual(API.main(["--check", "--status-json", str(status_path),
                                       "--readme", str(readme_path)]), 1)


if __name__ == "__main__":
    unittest.main()
