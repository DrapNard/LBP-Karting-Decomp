from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import summarize_structural_coverage as API


class StructuralCoverageTests(unittest.TestCase):
    def fixtures(self):
        inventory = {"summary": {
            "ppu_function_count": 10,
            "ppu_generated_function_count": 5,
            "ppu_ghidra_function_count": 4,
            "ppu_generated_ghidra_overlap": 3,
            "ppu_categories": {"unknown": 10},
            "ppu_libraries": {"unknown": 10},
        }, "ppu_functions": [
            {"address": "0x100", "generated_definition": True},
            {"address": "0x200", "generated_definition": True},
            {"address": "0x300", "generated_definition": True},
            {"address": "0x400", "generated_definition": True},
            {"address": "0x500", "generated_definition": True},
            {"address": "0x700", "generated_definition": False},
        ]}
        ghidra = {"functions": [
            {"addr": "0x100"}, {"addr": "0x200"},
            {"addr": "0x300"}, {"addr": "0x600"},
        ]}
        opd = [{"start": "0x100"}, {"start": "0x200"}]
        hle = {"summary": {
            "import_library_count": 1,
            "import_function_count": 4,
            "unique_import_stub_addresses": 4,
            "unique_elf_supported_owner_assignment_count": 4,
            "generated_inventory_entry_count": 4,
            "exact_ghidra_start_count": 3,
            "owner_assignment_coverage": 1.0,
            "ghidra_exact_start_coverage": 0.75,
            "native_source_file_coverage": 0.5,
            "native_source_abstention_count": 2,
        }, "sources": {"elf_sha256": "synthetic-elf-sha",
                       "code_inventory_sha256": "inv-sha",
                       "ghidra_inventory_sha256": "gh-sha"},
        "import_functions": [
            {"address": "0x100", "module": "synthetic", "ghidra_exact": True},
            {"address": "0x200", "module": "synthetic", "ghidra_exact": True},
            {"address": "0x300", "module": "synthetic", "ghidra_exact": True},
            {"address": "0x400", "module": "synthetic", "ghidra_exact": False},
        ], "modules": [
            {"module": "synthetic", "import_function_count": 4,
             "exact_ghidra_start_count": 3,
             "exact_local_source_definition_count": 2,
             "source_abstention_count": 2},
        ]}
        spu = {"images": [
            {"kind": "elf", "registration": {"status": "verified_registered"},
             "semantic_classification": {"domain": "unknown"}},
            {"kind": "raw_job", "registration": {"status": "unverified"},
             "semantic_classification": {"domain": "unknown"}},
        ], "summary": {"kinds": {"elf": 1, "raw_job": 1}, "semantically_classified": 0}}
        mapping = {"coverage": {
            "binary_ranges": {"ghidra_range_union_percent_of_executable_file_bytes": 42.0},
            "inventory": {},
        }, "inputs": {"source_elf": {"sha256": "synthetic-elf-sha"}},
        "verified_evidence": {"ppu_decode_crosscheck": {
            "functions_with_capstone_radare2_rizin_and_elf_byte_concordance": 3}}}
        listing = {"totals": {"function_range_union_bytes": 400, "executable_bytes": 1000,
                              "instruction_bytes": 500, "defined_data_bytes": 10,
                              "unclassified_bytes": 490}}
        mapping["coverage"]["binary_ranges"]["executable_file_backed_bytes"] = 2000
        mapping["coverage"]["binary_ranges"].update({
            "pt_load_pf_x_outside_ghidra_executable_memory_bytes": 1000,
            "pt_load_pf_x_outside_ghidra_inside_allocated_nonexec_section_bytes": 900,
            "pt_load_pf_x_outside_ghidra_inside_exec_section_bytes": 0,
            "pt_load_pf_x_outside_ghidra_outside_allocated_sections_bytes": 100,
        })
        return inventory, ghidra, hle, spu, mapping, listing, opd

    def test_keeps_function_import_and_spu_populations_separate(self):
        report = API.summarize(*self.fixtures(), {"input": "synthetic-hash"})
        self.assertEqual(report["ppu"]["ghidra_range_coverage_ratio"], 0.4)
        provenance = report["ppu"]["function_start_provenance"]
        self.assertEqual(provenance["generated_candidate_denominator"], 5)
        self.assertEqual(provenance["opd_confirmed_starts"], 2)
        self.assertEqual(provenance["ghidra_additional_starts_not_in_opd"], 1)
        self.assertEqual(provenance["generated_only_unconfirmed_candidates"], 2)
        self.assertEqual(provenance["generated_only_hle_import_stubs_with_exact_elf_table_evidence"], 1)
        self.assertEqual(provenance["generated_only_other_unconfirmed_candidates"], 1)
        self.assertEqual(provenance["hle_import_starts_missing_exact_ghidra_boundary"], 1)
        self.assertEqual(provenance["ghidra_only_anomaly_count_excluded"], 1)
        self.assertTrue(provenance["partition_complete"])
        self.assertIn("not a whole-binary", provenance["unit"])
        self.assertEqual(report["ppu"]["exact_ghidra_function_body_address_union_bytes"], 400)
        self.assertEqual(report["ppu"]["ghidra_listing_executable_block_bytes"], 1000)
        self.assertEqual(report["ppu"]["elf_pf_x_file_backed_byte_denominator"], 2000)
        self.assertEqual(report["ppu"]["exact_function_body_union_count_as_percent_of_elf_pf_x_file_backed_bytes"], 20.0)
        byte_accounting = report["ppu"]["structural_byte_accounting"]
        self.assertEqual(byte_accounting["accounted_bytes"], 2000)
        self.assertEqual(byte_accounting["accounting_percent"], 100.0)
        self.assertEqual(byte_accounting["instruction_bytes_percent_of_elf_pf_x"], 25.0)
        self.assertEqual(byte_accounting["unclassified_or_unmapped_bytes"], 590)
        self.assertEqual(byte_accounting["pt_load_pf_x_outside_ghidra_in_allocated_nonexec_sections_bytes"], 900)
        self.assertNotIn("executable_file_byte_range_coverage_percent", report["ppu"])
        self.assertEqual(report["hle_imports"]["stubs"], 4)
        self.assertEqual(report["hle_imports"]["generated_inventory_entries"], 4)
        self.assertEqual(report["hle_imports"]["exact_ghidra_start_count"], 3)
        self.assertEqual(report["spu"]["images"], 2)
        self.assertEqual(report["spu"]["hash_verified_images"], 1)
        self.assertIn("not functions", report["spu"]["population"])

    def test_rejects_hle_report_joined_to_different_source_snapshot(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        input_hashes = {"inventory": "inv-sha", "ghidra": "gh-sha"}
        API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, input_hashes)
        hle["sources"]["ghidra_inventory_sha256"] = "older-ghidra-sha"
        with self.assertRaisesRegex(API.CoverageError, "Ghidra inventory hash"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, input_hashes)

    def test_rejects_inventory_ghidra_count_disagreement(self):
        inventory, ghidra, hle, spu, mapping, listing, _opd = self.fixtures()
        ghidra["functions"].pop()
        with self.assertRaisesRegex(API.CoverageError, "count disagrees"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, [], {})

    def test_rejects_inconsistent_function_overlap(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        inventory["summary"]["ppu_generated_ghidra_overlap"] = 11
        with self.assertRaisesRegex(API.CoverageError, "internally inconsistent"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {})

    def test_rejects_opd_confirmed_start_missing_from_generated(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        opd.append({"start": "0x800"})
        with self.assertRaisesRegex(API.CoverageError, "OPD-confirmed starts are missing"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {})

    def test_rejects_incomplete_byte_partition(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        listing["totals"]["unclassified_bytes"] -= 1
        with self.assertRaisesRegex(API.CoverageError, "partition"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {})

    def test_candidate_triage_is_evidence_only_and_must_match_partition(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        triage = {
            "schema": "lbpk.ppu-generated-start-triage.v1",
            "elf_sha256": "synthetic-elf-sha",
            "counts": {"generated_starts": 5,
                       "generated_only_unconfirmed_candidates": 2},
            "candidate_evidence_buckets": [
                {"evidence": "candidate", "count": 2, "sample_addresses_private": ["0x1"]}],
        }
        report = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {}, triage)
        summary = report["ppu"]["generated_only_candidate_triage"]
        self.assertEqual(summary["candidate_count"], 2)
        self.assertNotIn("sample_addresses_private", summary["evidence_buckets"][0])
        self.assertIn("do not confirm", summary["unit"])
        triage["counts"]["generated_only_unconfirmed_candidates"] = 1
        with self.assertRaisesRegex(API.CoverageError, "disagrees"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {}, triage)

    def test_summarizes_spu_elf_and_raw_decode_populations_separately(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        report = {
            "schema": "lbpk.spu-body-decode-correlation.v1",
            "totals": {
                "elf": {"images": 1, "scanned_bytes": 16, "decoded_bytes": 16,
                        "ghidra_function_body_union_bytes": 12,
                        "decoded_bytes_inside_function_bodies": 12,
                        "decoded_bytes_outside_function_bodies": 4,
                        "undecoded_word_bytes": 0, "entry_offset_present_images": 1,
                        "entry_exact_ghidra_function_matches": 1,
                        "entry_inside_ghidra_function_bodies": 1},
                "raw_job": {"images": 1, "scanned_bytes": 8, "decoded_bytes": 4,
                            "ghidra_function_body_union_bytes": 4,
                            "decoded_bytes_inside_function_bodies": 4,
                            "decoded_bytes_outside_function_bodies": 0,
                            "undecoded_word_bytes": 4, "entry_offset_present_images": 1,
                            "entry_exact_ghidra_function_matches": 1,
                            "entry_inside_ghidra_function_bodies": 1},
            },
        }
        summary = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                               spu_body_decode=report)["spu"]["structural_byte_coverage"]
        self.assertEqual(summary["elf"]["decoder_recognized_percent"], 100.0)
        self.assertEqual(summary["elf"]["function_body_percent_of_scanned_bytes"], 75.0)
        self.assertEqual(summary["raw_job"]["decoder_recognized_percent"], 50.0)
        self.assertIn("code/data boundary unknown", summary["raw_job"]["scan_scope"])
        self.assertEqual(summary["raw_job"]["entrypoint_correlation"]["entry_matches_exact_ghidra_function_start"], 1)

    def test_summarizes_hash_joined_spu_cfg_reachability_separately(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        image_rows = [
            {"fingerprint": "ELF", "kind": "elf", "source_sha256": "a" * 64,
             "ghidra_range_sha256": "b" * 64, "reachable_instruction_count": 20,
             "reachable_instruction_bytes": 80,
             "reachable_bytes_outside_saved_function_bodies": 0,
             "reachable_unowned_instruction_count": 0,
             "unresolved_or_indirect_flow_count": 1, "missing_instruction_count": 0,
             "out_of_scope_target_count": 0, "local_decoder_unknown_reachable_instruction_count": 0,
             "root_policy": "all_saved_ghidra_function_entries"},
            {"fingerprint": "RAW", "kind": "raw_job", "source_sha256": "c" * 64,
             "ghidra_range_sha256": "d" * 64, "reachable_instruction_count": 5,
             "reachable_instruction_bytes": 20,
             "reachable_bytes_outside_saved_function_bodies": 0,
             "reachable_unowned_instruction_count": 0,
             "unresolved_or_indirect_flow_count": 0, "missing_instruction_count": 0,
             "out_of_scope_target_count": 0, "local_decoder_unknown_reachable_instruction_count": 0,
             "root_policy": "verified_image_entry"},
        ]
        fields = ("reachable_instruction_count", "reachable_instruction_bytes",
                  "reachable_bytes_outside_saved_function_bodies", "reachable_unowned_instruction_count",
                  "unresolved_or_indirect_flow_count", "missing_instruction_count",
                  "out_of_scope_target_count", "local_decoder_unknown_reachable_instruction_count")
        by_kind = {}
        for kind in ("elf", "raw_job"):
            rows = [r for r in image_rows if r["kind"] == kind]
            values = {key: sum(r[key] for r in rows) for key in fields}
            values["indirect_or_unresolved_flows"] = values.pop("unresolved_or_indirect_flow_count")
            values["images"] = len(rows)
            by_kind[kind] = values
        cfg = {
            "schema": "lbpk.spu-entry-cfg-coverage.v1",
            "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
            "settings": {"all_function_roots": True},
            "summary": {"by_kind": by_kind},
            "images": image_rows,
        }
        body = {
            "schema": "lbpk.spu-body-decode-correlation.v1",
            "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
            "totals": {
                "elf": {"images": 1, "scanned_bytes": 100, "decoded_bytes": 100,
                        "ghidra_function_body_union_bytes": 80,
                        "decoded_bytes_inside_function_bodies": 80,
                        "decoded_bytes_outside_function_bodies": 20,
                        "undecoded_word_bytes": 0},
                "raw_job": {"images": 1, "scanned_bytes": 24, "decoded_bytes": 20,
                            "ghidra_function_body_union_bytes": 20,
                            "decoded_bytes_inside_function_bodies": 20,
                            "decoded_bytes_outside_function_bodies": 0,
                            "undecoded_word_bytes": 4},
            },
            "images": [
                {"fingerprint": "ELF", "kind": "elf", "image_sha256": "a" * 64,
                 "range_export_sha256": "b" * 64},
                {"fingerprint": "RAW", "kind": "raw_job", "image_sha256": "c" * 64,
                 "range_export_sha256": "d" * 64},
            ],
        }
        result = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                               spu_body_decode=body, spu_cfg_reachability=cfg)["spu"]["cfg_reachability"]
        self.assertEqual(result["elf"]["reachable_percent_of_saved_function_body_union"], 100.0)
        self.assertEqual(result["elf"]["reachable_percent_of_scanned_bytes"], 80.0)
        self.assertEqual(result["elf"]["root_policies"], ["all_saved_ghidra_function_entries"])
        self.assertIsNone(result["raw_job"]["reachable_percent_of_scanned_bytes"])
        self.assertEqual(result["raw_job"]["root_policies"], ["verified_image_entry"])

        cfg["images"][0]["source_sha256"] = "f" * 64
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                          spu_body_decode=body, spu_cfg_reachability=cfg)

    def test_summarizes_orphan_flow_sources_without_claiming_reachability(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        flows = {
            "schema": "lbpk.ppu-orphan-flow-sources.v1",
            "elf_sha256": "synthetic-elf-sha",
            "direct_flow_edges_into_unowned_instructions": 3,
            "unique_source_instruction_count": 3,
            "unique_destination_instruction_count": 2,
            "edge_kind_counts": {"branch": 3, "call": 0},
            "source_ownership_groups": [{"source_ownership": "unknown", "flow_kind": "branch", "edge_count": 3}],
        }
        summary = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                               orphan_flows=flows)["ppu"]["orphan_instruction_flow"]
        self.assertEqual(summary["edges"], 3)
        self.assertEqual(summary["source_ownership_groups"][0]["source_ownership"], "unknown")
        self.assertIn("do not prove", summary["interpretation"])
        flows["elf_sha256"] = "stale"
        with self.assertRaisesRegex(API.CoverageError, "SHA-256 mismatch"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {}, orphan_flows=flows)

    def test_summarizes_cell_vmx_cfg_candidates_without_promoting_them(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        cell_vmx = {
            "schema": "lbpk.ppu-cell-vmx-reachability.v1",
            "elf_sha256": "synthetic-elf-sha",
            "summary": {
                "cell_opcode_gap_candidates": 4,
                "complete_cfg_candidates": 3,
                "incomplete_cfg_candidates": 1,
                "complete_cfg_outside_ghidra_instruction_bytes_union": 128,
                "reachable_outside_ghidra_instruction_bytes_union": 192,
            },
        }
        report = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                               cell_vmx_reachability=cell_vmx)
        evidence = report["ppu"]["cell_vmx_reachability_candidates"]
        self.assertEqual(evidence["complete_cfg_walk_candidates"], 3)
        self.assertEqual(evidence["complete_cfg_reachable_bytes_outside_ghidra_instructions"], 128)
        self.assertFalse(evidence["included_in_confirmed_structural_byte_accounting"])
        self.assertEqual(report["ppu"]["structural_byte_accounting"]["ghidra_instruction_bytes"], 500)
        cell_vmx["elf_sha256"] = "stale"
        with self.assertRaisesRegex(API.CoverageError, "SHA-256 mismatch"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                          cell_vmx_reachability=cell_vmx)

    def test_summarizes_spu_pointer_bodies_as_separate_candidates(self):
        tables = {"schema": "lbpk.spu-function-pointer-tables.v1",
                  "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
                  "images": [{"fingerprint": "ELF", "image_sha256": "a" * 64,
                              "valid_function_start_candidate_count": 2}]}
        bodies = {"schema": "lbpk.spu-function-pointer-bodies.v1",
                  "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
                  "summary": {"function_pointer_roots": 2,
                              "exact_entry_functions_recovered": 2,
                              "candidate_functions_passing_boundary_checks": 1,
                              "candidate_body_bytes_passing_boundary_checks": 16},
                  "images": [{"fingerprint": "ELF", "image_sha256": "a" * 64,
                              "function_pointer_root_count": 2, "recovered": 2,
                              "functions": [
                                  {"candidate_body_boundary_checks_pass": True,
                                   "candidate_body_validated_bytes": 16},
                                  {"candidate_body_boundary_checks_pass": False,
                                   "candidate_body_validated_bytes": 0},
                              ]}]}
        report = API.summarize(*self.fixtures(), {}, spu_pointer_tables=tables,
                               spu_pointer_bodies=bodies)
        candidate = report["spu"]["function_pointer_body_candidates"]
        self.assertEqual(candidate["function_pointer_table_roots"], 2)
        self.assertEqual(candidate["candidate_functions_passing_boundary_checks"], 1)
        self.assertEqual(candidate["candidate_body_bytes_passing_boundary_checks"], 16)
        self.assertIn("not merged", candidate["interpretation"])

    def test_summarizes_constructor_tail_bodies_only_after_hash_join(self):
        tables = {"schema": "lbpk.spu-function-pointer-tables.v1",
                  "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
                  "images": [{"fingerprint": "ELF", "image_sha256": "a" * 64,
                              "valid_function_start_candidate_count": 1}]}
        pointer_bodies = {"schema": "lbpk.spu-function-pointer-bodies.v1",
                          "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges"},
                          "summary": {"function_pointer_roots": 1,
                                      "exact_entry_functions_recovered": 1,
                                      "candidate_functions_passing_boundary_checks": 0,
                                      "candidate_body_bytes_passing_boundary_checks": 0},
                          "images": [{"fingerprint": "ELF", "image_sha256": "a" * 64,
                                      "function_pointer_root_count": 1, "recovered": 1,
                                      "functions": [{}]}]}
        tail = {"schema": "lbpk.spu-constructor-tail-bodies.v1",
                "inputs": {"registry_sha256": "reg", "range_manifest_sha256": "ranges",
                           "pointer_tables_sha256": "tables-sha", "pointer_bodies_sha256": "bodies-sha"},
                "summary": {"constructor_tail_targets": 1, "exact_entry_functions_recovered": 1,
                            "candidate_functions_passing_boundary_checks": 1,
                            "candidate_body_bytes_passing_boundary_checks": 32},
                "images": [{"fingerprint": "ELF", "image_sha256": "a" * 64,
                            "tail_branch_target_count": 1, "exact_entry_functions_recovered": 1,
                            "candidate_functions_passing_boundary_checks": 1,
                            "candidate_body_bytes_passing_boundary_checks": 32,
                            "functions": [{"candidate_body_boundary_checks_pass": True,
                                           "candidate_body_validated_bytes": 32,
                                           "ranges": [[0x2000, 0x2020]],
                                           "source_table_entries": [0x1000],
                                           "candidate_body_overlaps_other_recovered_target": False}]}]}
        report = API.summarize(*self.fixtures(), {"spu_function_pointer_tables": "tables-sha",
                                                  "spu_function_pointer_bodies": "bodies-sha"},
                               spu_pointer_tables=tables, spu_pointer_bodies=pointer_bodies,
                               spu_constructor_tail_bodies=tail)
        candidates = report["spu"]["constructor_tail_body_candidates"]
        self.assertEqual(candidates["candidate_functions_passing_boundary_checks"], 1)
        self.assertEqual(candidates["candidate_body_bytes_passing_boundary_checks"], 32)
        self.assertEqual(candidates["union_candidate_body_bytes_across_pointer_and_tail_audits"], 32)
        self.assertEqual(candidates["cross_report_overlap_bytes"], 0)
        self.assertIn("excluded", candidates["interpretation"])
        tail["inputs"]["pointer_bodies_sha256"] = "wrong"
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize(*self.fixtures(), {"spu_function_pointer_tables": "tables-sha",
                                             "spu_function_pointer_bodies": "bodies-sha"},
                          spu_pointer_tables=tables, spu_pointer_bodies=pointer_bodies,
                          spu_constructor_tail_bodies=tail)

    def test_summarizes_hash_joined_ppu_missing_start_word_checks(self):
        inventory, ghidra, hle, spu, mapping, listing, opd = self.fixtures()
        mapping["inputs"]["source_elf"] = {"sha256": "synthetic-elf-sha"}
        gaps = {"schema": "lbpk.ppu-structural-gap-audit.v1",
                "input_hashes": {"ppu_inventory_sha256": "inv-sha",
                                 "ghidra_functions_sha256": "gh-sha",
                                 "elf_sha256": "synthetic-elf-sha",
                                 "ghidra_listing_sha256": "listing-sha",
                                 "project_ppu_decoder_sha256": "decoder-sha"},
                "coverage": {"inventory_function_starts": 10,
                             "ghidra_function_ranges": 4,
                             "inventory_starts_without_ghidra_range": 6,
                             "generated_definition_claims_in_inventory": 5},
                "missing_start_entry_word_checks": {
                    "executable_file_backed_mapped": 6, "all_zero_words": 1,
                    "capstone_decodable_nonzero_words": 3,
                    "nonzero_words_not_decoded": 2,
                    "no_file_backed_executable_bytes": 0, "unaligned_addresses": 0}}
        gaps["ghidra_listing_crosscheck"] = {
            "elf_sha256": "synthetic-elf-sha", "candidate_count": 6,
            "evidence_buckets": [{
                "instruction_membership": "not_instruction", "function_body_membership": "outside_body",
                "direct_call_target": False, "direct_branch_target": False,
                "entry_word_class": "capstone_decodable", "count": 4}, {
                "instruction_membership": "instruction", "function_body_membership": "inside_body",
                "direct_call_target": True, "direct_branch_target": False,
                "entry_word_class": "zero", "count": 2}]}
        gaps["generated_start_unclassified_decode_crosscheck"] = {
            "generated_definition_starts_in_ghidra_unclassified_bytes": 4,
            "starts_recognized_by_project_ppu_decoder": 3,
            "starts_recognized_by_capstone": 2,
            "starts_recognized_by_both_decoders": 2,
            "candidate_instruction_bytes": 8,
            "rizin_crosscheck": {"version": "Rizin test", "executable_sha256": "rizin-sha",
                                 "candidate_count": 2, "rows_decoded": 2,
                                 "elf_byte_matches": 2, "recognized_decodes": 2,
                                 "validated_bytes": 8}}
        report = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd,
                               {"inventory": "inv-sha", "ghidra": "gh-sha",
                                "ghidra_listing": "listing-sha", "ppu_project_decoder": "decoder-sha"},
                               ppu_structural_gaps=gaps)
        evidence = report["ppu"]["generated_only_start_entry_word_checks"]
        self.assertEqual(evidence["capstone_decodable_nonzero_words"], 3)
        self.assertEqual(evidence["capstone_decodable_percent_of_missing_start_words"], 50.0)
        self.assertEqual(evidence["ghidra_listing_crosscheck"][
            "capstone_decodable_outside_body_without_listing_instruction_or_direct_target"], 4)
        self.assertEqual(evidence["generated_start_unclassified_decode_crosscheck"][
            "candidate_instruction_bytes"], 8)
        self.assertEqual(evidence["generated_start_unclassified_decode_crosscheck"][
            "rizin_crosscheck"]["verified_entry_word_bytes"], 8)
        code_coverage = evidence["generated_start_unclassified_decode_crosscheck"][
            "code_byte_coverage_with_verified_entry_words"]
        self.assertEqual(code_coverage["combined_instruction_evidence_bytes"], 508)
        self.assertEqual(code_coverage["remaining_ghidra_unclassified_bytes_after_verified_words"], 482)
        gaps["ghidra_listing_crosscheck"]["candidate_count"] = 5
        with self.assertRaisesRegex(API.CoverageError, "crosscheck"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd,
                          {"inventory": "inv-sha", "ghidra": "gh-sha",
                           "ghidra_listing": "listing-sha", "ppu_project_decoder": "decoder-sha"},
                          ppu_structural_gaps=gaps)
        gaps["ghidra_listing_crosscheck"]["candidate_count"] = 6
        gaps["input_hashes"]["elf_sha256"] = "stale"
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd,
                          {"inventory": "inv-sha", "ghidra": "gh-sha"},
                          ppu_structural_gaps=gaps)

    def test_summarizes_verified_spu_pointer_thunks_separately(self):
        tables = {"schema": "lbpk.spu-function-pointer-tables.v1",
                  "inputs": {"registry_sha256": "registry-sha", "range_manifest_sha256": "ranges-sha"},
                  "images": [{"fingerprint": "ABCD", "image_sha256": "image-sha",
                              "valid_function_start_candidate_count": 1,
                              "candidates": [{"target_address": 0x1000}]}]}
        bodies = {"schema": "lbpk.spu-function-pointer-bodies.v1",
                  "inputs": {"registry_sha256": "registry-sha", "range_manifest_sha256": "ranges-sha"},
                  "summary": {"function_pointer_roots": 1, "exact_entry_functions_recovered": 1,
                              "candidate_functions_passing_boundary_checks": 0,
                              "candidate_body_bytes_passing_boundary_checks": 0},
                  "images": [{"fingerprint": "ABCD", "image_sha256": "image-sha",
                              "function_pointer_root_count": 1, "recovered": 1,
                              "functions": [{"candidate_body_boundary_checks_pass": False}]}]}
        thunks = {"schema": "lbpk.spu-pointer-thunk-bodies.v1",
                  "inputs": {"registry_sha256": "registry-sha", "pointer_tables_sha256": "tables-sha",
                             "pointer_bodies_sha256": "bodies-sha", "validator_sha256": "validator-sha"},
                  "summary": {"verified_thunk_function_bodies": 1, "verified_thunk_body_bytes": 4},
                  "images": [{"fingerprint": "ABCD", "image_sha256": "image-sha",
                              "verified_thunk_count": 1, "verified_thunk_bytes": 4,
                              "bodies": [{"entry": 0x1000, "range": [0x1000, 0x1004], "bytes": 4,
                                          "terminal_form": "return_bi_r0"}]}]}
        report = API.summarize(*self.fixtures(), {
            "spu_function_pointer_tables": "tables-sha", "spu_function_pointer_bodies": "bodies-sha",
            "spu_pointer_thunks_validator": "validator-sha"},
            spu_body_decode={"schema": "lbpk.spu-body-decode-correlation.v1", "totals": {
                "elf": {"scanned_bytes": 100, "decoded_bytes": 100,
                        "ghidra_function_body_union_bytes": 60, "undecoded_word_bytes": 0,
                        "decoded_bytes_inside_function_bodies": 60,
                        "decoded_bytes_outside_function_bodies": 40, "images": 1},
                "raw_job": {"scanned_bytes": 10, "decoded_bytes": 8,
                            "ghidra_function_body_union_bytes": 4, "undecoded_word_bytes": 2,
                            "decoded_bytes_inside_function_bodies": 4,
                            "decoded_bytes_outside_function_bodies": 4, "images": 1}}},
            spu_pointer_tables=tables, spu_pointer_bodies=bodies, spu_pointer_thunks=thunks)
        summary = report["spu"]["verified_constructor_table_thunks"]
        self.assertEqual(summary["verified_constructor_table_thunk_bodies"], 1)
        self.assertEqual(summary["verified_constructor_table_thunk_bytes"], 4)
        self.assertEqual(summary["saved_body_union_plus_verified_thunks_bytes"], 64)
        self.assertEqual(summary["saved_body_union_plus_verified_thunks_percent_of_scanned_elf_bytes"], 64.0)
        self.assertIn("supplementary", summary["interpretation"])
        thunks["images"][0]["bodies"][0]["range"] = [0x1000, 0x1008]
        with self.assertRaisesRegex(API.CoverageError, "invalid or overlapping"):
            API.summarize(*self.fixtures(), {
                "spu_function_pointer_tables": "tables-sha", "spu_function_pointer_bodies": "bodies-sha",
                "spu_pointer_thunks_validator": "validator-sha"},
                spu_body_decode={"schema": "lbpk.spu-body-decode-correlation.v1", "totals": {
                    "elf": {"scanned_bytes": 100, "decoded_bytes": 100,
                            "ghidra_function_body_union_bytes": 60, "undecoded_word_bytes": 0,
                            "decoded_bytes_inside_function_bodies": 60,
                            "decoded_bytes_outside_function_bodies": 40, "images": 1},
                    "raw_job": {"scanned_bytes": 10, "decoded_bytes": 8,
                                "ghidra_function_body_union_bytes": 4, "undecoded_word_bytes": 2,
                                "decoded_bytes_inside_function_bodies": 4,
                                "decoded_bytes_outside_function_bodies": 4, "images": 1}}},
                spu_pointer_tables=tables, spu_pointer_bodies=bodies, spu_pointer_thunks=thunks)


if __name__ == "__main__":
    unittest.main()
