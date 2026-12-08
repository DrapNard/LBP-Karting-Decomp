from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import summarize_structural_coverage as API


class StructuralCoverageTests(unittest.TestCase):
    def test_summarizes_disjoint_ila_indirect_branch_fragments(self):
        report = {
            "schema": "lbpk.spu-ila-indirect-branch-fragments.v1",
            "inputs": {"registry_sha256": "registry", "all_roots_cfg_sha256": "all-roots",
                       "range_manifest_sha256": "ranges", "spu_decoder_sha256": "decoder",
                       "range_reader_sha256": "reader", "audit_script_sha256": "validator"},
            "images": [{"fingerprint": "ABCD", "source_sha256": "image",
                        "function_boundaries_promoted": 0,
                        "unique_reachable_unowned_instruction_addresses": [200],
                        "unique_reachable_unowned_instruction_bytes": 4,
                        "sites": [{"target": 200, "branch": 104, "kind": "bi"}],
                        "roots": [{"target": 200, "closed": True,
                                   "counted_reachable_unowned_instruction_addresses": [200],
                                   "counted_bytes": 4}]}],
            "summary": {"exact_ila_indirect_branch_sites": 1, "unique_unowned_roots": 1,
                        "closed_root_fragments": 1, "reachable_unowned_instruction_count": 1,
                        "reachable_unowned_instruction_bytes": 4,
                        "function_boundaries_promoted": 0, "raw_jobs_included": 0},
        }
        inputs = {"spu_registry": "registry", "spu_all_roots_cfg": "all-roots",
                  "spu_candidate_cfg_closure": "candidate",
                  "spu_ila_indirect_branch_fragments_decoder": "decoder",
                  "spu_ila_indirect_branch_fragments_range_reader": "reader",
                  "spu_ila_indirect_branch_fragments_validator": "validator"}
        inventory = {"images": [{"fingerprint": "ABCD", "kind": "elf", "sha256": "image"}]}
        all_roots = {"schema": "lbpk.spu-entry-cfg-coverage.v1",
                     "images": [{"fingerprint": "ABCD", "kind": "elf", "source_sha256": "image"}]}
        candidate = {"schema": "lbpk.spu-candidate-body-cfg-closure.v1",
                     "saved_ghidra_range_manifest_sha256": "ranges",
                     "inputs": {"all_roots_cfg_sha256": "all-roots"},
                     "candidates": [{"fingerprint": "ABCD", "ranges": [[300, 304]]}]}
        direct = {"schema": "lbpk.spu-direct-flow-target-bytes.v1",
                  "inputs": {"all_roots_cfg_sha256": "all-roots",
                             "candidate_cfg_closure_sha256": "candidate"},
                  "images": [{"fingerprint": "ABCD", "new_instruction_addresses": [400],
                              "new_reachable_unowned_instruction_addresses": []}]}
        coverage = {"elf": {"scanned_bytes": 1000}}
        result = API.summarize_spu_ila_indirect_branch_fragments(
            report, inputs, inventory, coverage, all_roots, candidate, direct,
            None, None, None, None, None, 80)
        self.assertEqual(result["reachable_unowned_instruction_bytes"], 4)
        self.assertEqual(result["supplementary_instruction_evidence_union_with_ila_fragments_bytes"], 84)
        self.assertEqual(result["function_boundaries_promoted"], 0)
        direct["images"][0]["new_instruction_addresses"] = [200]
        with self.assertRaisesRegex(API.CoverageError, "overlap"):
            API.summarize_spu_ila_indirect_branch_fragments(
                report, inputs, inventory, coverage, all_roots, candidate, direct,
                None, None, None, None, None, 80)

    def test_summarizes_reachable_indirect_switches_without_function_promotion(self):
        report = {
            "schema": "lbpk.ppu-reachable-indirect-switches.v1",
            "inputs": {"elf_sha256": "elf", "primary_cfg_sha256": "cfg",
                       "prior_switch_sha256": "switch", "ghidra_listing_sha256": "listing",
                       "ghidra_functions_sha256": "functions", "validator_sha256": "validator",
                       "bounded_switch_validator_sha256": "switch-tool",
                       "rizin_binary_sha256": "rizin"},
            "dispatch_candidates": [{"dispatch_pc": "0x00000010", "status": "accepted"}],
            "switch_tables": [{"dispatch_pc": "0x00000010", "entry_count": 1,
                               "table_data_addresses": ["0x00000050"],
                               "entries": [{"index": 0, "target": "0x00000030"}]}],
            "reachable_dispatch_sites": ["0x00000010"], "nested_dispatch_sites": [],
            "new_instruction_addresses": ["0x00000030"],
            "new_instruction_ranges": [{"start": "0x00000030", "end_exclusive": "0x00000034",
                                        "instruction_count": 1, "byte_count": 4}],
            "new_table_data_addresses": ["0x00000050"],
            "summary": {"canonical_function_boundaries_promoted": 0,
                        "accepted_reachable_bounded_switches": 1,
                        "nested_bounded_switches": 0,
                        "validated_switch_tables_total": 1,
                        "validated_switch_target_instruction_count": 1,
                        "new_disjoint_instruction_count": 1,
                        "new_disjoint_instruction_bytes": 4,
                        "new_disjoint_unclassified_table_data_bytes": 4,
                        "rizin_verified_new_and_target_words": 1,
                        "capstone_verified_new_and_target_words": 1},
            "rizin_crosscheck": {"candidate_instructions": 1, "verified_bytes": 4},
            "interpretation_limit": "supplementary code bytes only",
        }
        inputs = {"ppu_generated_unclassified_cfg": "cfg",
                  "ppu_bounded_switch_reachability": "switch",
                  "ghidra_listing": "listing", "ghidra": "functions",
                  "ppu_reachable_indirect_switches_validator": "validator",
                  "ppu_bounded_switch_validator": "switch-tool", "ppu_rizin_binary": "rizin"}
        listing = {"ranges": {"unclassified": [{"start": "0x00000030", "end": "0x00000053"}],
                              "defined_data": [], "instructions": []}}
        gaps = {"input_hashes": {"elf_sha256": "elf"}}
        primary_cfg = {"summary": {"all_three_decoder_addresses": [0x10]}}
        prior_switch = {"all_three_decoder_addresses": ["0x00000020"],
                        "table_data_addresses": ["0x00000040"], "switch_tables": []}
        result = API.summarize_ppu_reachable_indirect_switches(
            report, inputs, listing, gaps, primary_cfg, prior_switch)
        self.assertEqual(result["new_disjoint_instruction_bytes"], 4)
        self.assertEqual(result["newly_classified_unclassified_table_data_bytes"], 4)
        self.assertEqual(result["canonical_function_boundaries_promoted"], 0)
        report["new_instruction_addresses"] = ["0x00000010"]
        with self.assertRaises(API.CoverageError):
            API.summarize_ppu_reachable_indirect_switches(
                report, inputs, listing, gaps, primary_cfg, prior_switch)

    def test_summarizes_pointer_root_boundaries_without_byte_or_canonical_promotion(self):
        report = {
            "schema": "lbpk.spu-pointer-root-boundaries.v1",
            "inputs": {"inventory_sha256": "inventory", "pointer_tables_sha256": "tables",
                       "pointer_bodies_sha256": "bodies", "primary_cfg_sha256": "cfg",
                       "primary_direct_flow_sha256": "direct", "validator_sha256": "validator"},
            "candidates": [{"fingerprint": "ABCD", "entry": 200,
                            "ghidra_function_name": "FUN_000000C8",
                            "ranges": [[100, 104], [200, 204]], "body_bytes": 8,
                            "instruction_count": 2, "body_contains_pre_entry_bytes": True,
                            "saved_body_overlap_bytes": 0,
                            "body_cfg": {"closed": True, "reachable_instructions": 2},
                            "table_roots": [{"section": ".ctors", "slot_address": 400}],
                            "primary_cfg_overlap_bytes": 4,
                            "primary_direct_flow_overlap_bytes": 4,
                            "new_disjoint_instruction_bytes": 0,
                            "evidence": "exact ELF constructor/destructor pointer, exact Ghidra-recovered entry body, all body words locally decoded and CFG-reachable from the table root; supplementary boundary only"}],
            "summary": {"validated_supplementary_function_boundaries": 1,
                        "validated_supplementary_function_body_bytes": 8,
                        "new_disjoint_instruction_bytes": 0,
                        "pre_entry_bodies_with_closed_local_cfg": 1,
                        "canonical_function_boundaries_promoted": 0},
        }
        inputs = {"spu": "inventory", "spu_function_pointer_tables": "tables",
                  "spu_function_pointer_bodies": "bodies", "spu_candidate_cfg_closure": "cfg",
                  "spu_direct_flow_target_bytes": "direct",
                  "spu_pointer_root_boundaries_validator": "validator"}
        cfg = {"candidates": [{"fingerprint": "ABCD", "ranges": [[100, 104]]}]}
        direct = {"images": [{"fingerprint": "ABCD", "new_instruction_addresses": [200],
                               "new_reachable_unowned_instruction_addresses": []}]}
        result = API.summarize_spu_pointer_root_boundaries(report, inputs, cfg, direct)
        self.assertEqual(result["validated_supplementary_function_boundaries"], 1)
        self.assertEqual(result["new_disjoint_instruction_bytes"], 0)
        self.assertEqual(result["canonical_function_boundaries_promoted"], 0)
        cfg["candidates"][0]["ranges"] = [[200, 204]]
        report["candidates"][0]["primary_cfg_overlap_bytes"] = 0
        report["candidates"][0]["primary_direct_flow_overlap_bytes"] = 4
        report["candidates"][0]["new_disjoint_instruction_bytes"] = 4
        report["summary"]["new_disjoint_instruction_bytes"] = 4
        with self.assertRaises(API.CoverageError):
            API.summarize_spu_pointer_root_boundaries(report, inputs, cfg, direct)

    def test_summarizes_hash_joined_entry_fragments_without_promoting_boundaries(self):
        report = {
            "schema": "lbpk.spu-linear-flow-entry-fragments.v1",
            "inputs": {"prior_ghidra_body_report_sha256": "bodies",
                       "root_report_sha256": "roots", "inventory_sha256": "inventory",
                       "primary_cfg_sha256": "cfg", "primary_direct_flow_sha256": "direct",
                       "validator_sha256": "validator"},
            "fragments": [{"fingerprint": "ABCD", "entry": 200,
                           "ranges": [[200, 208]], "bytes": 8, "instruction_count": 2,
                           "full_body_ranges": [[200, 240]],
                           "full_body_local_cfg": {"closed": True},
                           "ghidra_cfg_body_complete": True,
                           "incoming_branch": {"source": 180, "word_be": "32000005",
                                               "target": 200, "mnemonic": "br"},
                           "evidence_limit": "instruction bytes only; does not establish a function boundary"}],
            "summary": {"fragment_count": 1, "instruction_count": 2,
                        "instruction_bytes": 8, "function_boundaries_promoted": 0},
        }
        inputs = {"spu_linear_flow_bodies": "bodies", "spu_linear_flow_roots": "roots",
                  "spu": "inventory", "spu_candidate_cfg_closure": "cfg",
                  "spu_direct_flow_target_bytes": "direct",
                  "spu_linear_flow_entry_fragments_validator": "validator"}
        cfg = {"candidates": [{"fingerprint": "ABCD", "ranges": [[300, 320]]}]}
        direct = {"images": [{"fingerprint": "ABCD",
                               "new_instruction_addresses": [400],
                               "new_reachable_unowned_instruction_addresses": []}]}
        summary = {"disjoint_supplementary_instruction_evidence_union_bytes": 100}
        coverage = {"elf": {"scanned_bytes": 1000}}
        result = API.summarize_spu_linear_flow_entry_fragments(
            report, inputs, cfg, direct, summary, coverage)
        self.assertEqual(result["validated_instruction_fragment_bytes"], 8)
        self.assertEqual(result["disjoint_supplementary_instruction_evidence_union_bytes"], 108)
        self.assertEqual(result["function_boundaries_promoted"], 0)
        cfg["candidates"][0]["ranges"] = [[204, 220]]
        with self.assertRaises(API.CoverageError):
            API.summarize_spu_linear_flow_entry_fragments(
                report, inputs, cfg, direct, summary, coverage)

    def test_linear_flow_bodies_are_reported_separately_and_deduplicated(self):
        report = {
            "schema": "lbpk.spu-linear-flow-bodies.v1",
            "inputs": {"registry_sha256": "registry", "candidate_cfg_closure_sha256": "cfg",
                       "range_manifest_sha256": "ranges", "linear_flow_root_report_sha256": "roots"},
            "images": [{"fingerprint": "ABCD", "image_sha256": "image", "functions": [{
                "entry": 200, "ranges": [[200, 240]], "supplementary_bytes_counted": 40,
                "boundary_checks_pass": True, "cfg_closure": {"closed": True},
                "ghidra_cfg_body_complete": True, "saved_body_overlap_bytes": 0,
                "body_starts_at_entry": True, "body_contains_pre_entry_bytes": False,
                "overlap_with_other_recovered_candidate": False,
                "recursive_call_sources_in_body": [220],
                "self_recursive_function_boundary_confirmed": True,
                "root_evidence": {"address": 200, "incoming_edges": [
                    {"source": 220, "source_mnemonic": "brsl", "root_prologue_offset_bytes": 4}]},
            }]}],
            "summary": {"supplementary_function_body_bytes": 40,
                        "functions_passing_boundary_and_cfg_checks": 1,
                        "supplementary_function_boundaries_confirmed_by_in_body_call": 1,
                        "supplementary_bytes_with_confirmed_function_boundary": 40,
                        "canonical_function_boundaries_promoted": 0,
                        "canonical_function_body_bytes_added": 0},
        }
        inputs = {"spu_registry": "registry", "spu_candidate_cfg_closure": "cfg",
                  "spu_linear_flow_roots": "roots", "spu_all_roots_cfg": "all-roots"}
        inventory = {"images": [{"fingerprint": "ABCD", "kind": "elf", "sha256": "image"}]}
        byte_coverage = {"elf": {"scanned_bytes": 1000, "ghidra_function_body_union_bytes": 100}}
        cfg = {"schema": "lbpk.spu-candidate-body-cfg-closure.v1",
               "saved_ghidra_range_manifest_sha256": "ranges",
               "summary": {"supplementary_instruction_byte_union_with_code_initialized_entry_fragments": 100},
               "candidates": [{"fingerprint": "ABCD", "ranges": [[150, 160]]}]}
        direct = {"schema": "lbpk.spu-direct-flow-target-bytes.v1",
                  "inputs": {"candidate_cfg_closure_sha256": "cfg",
                             "range_manifest_sha256": "ranges",
                             "all_roots_cfg_sha256": "all-roots"},
                  "images": [{"fingerprint": "ABCD", "new_instruction_addresses": [100],
                              "new_reachable_unowned_instruction_addresses": [100]}]}

        result = API.summarize_spu_linear_flow_bodies(
            report, inputs, inventory, byte_coverage, cfg, direct)
        self.assertEqual(result["validated_supplementary_function_body_bytes"], 40)
        self.assertEqual(result["supplementary_function_boundaries_confirmed_by_in_body_call"], 1)
        self.assertEqual(result["canonical_function_body_bytes_added"], 0)
        self.assertEqual(result["disjoint_supplementary_instruction_evidence_union_bytes"], 144)
        direct["images"][0]["new_instruction_addresses"] = [220]
        with self.assertRaises(API.CoverageError):
            API.summarize_spu_linear_flow_bodies(
                report, inputs, inventory, byte_coverage, cfg, direct)

    def test_initializer_table_root_bodies_remain_supplementary(self):
        report = {
            "schema": "lbpk.spu-linear-flow-bodies.v1",
            "inputs": {"registry_sha256": "registry", "candidate_cfg_closure_sha256": "cfg",
                       "range_manifest_sha256": "ranges", "root_candidate_report_sha256": "roots",
                       "body_audit_script_sha256": "validator"},
            "images": [{"fingerprint": "ABCD", "image_sha256": "image", "functions": [{
                "entry": 200, "ranges": [[200, 240]], "supplementary_bytes_counted": 40,
                "boundary_checks_pass": True, "cfg_closure": {"closed": True},
                "ghidra_cfg_body_complete": True, "saved_body_overlap_bytes": 0,
                "body_starts_at_entry": True, "body_contains_pre_entry_bytes": False,
                "overlap_with_other_recovered_candidate": False,
                "recursive_call_sources_in_body": [],
                "self_recursive_function_boundary_confirmed": False,
                "root_evidence": {"address": 200, "initializer_sites": [100]},
            }]}],
            "summary": {"supplementary_function_body_bytes": 40,
                        "functions_passing_boundary_and_cfg_checks": 1,
                        "supplementary_function_boundaries_confirmed_by_in_body_call": 0,
                        "supplementary_bytes_with_confirmed_function_boundary": 0,
                        "canonical_function_boundaries_promoted": 0,
                        "canonical_function_body_bytes_added": 0},
        }
        inputs = {"spu_registry": "registry", "spu_candidate_cfg_closure": "cfg",
                  "spu_linear_flow_roots": "roots", "spu_linear_flow_bodies_validator": "validator",
                  "spu_all_roots_cfg": "all-roots"}
        inventory = {"images": [{"fingerprint": "ABCD", "kind": "elf", "sha256": "image"}]}
        byte_coverage = {"elf": {"scanned_bytes": 1000,
                                  "ghidra_function_body_union_bytes": 100}}
        cfg = {"schema": "lbpk.spu-candidate-body-cfg-closure.v1",
               "saved_ghidra_range_manifest_sha256": "ranges",
               "summary": {"supplementary_instruction_byte_union_with_code_initialized_entry_fragments": 100},
               "candidates": [{"fingerprint": "ABCD", "ranges": [[150, 160]]}]}
        direct = {"schema": "lbpk.spu-direct-flow-target-bytes.v1",
                  "inputs": {"candidate_cfg_closure_sha256": "cfg",
                             "range_manifest_sha256": "ranges",
                             "all_roots_cfg_sha256": "all-roots"},
                  "images": [{"fingerprint": "ABCD", "new_instruction_addresses": [100],
                              "new_reachable_unowned_instruction_addresses": [100]}]}
        result = API.summarize_spu_linear_flow_bodies(
            report, inputs, inventory, byte_coverage, cfg, direct)
        self.assertEqual(result["validated_supplementary_function_body_bytes"], 40)
        self.assertEqual(result["supplementary_function_boundaries_confirmed_by_in_body_call"], 0)
        self.assertEqual(result["canonical_function_body_bytes_added"], 0)
        self.assertEqual(result["disjoint_supplementary_instruction_evidence_union_bytes"], 144)

    def test_combines_disjoint_spu_body_reports_without_losing_prior_evidence(self):
        summary = {"validated_supplementary_function_bodies": 1,
                   "validated_supplementary_function_body_bytes": 40,
                   "supplementary_function_boundaries_confirmed_by_in_body_call": 1,
                   "supplementary_function_body_bytes_with_confirmed_boundary": 40,
                   "percent_of_scanned_elf_bytes_if_counted_as_bodies": 4.0,
                   "disjoint_supplementary_instruction_evidence_union_bytes": 140,
                   "disjoint_supplementary_instruction_evidence_union_percent_of_scanned_elf_bytes": 14.0}
        additional_summary = {"validated_supplementary_function_bodies": 2,
                              "validated_supplementary_function_body_bytes": 24,
                              "supplementary_function_boundaries_confirmed_by_in_body_call": 0,
                              "supplementary_function_body_bytes_with_confirmed_boundary": 0,
                              "disjoint_supplementary_instruction_evidence_union_bytes": 124}
        primary = {"images": [{"fingerprint": "ABCD", "functions": [
            {"supplementary_bytes_counted": 40, "ranges": [[200, 240]]}]}]}
        additional = {"images": [{"fingerprint": "ABCD", "functions": [
            {"supplementary_bytes_counted": 16, "ranges": [[300, 316]]},
            {"supplementary_bytes_counted": 8, "ranges": [[320, 328]]}]}]}
        result = API.combine_supplementary_spu_body_summaries(
            summary, primary, additional_summary, additional, 1000)
        self.assertEqual(result["validated_supplementary_function_bodies"], 3)
        self.assertEqual(result["validated_supplementary_function_body_bytes"], 64)
        self.assertEqual(result["disjoint_supplementary_instruction_evidence_union_bytes"], 164)
        additional["images"][0]["functions"][0]["ranges"] = [[220, 236]]
        with self.assertRaisesRegex(API.CoverageError, "overlap"):
            API.combine_supplementary_spu_body_summaries(
                summary, primary, additional_summary, additional, 1000)

    def test_joins_spu_linear_bodies_to_a_distinct_primary_cfg_union(self):
        bodies = {"images": [{"fingerprint": "ABCD", "functions": [
            {"supplementary_bytes_counted": 40, "ranges": [[200, 240]]}]}]}
        body_summary = {"validated_supplementary_function_body_bytes": 40}
        primary_cfg = {"candidates": [{"fingerprint": "ABCD", "ranges": [[152, 160]]}],
                       "partial_subbodies": [], "branch_target_fragments": [],
                       "code_initialized_entry_fragments": []}
        primary_direct = {"images": [{"fingerprint": "ABCD",
                                       "new_instruction_addresses": [100],
                                       "new_reachable_unowned_instruction_addresses": [104]}]}
        result = API.add_spu_bodies_to_primary_evidence_union(
            bodies, body_summary, primary_cfg, primary_direct, 144, 1000)
        self.assertEqual(result["disjoint_supplementary_instruction_evidence_union_bytes"], 184)
        self.assertTrue(result["joined_to_primary_evidence_union"])
        primary_cfg["branch_target_fragments"] = [
            {"fingerprint": "ABCD", "ranges": [[220, 228]]}]
        with self.assertRaisesRegex(API.CoverageError, "overlaps the primary CFG"):
            API.add_spu_bodies_to_primary_evidence_union(
                bodies, body_summary, primary_cfg, primary_direct, 144, 1000)
        primary_cfg["branch_target_fragments"] = []
        primary_direct["images"][0]["new_instruction_addresses"] = [200]
        with self.assertRaisesRegex(API.CoverageError, "overlaps primary direct-flow"):
            API.add_spu_bodies_to_primary_evidence_union(
                bodies, body_summary, primary_cfg, primary_direct, 144, 1000)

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

        # Additional reachable instructions may lie outside saved bodies; they
        # must not inflate the saved-body reachability percentage.
        cfg["images"][0].update({
            "reachable_instruction_count": 25,
            "reachable_instruction_bytes": 100,
            "reachable_bytes_outside_saved_function_bodies": 20,
            "reachable_unowned_instruction_count": 5,
        })
        cfg["summary"]["by_kind"]["elf"].update({
            "reachable_instruction_count": 25,
            "reachable_instruction_bytes": 100,
            "reachable_bytes_outside_saved_function_bodies": 20,
            "reachable_unowned_instruction_count": 5,
        })
        expanded = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, {},
                                 spu_body_decode=body, spu_cfg_reachability=cfg)["spu"]["cfg_reachability"]["elf"]
        self.assertEqual(expanded["reachable_bytes_inside_saved_function_bodies"], 80)
        self.assertEqual(expanded["reachable_percent_of_saved_function_body_union"], 100.0)
        self.assertEqual(expanded["reachable_percent_of_scanned_bytes"], 100.0)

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
        summary_inputs = {"ghidra": "gh-sha", "ghidra_listing": "listing-sha",
                          "ppu_cell_vmx_reachability": "cell-report-sha"}
        cell_vmx = {
            "schema": "lbpk.ppu-cell-vmx-reachability.v1",
            "elf_sha256": "synthetic-elf-sha",
            "inputs": {
                "ghidra_function_inventory_sha256": "gh-sha",
                "ghidra_ranges_sha256": "listing-sha",
                "ppu_decoder_sha256": API.sha256(ROOT / "ps3recomp/tools/ppu_disasm.py"),
            },
            "summary": {
                "cell_opcode_gap_candidates": 4,
                "complete_cfg_candidates": 3,
                "incomplete_cfg_candidates": 1,
                "complete_cfg_outside_ghidra_instruction_bytes_union": 128,
                "reachable_outside_ghidra_instruction_bytes_union": 192,
            },
        }
        report = API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, summary_inputs,
                               cell_vmx_reachability=cell_vmx)
        evidence = report["ppu"]["cell_vmx_reachability_candidates"]
        self.assertEqual(evidence["complete_cfg_walk_candidates"], 3)
        self.assertEqual(evidence["complete_cfg_reachable_bytes_outside_ghidra_instructions"], 128)
        self.assertFalse(evidence["included_in_confirmed_structural_byte_accounting"])
        self.assertEqual(report["ppu"]["structural_byte_accounting"]["ghidra_instruction_bytes"], 500)
        cell_vmx["inputs"]["ghidra_ranges_sha256"] = "stale-listing"
        with self.assertRaisesRegex(API.CoverageError, "stale against Ghidra ranges"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, summary_inputs,
                          cell_vmx_reachability=cell_vmx)
        cell_vmx["inputs"]["ghidra_ranges_sha256"] = "listing-sha"
        cell_vmx["elf_sha256"] = "stale"
        with self.assertRaisesRegex(API.CoverageError, "SHA-256 mismatch"):
            API.summarize(inventory, ghidra, hle, spu, mapping, listing, opd, summary_inputs,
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
        gaps = {"schema": "lbpk.ppu-structural-gap-audit.v2",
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
                "defined_data_membership": "not_defined_data", "unclassified_membership": "unclassified",
                "executable_memory_membership": "executable_memory",
                "direct_call_target": False, "direct_branch_target": False,
                "entry_word_class": "capstone_decodable", "count": 4}, {
                "instruction_membership": "instruction", "function_body_membership": "inside_body",
                "defined_data_membership": "not_defined_data", "unclassified_membership": "not_unclassified",
                "executable_memory_membership": "executable_memory",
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
        self.assertEqual(evidence["ghidra_listing_crosscheck"][
            "generated_only_starts_inside_saved_ghidra_bodies"], 2)
        self.assertEqual(evidence["ghidra_listing_crosscheck"][
            "generated_only_starts_in_saved_unclassified_ranges"], 4)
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

    def test_summarizes_candidate_cfg_closure_without_promoting_boundaries(self):
        hashes = {"spu_function_pointer_tables": "tables-sha",
                  "spu_function_pointer_bodies": "bodies-sha",
                  "spu_constructor_tail_bodies": "tails-sha",
                  "spu_candidate_cfg_closure_lifter": "lifter-sha",
                  "spu_candidate_cfg_closure_ghidra_script": "ghidra-script-sha",
                  "spu_candidate_cfg_closure_validator": "validator-sha",
                  "spu_candidate_cfg_closure_decoder": "decoder-sha",
                  "spu_all_roots_cfg": "root-cfg-sha"}
        tables = {"inputs": {"registry_sha256": "registry-sha",
                              "range_manifest_sha256": "ranges-sha"}}
        bodies = {"inputs": {"registry_sha256": "registry-sha",
                              "range_manifest_sha256": "ranges-sha"},
                  "images": [{"fingerprint": "ELF", "functions": [
                      {"entry": 0x3020, "candidate_body_locally_decoded": True,
                       "candidate_body_no_saved_range_overlap": True, "saved_body_overlap_bytes": 0,
                       "ranges": [[0x80, 0x84], [0x3020, 0x3028]]}]}]}
        tails = {"inputs": {"registry_sha256": "registry-sha",
                             "range_manifest_sha256": "ranges-sha"}}
        closure = {
            "schema": "lbpk.spu-candidate-body-cfg-closure.v1",
            "saved_ghidra_range_manifest_sha256": "ranges-sha",
            "inputs": {"registry_sha256": "registry-sha", "pointer_tables_sha256": "tables-sha",
                       "pointer_bodies_sha256": "bodies-sha", "constructor_tails_sha256": "tails-sha",
                       "lifter_sha256": "lifter-sha",
                       "ghidra_recovery_script_sha256": "ghidra-script-sha",
                       "validator_sha256": "validator-sha", "decoder_sha256": "decoder-sha",
                       "all_roots_cfg_sha256": "root-cfg-sha"},
            "summary": {"elf_images": 1, "boundary_checked_candidates": 3,
                        "boundary_checked_candidate_bytes": 20, "cfg_closed_candidates": 1,
                        "cfg_closed_candidate_bytes": 8,
                        "cfg_recovered_entry_subbodies": 1,
                        "cfg_recovered_entry_subbody_bytes": 4,
                        "cfg_recovered_branch_target_fragments": 1,
                        "cfg_recovered_branch_target_fragment_bytes": 4,
                        "cfg_recovered_code_initialized_entry_fragments": 0,
                        "cfg_recovered_code_initialized_entry_fragment_bytes": 0,
                        "saved_ghidra_function_body_union_bytes": 60,
                        "scanned_executable_bytes": 100,
                        "saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes": 76,
                        "supplementary_instruction_byte_union_with_code_initialized_entry_fragments": 76,
                        "rejected_candidates": 2, "function_boundaries_promoted": 0,
                        "rejection_reasons": {"unreachable_candidate_words": 2},
                        "by_candidate_source": {
                            "function_pointer_table": {"eligible": 3, "closed": 1, "closed_bytes": 8},
                            "constructor_tail": {"eligible": 0, "closed": 0, "closed_bytes": 0}}},
            "candidates": [
                {"fingerprint": "ELF", "entry": 0x3000, "source": "function_pointer_table",
                 "ranges": [[0x3000, 0x3008]], "bytes": 8, "instruction_count": 2,
                 "cfg_closure": {"closed": True, "reachable_instructions": 2, "exit_count": 1}},
                {"fingerprint": "ELF", "entry": 0x3010, "source": "function_pointer_table",
                 "ranges": [[0x3010, 0x3014]], "bytes": 4, "instruction_count": 1,
                 "cfg_closure": {"closed": False, "reason": "unreachable_candidate_words",
                                 "reachable_instructions": 1, "exit_count": 1}},
                {"fingerprint": "ELF", "entry": 0x3020, "source": "function_pointer_table",
                 "ranges": [[0x3020, 0x3028]], "bytes": 8, "instruction_count": 2,
                 "cfg_closure": {"closed": False, "reason": "unreachable_candidate_words",
                                 "reachable_instructions": 1, "exit_count": 1}},
            ],
            "partial_subbodies": [{"fingerprint": "ELF", "entry": 0x3010,
                                   "source": "function_pointer_table", "ranges": [[0x3010, 0x3014]],
                                   "bytes": 4, "instruction_count": 1, "branch_target": 0x3200,
                                   "excluded_unreachable_body_bytes": 8}],
            "branch_target_fragments": [{"fingerprint": "ELF", "entry": 0x3024,
                                          "source": "function_pointer_table", "ranges": [[0x3024, 0x3028]],
                                          "bytes": 4, "instruction_count": 1,
                                          "source_candidate_entry": 0x3020,
                                          "decoded_branch_sites": [0x80],
                                          "cfg_closure": {"closed": True, "reachable_instructions": 1,
                                                          "exit_count": 1},
                                          "evidence": "exact direct-branch target from validated all-roots CFG, outside saved Ghidra bodies; attached candidate words locally decode and are CFG-closed from the target; not a promoted function boundary"}],
            "code_initialized_entry_fragments": []}
        root_cfg = {"schema": "lbpk.spu-entry-cfg-coverage.v1",
                    "inputs": {"registry_sha256": "registry-sha", "range_manifest_sha256": "ranges-sha",
                               "function_pointer_tables_report_sha256": "tables-sha"},
                    "images": [{"fingerprint": "ELF", "direct_flow_targets":
                                {"branch": {"outside_body": [0x3024]}}}]}
        spu_body_decode = {"schema": "lbpk.spu-body-decode-correlation.v1", "totals": {
            "elf": {"scanned_bytes": 100, "decoded_bytes": 100,
                    "ghidra_function_body_union_bytes": 60, "undecoded_word_bytes": 0,
                    "decoded_bytes_inside_function_bodies": 60,
                    "decoded_bytes_outside_function_bodies": 40, "images": 1},
            "raw_job": {"scanned_bytes": 10, "decoded_bytes": 8,
                        "ghidra_function_body_union_bytes": 4, "undecoded_word_bytes": 2,
                        "decoded_bytes_inside_function_bodies": 4,
                        "decoded_bytes_outside_function_bodies": 4, "images": 1}}}
        with self.assertRaisesRegex(API.CoverageError, "requires both"):
            API.summarize_spu_candidate_cfg_closure(
                closure, hashes,
                {"elf": {"ghidra_function_body_union_bytes": 60, "scanned_bytes": 100}},
                tables, bodies, tails, root_cfg,
                {"schema": "lbpk.spu-code-initialized-indirect-calls.v1"}, None)
        summary = API.summarize_spu_candidate_cfg_closure(
            closure, hashes,
            {"elf": {"ghidra_function_body_union_bytes": 60, "scanned_bytes": 100}},
            tables, bodies, tails, root_cfg)
        self.assertEqual(summary["cfg_closed_candidate_bytes"], 8)
        self.assertEqual(summary["cfg_recovered_entry_subbody_bytes"], 4)
        self.assertEqual(summary["cfg_recovered_branch_target_fragment_bytes"], 4)
        self.assertEqual(summary["saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes"], 76)
        self.assertEqual(summary["saved_body_union_plus_cfg_closed_partial_and_branch_target_percent_of_scanned_elf_bytes"], 76.0)
        self.assertEqual(summary["function_boundaries_promoted"], 0)
        closure["inputs"]["pointer_tables_sha256"] = "stale"
        with self.assertRaisesRegex(API.CoverageError, "stale"):
            API.summarize_spu_candidate_cfg_closure(
                closure, hashes,
                {"elf": {"ghidra_function_body_union_bytes": 60, "scanned_bytes": 100}},
                tables, bodies, tails, root_cfg)

    def test_summarizes_new_spu_direct_flow_target_words_without_promoting_functions(self):
        inputs = {"spu_all_roots_cfg": "cfg-report-sha",
                  "spu_candidate_cfg_closure": "closure-report-sha",
                  "spu_direct_flow_target_bytes_decoder": "decoder-sha"}
        report = {
            "schema": "lbpk.spu-direct-flow-target-bytes.v1",
            "inputs": {"all_roots_cfg_sha256": "cfg-report-sha",
                       "candidate_cfg_closure_sha256": "closure-report-sha",
                       "spu_decoder_sha256": "decoder-sha",
                       "registry_sha256": "registry-sha",
                       "range_manifest_sha256": "range-sha"},
            "images": [{"fingerprint": "ELF", "source_sha256": "image-sha",
                         "saved_ghidra_range_sha256": "image-range-sha",
                         "outside_saved_body_direct_flow_target_count": 2,
                         "validated_decodable_target_bytes": 8,
                         "already_covered_by_candidate_cfg_ranges_bytes": 4,
                         "new_supplemental_instruction_bytes": 4,
                         "new_instruction_addresses": [0x104],
                         "reachable_unowned_instruction_count": 3,
                         "reachable_unowned_instruction_bytes": 12,
                         "reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes": 4,
                         "reachable_unowned_new_supplemental_instruction_bytes": 8,
                         "new_reachable_unowned_instruction_addresses": [0x104, 0x108],
                         "interpretation": "reachable direct-flow target instruction bytes only; not a function boundary"}],
            "summary": {"outside_saved_body_direct_flow_target_instruction_count": 2,
                        "validated_decodable_target_bytes": 8,
                        "already_covered_by_candidate_cfg_ranges_bytes": 4,
                        "new_supplemental_instruction_bytes": 4,
                        "reachable_unowned_instruction_count": 3,
                        "reachable_unowned_instruction_bytes": 12,
                        "reachable_unowned_already_covered_by_candidate_cfg_ranges_bytes": 4,
                        "reachable_unowned_new_supplemental_instruction_bytes": 8,
                        "new_function_boundaries_promoted": 0,
                        "raw_jobs_included": 0}}
        all_roots = {"schema": "lbpk.spu-entry-cfg-coverage.v1",
                     "inputs": {"registry_sha256": "registry-sha",
                                "range_manifest_sha256": "range-sha"},
                     "images": [{"fingerprint": "ELF", "kind": "elf",
                                 "source_sha256": "image-sha",
                                 "ghidra_range_sha256": "image-range-sha"}]}
        candidate = {"schema": "lbpk.spu-candidate-body-cfg-closure.v1",
                     "inputs": {"registry_sha256": "registry-sha",
                                "all_roots_cfg_sha256": "cfg-report-sha"},
                     "summary": {"saved_body_union_plus_cfg_closed_partial_and_branch_target_bytes": 90}}
        result = API.summarize_spu_direct_flow_target_bytes(
            report, inputs, {"elf": {"ghidra_function_body_union_bytes": 60,
                                      "scanned_bytes": 100}}, candidate, all_roots)
        self.assertEqual(result["candidate_union_plus_new_reachable_unowned_instructions_bytes"], 98)
        self.assertEqual(result["candidate_union_plus_new_reachable_unowned_instructions_percent_of_scanned_elf_bytes"], 98.0)
        self.assertEqual(result["function_boundaries_promoted"], 0)
        report["summary"]["new_function_boundaries_promoted"] = 1
        with self.assertRaisesRegex(API.CoverageError, "violates boundary/raw-job limits"):
            API.summarize_spu_direct_flow_target_bytes(
                report, inputs, {"elf": {"ghidra_function_body_union_bytes": 60,
                                          "scanned_bytes": 100}}, candidate, all_roots)

    def test_summarizes_supplementary_ppu_boundary_without_double_counting_cfg(self):
        inputs = {
            "ghidra": "ghidra-sha",
            "ghidra_listing": "listing-sha",
            "ppu_bounded_switch_reachability": "switch-report-sha",
            "ppu_detector_candidates": "detector-sha",
            "ppu_bounded_switch_validator": "switch-script-sha",
            "ppu_supplementary_boundaries_validator": "boundary-script-sha",
            "ppu_rizin_binary": "rizin-sha",
        }
        hashes = {
            "elf_sha256": "elf-sha",
            "ghidra_function_inventory_sha256": "ghidra-sha",
            "ghidra_listing_ranges_sha256": "listing-sha",
            "bounded_switch_report_sha256": "switch-report-sha",
            "detector_candidates_sha256": "detector-sha",
            "project_decoder_sha256": "project-decoder-sha",
            "switch_audit_sha256": "switch-script-sha",
            "boundary_audit_sha256": "boundary-script-sha",
            "rizin_binary_sha256": "rizin-sha",
        }
        candidate = {
            "entry": "0x100", "end_exclusive": "0x108", "size_bytes": 8,
            "confidence_tier": "prologue_backed",
            "has_exact_ghidra_start": False,
            "overlaps_ghidra_function_body": False,
            "candidate_extent_wholly_ghidra_unclassified": True,
            "canonical_ghidra_inventory_changed": False,
            "external_interior_edges": [],
            "cfg": {"closed": True, "candidate_instruction_count": 2,
                    "reachable_instruction_count": 2, "bad_edges": [],
                    "unreachable_addresses": []},
            "decoder_evidence": {"instruction_count": 2,
                                 "project_decoder_count": 2, "capstone_count": 2,
                                 "rizin_count": 2, "byte_count": 8,
                                 "rizin_verified_bytes": 8},
            "verified_call_sites": [{"pc": "0x200", "root": "0x300"}],
        }
        report = {
            "schema": "lbpk.ppu-supplementary-function-boundaries.v1",
            "input_hashes": hashes,
            "summary": {"canonical_inventory_changed": False,
                        "accepted_target_count": 1, "accepted_body_bytes": 8,
                        "prologue_backed_count": 1, "leaf_entry_backed_count": 0,
                        "rejected_target_count": 0},
            "canonical_function_boundary_promotions": 0,
            "supplementary_function_boundaries": {
                "prologue_backed": [candidate], "leaf_entry_backed": []},
            "rejected_candidates": [],
        }
        result = API.summarize_ppu_supplementary_boundaries(
            report, inputs,
            {"ranges": {"unclassified": [{"start": "0x100", "end": "0x107"}],
                        "function_bodies": [], "instructions": []}},
            {"functions": []},
            {"input_hashes": {"elf_sha256": "elf-sha",
                              "project_ppu_decoder_sha256": "project-decoder-sha"}},
            {"summary": {"all_three_decoder_addresses": ["0x100", "0x104"]}},
            {"roots": [{"entry": "0x300", "reached_callsites": [
                {"pc": "0x200", "target": "0x100"}]}],
             "all_three_decoder_addresses": []},
            {0x100},
        )
        self.assertEqual(result["accepted_supplementary_function_boundaries"], 1)
        self.assertEqual(result["accepted_generated_inventory_starts"], 1)
        self.assertEqual(result["accepted_starts_outside_generated_inventory"], 0)
        self.assertEqual(result["accepted_supplementary_body_bytes"], 8)
        self.assertEqual(result["body_bytes_already_in_verified_cfg_instruction_union"], 8)
        self.assertEqual(result["new_disjoint_instruction_bytes"], 0)
        self.assertEqual(result["canonical_function_boundaries_promoted"], 0)
        direct_candidate = dict(candidate)
        direct_candidate.pop("verified_call_sites")
        direct_candidate["verified_direct_call_sites"] = [
            {"pc": "0x204", "target": "0x100"}]
        direct_report = dict(report)
        direct_report["supplementary_function_boundaries"] = {
            "prologue_backed": [direct_candidate], "leaf_entry_backed": []}
        direct_result = API.summarize_ppu_supplementary_boundaries(
            direct_report, inputs,
            {"ranges": {"unclassified": [{"start": "0x100", "end": "0x107"}],
                        "function_bodies": [], "instructions": []}},
            {"functions": []},
            {"input_hashes": {"elf_sha256": "elf-sha",
                              "project_ppu_decoder_sha256": "project-decoder-sha"}},
            {"summary": {"all_three_decoder_addresses": ["0x100", "0x104"]}},
            {"roots": [], "all_three_decoder_addresses": []},
            {0x100},
        )
        self.assertEqual(direct_result["verified_callsite_count"], 1)
        self.assertEqual(direct_result["accepted_supplementary_body_bytes"], 8)
        direct_candidate["verified_direct_call_sites"] = [
            {"pc": "0x204", "target": "0x108"}]
        with self.assertRaisesRegex(API.CoverageError, "targets another entry"):
            API.summarize_ppu_supplementary_boundaries(
                direct_report, inputs,
                {"ranges": {"unclassified": [{"start": "0x100", "end": "0x107"}],
                            "function_bodies": [], "instructions": []}},
                {"functions": []},
                {"input_hashes": {"elf_sha256": "elf-sha",
                                  "project_ppu_decoder_sha256": "project-decoder-sha"}},
                {"summary": {"all_three_decoder_addresses": ["0x100", "0x104"]}},
                {"roots": [], "all_three_decoder_addresses": []},
                {0x100},
            )
        stale_inputs = dict(inputs, ppu_detector_candidates="different-detector-sha")
        with self.assertRaisesRegex(API.CoverageError, "stale or joined"):
            API.summarize_ppu_supplementary_boundaries(
                report, stale_inputs,
                {"ranges": {"unclassified": [{"start": "0x100", "end": "0x107"}],
                            "function_bodies": [], "instructions": []}},
                {"functions": []},
                {"input_hashes": {"elf_sha256": "elf-sha",
                                  "project_ppu_decoder_sha256": "project-decoder-sha"}},
                {"summary": {"all_three_decoder_addresses": ["0x100", "0x104"]}},
                {"roots": [{"entry": "0x300", "reached_callsites": [
                    {"pc": "0x200", "target": "0x100"}]}],
                 "all_three_decoder_addresses": []},
                {0x100},
            )

    def test_summarizes_opd_call_and_textual_trampoline_evidence_separately(self):
        report = {
            "schema": "lbpk.ppu-generated-opd-call-crosscheck.v1",
            "input_hashes": {"elf_sha256": "elf-sha", "inventory_sha256": "inventory-sha",
                             "ghidra_functions_sha256": "ghidra-sha", "opd_functions_sha256": "opd-sha"},
            "coverage": {"generated_starts_without_ghidra_range": 3},
            "generated_source_scan": {
                "verified_generated_only_calls": [],
                "machine_validated_opd_call_sites": 12,
                "machine_validated_unique_targets": 7,
                "machine_validated_opd_call_sites_whose_target_is_generated_only": 0,
                "opd_branch_trampoline_reference_occurrences": 8,
                "opd_branch_trampoline_targets_generated_only": 2,
                "opd_branch_trampoline_targets_generated_only_private": ["0x100", "0x200"],
            },
        }
        inputs = {"inventory": "inventory-sha", "ghidra": "ghidra-sha", "opd": "opd-sha"}
        gaps = {"input_hashes": {"elf_sha256": "elf-sha"},
                "coverage": {"inventory_starts_without_ghidra_range": 3}}
        listing = {"ranges": {
            "function_bodies": [], "defined_data": [{"start": "0x200", "end": "0x203"}],
            "unclassified": [{"start": "0x100", "end": "0x103"}],
        }}
        generated_cfg = {"summary": {"all_three_decoder_addresses": ["0x100"]}}
        result = API.summarize_ppu_generated_opd_call_crosscheck(
            report, inputs, gaps, listing, generated_cfg)
        self.assertEqual(result["machine_validated_calls_to_generated_only_starts"], 0)
        self.assertEqual(result["generated_only_trampoline_reference_targets"], 2)
        self.assertEqual(result["trampoline_targets_already_in_verified_cfg_instruction_union"], 1)
        self.assertEqual(result["unclassified_trampoline_targets_outside_verified_cfg"], 0)
        self.assertTrue(result["unvalidated_trampoline_targets_are_not_coverage"])
        inputs["ghidra"] = "stale-ghidra-sha"
        with self.assertRaisesRegex(API.CoverageError, "stale or joined"):
            API.summarize_ppu_generated_opd_call_crosscheck(
                report, inputs, gaps, listing, generated_cfg)


if __name__ == "__main__":
    unittest.main()
