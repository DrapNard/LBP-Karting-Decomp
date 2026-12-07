import importlib.util
from pathlib import Path
import tempfile
import unittest


MODULE = Path(__file__).resolve().parents[1] / "tools/audit_ppu_generated_opd_calls.py"
SPEC = importlib.util.spec_from_file_location("audit_ppu_generated_opd_calls", MODULE)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

TARGET_MODULE = Path(__file__).resolve().parents[1] / "tools/audit_ppu_generated_only_targets.py"
TARGET_SPEC = importlib.util.spec_from_file_location("audit_ppu_generated_only_targets", TARGET_MODULE)
target_audit = importlib.util.module_from_spec(TARGET_SPEC)
TARGET_SPEC.loader.exec_module(target_audit)


class GeneratedOpdCallAuditTests(unittest.TestCase):
  def test_linked_branch_decode_relative_and_absolute(self):
      # bl +0x1000 at 0x1004
      self.assertEqual(audit.decode_linked_branch_target(0x48000FFD, 0x1004), 0x2000)
      # bla to 0x2000
      self.assertEqual(audit.decode_linked_branch_target(0x48002003, 0x1004), 0x2000)
      self.assertIsNone(audit.decode_linked_branch_target(0x48001000, 0x1004))
      self.assertEqual(audit.decode_linked_branch_target(0x4BFFFFFD, 0x1004), 0x1000)


  def test_streaming_scan_machine_validates_call_and_keeps_trampoline_textual(self):
      with tempfile.TemporaryDirectory() as temp_dir:
          tmp_path = Path(temp_dir)
          generated = tmp_path / "ppu_recomp_000.cpp"
          generated.write_bytes(
              b"void func_00001000(ppu_context* ctx) {\n"
              b" ctx->lr = 0x00001008; func_00002000(ctx); DRAIN_TRAMPOLINE(ctx);\n"
              b" g_trampoline_fn = (void(*)(void*))func_00003000; return;\n"
              b"}\n"
              b"void func_00002000(ppu_context* ctx) { return; }\n"
          )
          # File offset 4 contains PPC `bl 0x2000` at guest PC 0x1004.
          elf = bytes(4) + (0x48000FFD).to_bytes(4, "big") + bytes(8)
          segments = [{"vaddr": 0x1000, "offset": 0, "filesz": len(elf), "flags": 1}]
          ranges = [(0x1000, 0x1010, 0x1000)]
          report = audit.scan_sources(
              tmp_path, {0x1000}, {0x2000, 0x3000}, ranges, elf, segments)
          self.assertEqual(report["opd_direct_call_sites"], 1)
          self.assertEqual(report["machine_validated_opd_call_sites"], 1)
          self.assertEqual(report["machine_validated_targets_generated_only"], 1)
          self.assertEqual(report["machine_validated_unique_targets_inside_a_ghidra_body"], 0)
          self.assertEqual(report["opd_branch_trampoline_targets_generated_only"], 1)
          self.assertEqual(report["machine_validated_opd_sites_inside_same_start_ghidra_body"], 1)
          detail = report["verified_generated_only_calls"][0]
          self.assertEqual(detail["source_pc"], "0x00001004")
          self.assertEqual(detail["target"], "0x00002000")
          self.assertTrue(detail["same_start_ghidra_body"])


  def test_callsite_outside_exact_ghidra_body_is_not_validated(self):
      with tempfile.TemporaryDirectory() as temp_dir:
          tmp_path = Path(temp_dir)
          (tmp_path / "ppu_recomp_000.cpp").write_bytes(
              b"void func_00001000(ppu_context* ctx) {\n"
              b" ctx->lr = 0x00001008; func_00002000(ctx); DRAIN_TRAMPOLINE(ctx);\n"
          )
          elf = bytes(4) + (0x48000FFD).to_bytes(4, "big") + bytes(8)
          segments = [{"vaddr": 0x1000, "offset": 0, "filesz": len(elf), "flags": 1}]
          report = audit.scan_sources(tmp_path, {0x1000}, {0x2000},
                                      [(0x1000, 0x1004, 0x1000)], elf, segments)
          self.assertEqual(report["machine_validated_opd_call_sites"], 0)
          self.assertEqual(report["invalid_direct_call_reasons"]["callsite_outside_ghidra_body"], 1)

  def test_target_boundary_evidence_stays_unconfirmed_without_exact_ghidra_entry(self):
      crosscheck = {
          "schema": "lbpk.ppu-generated-opd-call-crosscheck.v1",
          "generated_source_scan": {"verified_generated_only_calls": [
              {"target": "0x00002000", "source_pc": "0x00001004"},
              {"target": "0x00003000", "source_pc": "0x00001100"},
          ]},
      }
      listing = {
          "schema": 1,
          "mode": "existing_project_read_only_no_analysis",
          "elf_sha256": "a" * 64,
          "ranges": {
              "instructions": [{"start": "0x1000", "end": "0x1007"}],
              "function_bodies": [{"start": "0x1000", "end": "0x1100"}],
          },
          "direct_targets": {"calls": [], "branches": []},
      }
      functions = {"functions": [{"addr": "0x1000"}]}
      detector = {"functions": [
          {"start": "0x2000", "end": "0x2040", "has_prologue": True,
           "has_epilogue": False, "num_callers": 1},
          {"start": "0x3000", "end": "0x3040", "has_prologue": True,
           "has_epilogue": True, "num_callers": 1},
      ]}
      rows, summary = target_audit.candidate_rows(crosscheck, listing, functions, "a" * 64, detector)
      self.assertEqual(summary["unique_target_count"], 2)
      self.assertEqual(summary["ghidra_instruction_byte_union_contains_targets"], 0)
      self.assertEqual(summary["independent_detector_prologue_and_epilogue_candidates"], 1)
      self.assertTrue(all(row["boundary_decision"] == "unconfirmed" for row in rows))
      self.assertFalse(any(row["ghidra_exact_function_start"] for row in rows))


if __name__ == "__main__":
    unittest.main()
