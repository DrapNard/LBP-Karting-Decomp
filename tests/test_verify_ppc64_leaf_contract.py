import importlib.util
from pathlib import Path
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "verify_ppc64_leaf_contract.py"
SPEC = importlib.util.spec_from_file_location("verify_ppc64_leaf_contract", SCRIPT)
verify_ppc64_leaf_contract = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(verify_ppc64_leaf_contract)


class VerifyPpc64LeafContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            verify_ppc64_leaf_contract._load_engines()
        except RuntimeError as exc:
            raise unittest.SkipTest(str(exc))

    def test_synthetic_leaf_coverage_effects_and_vectors(self):
        # addi r3,r3,1; blr — synthetic test code, unrelated to a game image.
        code = bytes.fromhex("38630001 4e800020")
        contract = {
            "assertions": {"no_memory": True, "no_calls": True, "no_branches": True},
            "cases": [
                {"registers": {"r3": 0, "lr": 0x12345678},
                 "expected_registers": {"r3": 1}, "expected_jumpkind": "Ijk_Ret"},
                {"registers": {"r3": "0xFFFFFFFFFFFFFFFF", "lr": 0x12345678},
                 "expected_registers": {"r3": 0}, "expected_jumpkind": "Ijk_Ret"},
            ],
        }
        report = verify_ppc64_leaf_contract.verify(code, 0x10000, contract)
        self.assertTrue(report["coverage"]["all_bytes_covered"])
        self.assertTrue(report["coverage"]["instruction_boundaries_match"])
        self.assertEqual(report["coverage"]["capstone_instruction_count"], 2)
        self.assertEqual(report["effects"]["pypcode"]["loads"], 0)
        self.assertEqual(report["effects"]["pypcode"]["stores"], 0)
        self.assertEqual(report["effects"]["pypcode"]["calls"], 0)
        self.assertEqual(report["contract_case_count"], 2)
        self.assertEqual(report["contract_cases"][1]["expected_registers_matched"], {"r3": "0x0"})

    def test_wrong_expected_output_fails(self):
        code = bytes.fromhex("38630001 4e800020")
        contract = {"cases": [{"registers": {"r3": 1},
                                "expected_registers": {"r3": 99}}]}
        with self.assertRaisesRegex(ValueError, "expected 0x63"):
            verify_ppc64_leaf_contract.verify(code, 0x10000, contract)

    def test_rejects_non_instruction_tail(self):
        with self.assertRaisesRegex(ValueError, "multiple of 4"):
            verify_ppc64_leaf_contract.parse_code_hex("386300")

    def test_detects_and_refuses_unmodeled_memory_effects(self):
        # lwz r3,0(r3); blr — synthetic code used only to test effect reporting.
        code = bytes.fromhex("80630000 4e800020")
        report = verify_ppc64_leaf_contract.verify(code, 0x10000)
        self.assertEqual(report["effects"]["pypcode"]["loads"], 1)
        self.assertEqual(report["effects"]["angr_vex"]["loads_or_guarded_loads"], 1)
        with self.assertRaisesRegex(ValueError, "no memory effects"):
            verify_ppc64_leaf_contract.verify(code, 0x10000, {"cases": [{}]})


if __name__ == "__main__":
    unittest.main()
