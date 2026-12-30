import shutil
import unittest
from tools.verify_llm_equivalence import parse_cpp_function_header, verify_equivalence


class VerifyLlmEquivalenceTests(unittest.TestCase):
    def test_parse_cpp_function_header(self) -> None:
        parsed = parse_cpp_function_header("int fn_00010000([[maybe_unused]] int arg0, float *arg1) {\n    return arg0;\n}")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0], "int")
        self.assertEqual(parsed[1], "fn_00010000")
        self.assertEqual(parsed[2], [("int", "arg0"), ("float *", "arg1")])

    @unittest.skipUnless(shutil.which("g++"), "g++ required")
    def test_equivalent_and_mismatched_scalar_functions(self) -> None:
        orig = "int fn_00010000(int arg0, int arg1) {\n    return (arg0 ^ arg1) + 3;\n}"
        good = "int xor_plus_three(int lhs, int rhs) {\n    const int x = lhs ^ rhs;\n    return x + 3;\n}"
        bad = "int xor_plus_four(int lhs, int rhs) {\n    return (lhs ^ rhs) + 4;\n}"

        ok = verify_equivalence(orig, good, num_random_vectors=32)
        self.assertTrue(ok["equivalent"], ok)
        self.assertEqual(ok["vectors_tested"], 44)

        fail = verify_equivalence(orig, bad, num_random_vectors=32)
        self.assertFalse(fail["equivalent"])
        self.assertEqual(fail["error"], "return_value_mismatch")

    @unittest.skipUnless(shutil.which("g++"), "g++ required")
    def test_pointer_buffer_and_dat_global_equivalence(self) -> None:
        orig = (
            "void fn_00020000(lbpk::u32 *arg0, lbpk::u32 arg1) {\n"
            "    arg0[0] = arg1 ^ DAT_0132132c;\n"
            "    DAT_0132132c = arg1 + 1U;\n"
            "}"
        )
        good = (
            "void write_masked_and_update_global(lbpk::u32 *out_buf, lbpk::u32 value) {\n"
            "    *out_buf = value ^ DAT_0132132c;\n"
            "    DAT_0132132c = value + 1U;\n"
            "}"
        )
        bad_buf = (
            "void bad_buf(lbpk::u32 *out_buf, lbpk::u32 value) {\n"
            "    out_buf[0] = value;\n"
            "    DAT_0132132c = value + 1U;\n"
            "}"
        )
        bad_dat = (
            "void bad_dat(lbpk::u32 *out_buf, lbpk::u32 value) {\n"
            "    out_buf[0] = value ^ DAT_0132132c;\n"
            "    DAT_0132132c = value + 2U;\n"
            "}"
        )

        self.assertTrue(verify_equivalence(orig, good, num_random_vectors=16)["equivalent"])
        self.assertEqual(verify_equivalence(orig, bad_buf, num_random_vectors=16)["error"], "output_buffer_mismatch")
        self.assertEqual(verify_equivalence(orig, bad_dat, num_random_vectors=16)["error"], "global_dat_mismatch")

    def test_abi_mismatch_rejected(self) -> None:
        res = verify_equivalence("int f(int a) { return a; }", "void f(int a) { (void)a; }")
        self.assertFalse(res["equivalent"])
        self.assertFalse(res["abi_match"])
        self.assertIn("return_type_mismatch", str(res["error"]))

    @unittest.skipUnless(shutil.which("g++"), "g++ required")
    def test_mem_at_sandbox_equivalence(self) -> None:
        orig = "void fn_0003bac8(int self, lbpk::u32 arg1) {\n    lbpk::mem_at<lbpk::u32>(self + 0x18) = arg1;\n}"
        good = "void set_field_18(int obj_addr, lbpk::u32 value) {\n    lbpk::mem_at<lbpk::u32>(obj_addr + 0x18) = value;\n}"
        bad = "void set_field_1c(int obj_addr, lbpk::u32 value) {\n    lbpk::mem_at<lbpk::u32>(obj_addr + 0x1c) = value;\n}"
        self.assertTrue(verify_equivalence(orig, good, num_random_vectors=16)["equivalent"])
        self.assertEqual(verify_equivalence(orig, bad, num_random_vectors=16)["error"], "output_buffer_mismatch")


if __name__ == "__main__":
    unittest.main()
