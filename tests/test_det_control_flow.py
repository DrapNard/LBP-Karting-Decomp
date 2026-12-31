"""Unit tests for tools.deterministic_passes.control_flow_structurer."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.deterministic_passes.control_flow_structurer import (
    apply_pass,
    simplify_boolean_patterns,
    structure_control_flow,
)


class TestStructureControlFlow(unittest.TestCase):
    def test_forward_skip_basic(self) -> None:
        src = (
            "    if (a < 0)\n"
            "        goto LAB_0010;\n"
            "    x = x + 1;\n"
            "    y = y + 2;\n"
            "LAB_0010:\n"
            "    return x;\n"
        )
        expected = (
            "    if (!(a < 0)) {\n"
            "        x = x + 1;\n"
            "        y = y + 2;\n"
            "    }\n"
            "    return x;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_forward_skip_braced_if_and_nested_parens(self) -> None:
        src = (
            '    if (fn(a, "x)y") == 0) {\n'
            "        goto LAB_skip;\n"
            "    }\n"
            "    do_work();\n"
            "LAB_skip:\n"
            "    return;\n"
        )
        expected = (
            '    if (!(fn(a, "x)y") == 0)) {\n'
            "        do_work();\n"
            "    }\n"
            "    return;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_forward_skip_empty_block_preserves_cond_side_effects(self) -> None:
        src = (
            "    if (side_effect()) goto LAB_empty;\n"
            "LAB_empty:\n"
            "    return 0;\n"
        )
        expected = (
            "    if (!(side_effect())) {}\n"
            "    return 0;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_forward_skip_leaves_multi_ref_label_untouched(self) -> None:
        src = (
            "    if (a < 0)\n"
            "        goto LAB_err;\n"
            "    if (b < 0)\n"
            "        goto LAB_err;\n"
            "    ok();\n"
            "LAB_err:\n"
            "    cleanup();\n"
        )
        self.assertEqual(structure_control_flow(src), src)

    def test_forward_skip_leaves_else_if_untouched(self) -> None:
        src = (
            "    if (a) {\n"
            "        foo();\n"
            "    } else if (b)\n"
            "        goto LAB_x;\n"
            "    bar();\n"
            "LAB_x:\n"
            "    baz();\n"
        )
        self.assertEqual(structure_control_flow(src), src)

    def test_forward_skip_leaves_if_with_else_untouched(self) -> None:
        src = (
            "    if (a)\n"
            "        goto LAB_x;\n"
            "    else\n"
            "        other();\n"
            "    bar();\n"
            "LAB_x:\n"
            "    baz();\n"
        )
        self.assertEqual(structure_control_flow(src), src)

    def test_forward_skip_with_outgoing_goto_preserves_semantics(self) -> None:
        src = (
            "    if (a)\n"
            "        goto LAB_inner;\n"
            "    if (b)\n"
            "        goto LAB_end;\n"
            "LAB_inner:\n"
            "    work();\n"
            "LAB_end:\n"
            "    done();\n"
        )
        expected = (
            "    if (!(a)) {\n"
            "        if (b)\n"
            "            goto LAB_end;\n"
            "    }\n"
            "    work();\n"
            "LAB_end:\n"
            "    done();\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_forward_skip_leaves_external_jump_into_block_untouched(self) -> None:
        src = (
            "    if (a)\n"
            "        goto LAB_outer;\n"
            "    setup();\n"
            "LAB_mid:\n"
            "    work();\n"
            "LAB_outer:\n"
            "    if (b)\n"
            "        goto LAB_mid;\n"
            "    done();\n"
        )
        self.assertEqual(structure_control_flow(src), src)

    def test_back_edge_loop_basic(self) -> None:
        src = (
            "    i = 0;\n"
            "LAB_loop:\n"
            "    sum += i;\n"
            "    i = i + 1;\n"
            "    if (i < 10)\n"
            "        goto LAB_loop;\n"
            "    return sum;\n"
        )
        expected = (
            "    i = 0;\n"
            "    do {\n"
            "        sum += i;\n"
            "        i = i + 1;\n"
            "    } while (i < 10);\n"
            "    return sum;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_back_edge_loop_rejects_top_level_break_continue(self) -> None:
        src = (
            "    while (outer) {\n"
            "    LAB_loop:\n"
            "        if (stop) break;\n"
            "        if (cond)\n"
            "            goto LAB_loop;\n"
            "    }\n"
        )
        self.assertEqual(structure_control_flow(src), src)

    def test_back_edge_loop_allows_inner_loop_break(self) -> None:
        src = (
            "LAB_loop:\n"
            "    for (int i = 0; i < 4; ++i) {\n"
            "        if (i == 2) break;\n"
            "    }\n"
            "    if (again)\n"
            "        goto LAB_loop;\n"
        )
        expected = (
            "    do {\n"
            "        for (int i = 0; i < 4; ++i) {\n"
            "            if (i == 2) break;\n"
            "        }\n"
            "    } while (again);\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_early_exit_else_structuring(self) -> None:
        src = (
            "    if (cond) {\n"
            "        a = 1;\n"
            "        goto LAB_end;\n"
            "    }\n"
            "    a = 2;\n"
            "    b = 3;\n"
            "LAB_end:\n"
            "    return a;\n"
        )
        expected = (
            "    if (cond) {\n"
            "        a = 1;\n"
            "    } else {\n"
            "        a = 2;\n"
            "        b = 3;\n"
            "    }\n"
            "    return a;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_early_exit_empty_else(self) -> None:
        src = (
            "    if (cond) {\n"
            "        a = 1;\n"
            "        goto LAB_end;\n"
            "    }\n"
            "LAB_end:\n"
            "    return a;\n"
        )
        expected = (
            "    if (cond) {\n"
            "        a = 1;\n"
            "    }\n"
            "    return a;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_remove_unreferenced_labels_and_ignore_strings_comments(self) -> None:
        src = (
            '    const char *s = "LAB_dead: goto LAB_dead;";\n'
            "    // LAB_dead:\n"
            "LAB_dead:;\n"
            "    x = 1;\n"
            "LAB_unused:\n"
            "    return x;\n"
        )
        expected = (
            '    const char *s = "LAB_dead: goto LAB_dead;";\n'
            "    // LAB_dead:\n"
            "    x = 1;\n"
            "    return x;\n"
        )
        self.assertEqual(structure_control_flow(src), expected)

    def test_irreducible_cross_branch_label_untouched(self) -> None:
        # Pattern inspired by Wwise_N2AK22IAkInPlaceEffectPl_005.cpp
        src = (
            "    if (i_4 == 0) {\n"
            "        if (ok != 0)\n"
            "            goto LAB_00a8f3a0;\n"
            "    LAB_00a8efd0:\n"
            "        b_1 = b_3;\n"
            "    } else {\n"
            "    LAB_00a8f3a0:\n"
            "        b_1 = true;\n"
            "        if (b_2)\n"
            "            goto LAB_00a8efd0;\n"
            "    }\n"
        )
        self.assertEqual(structure_control_flow(src), src)


class TestSimplifyBooleanPatterns(unittest.TestCase):
    def test_if_else_assign_to_ternary(self) -> None:
        src = "if (c > 0) { x = 1; } else { x = 0; }"
        self.assertEqual(simplify_boolean_patterns(src), "x = (c > 0) ? 1 : 0;")

    def test_if_else_assign_bool_literals(self) -> None:
        src = "if (flag) b = true; else b = false;"
        self.assertEqual(simplify_boolean_patterns(src), "b = (flag) ? true : false;")

    def test_if_else_assign_different_lhs_untouched(self) -> None:
        src = "if (flag) { x = 1; } else { y = 0; }"
        self.assertEqual(simplify_boolean_patterns(src), src)

    def test_if_return_zero_return_one(self) -> None:
        src = "if (a == 0) return 0; return 1;"
        self.assertEqual(simplify_boolean_patterns(src), "return !(a == 0) ? 1 : 0;")

    def test_if_return_one_return_zero_braced(self) -> None:
        src = "if (a != 0) {\n    return 1;\n}\nreturn 0;"
        self.assertEqual(simplify_boolean_patterns(src), "return (a != 0) ? 1 : 0;")

    def test_else_if_return_untouched(self) -> None:
        src = "if (x) { return 2; } else if (a) return 0; return 1;"
        self.assertEqual(simplify_boolean_patterns(src), src)

    def test_redundant_double_bang_and_bool_cast(self) -> None:
        src = (
            "bool b1 = !!(a == b);\n"
            "bool b2 = (bool)(x != 0);\n"
            "if (!!(flags & 4)) { ok(); }\n"
            "if ((bool)(ptr != nullptr)) { ok(); }\n"
            "int keep = !!(flags & 4);\n"
        )
        expected = (
            "bool b1 = (a == b);\n"
            "bool b2 = (x != 0);\n"
            "if (flags & 4) { ok(); }\n"
            "if (ptr != nullptr) { ok(); }\n"
            "int keep = !!(flags & 4);\n"
        )
        self.assertEqual(simplify_boolean_patterns(src), expected)


class TestApplyPassAndCpp20(unittest.TestCase):
    def test_apply_pass_combined_and_idempotent(self) -> None:
        src = (
            "int f(int a, int b) {\n"
            "    int res = 0;\n"
            "    if (!!(a == b))\n"
            "        goto LAB_skip;\n"
            "    if ((bool)(a != 0)) {\n"
            "        res = 1;\n"
            "    } else {\n"
            "        res = 0;\n"
            "    }\n"
            "LAB_skip:\n"
            "    if (res == 0) return 0;\n"
            "    return 1;\n"
            "}\n"
        )
        once = apply_pass(src)
        twice = apply_pass(once)
        self.assertEqual(once, twice)
        self.assertNotIn("goto LAB_skip", once)
        self.assertNotIn("LAB_skip:", once)
        self.assertNotIn("!!", once)
        self.assertNotIn("(bool)", once)
        self.assertIn("res = (a != 0) ? 1 : 0;", once)
        self.assertIn("return !(res == 0) ? 1 : 0;", once)

        gxx = shutil.which("g++")
        if gxx:
            with tempfile.TemporaryDirectory() as tmpdir:
                cpp_path = Path(tmpdir) / "check.cpp"
                cpp_path.write_text(once, encoding="utf-8")
                proc = subprocess.run(
                    [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", str(cpp_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)


if __name__ == "__main__":
    unittest.main()
