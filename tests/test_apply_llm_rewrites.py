import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from tools.apply_llm_rewrites import apply_rewrites_to_scaffold, load_verified_rewrites


class ApplyLlmRewritesTests(unittest.TestCase):
    def test_load_and_apply_only_equiv_verified_rewrites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rewrites_json = root / "rewrites.json"
            rewrites_json.write_text(json.dumps({
                "model": "qwen2.5-coder:0.5b",
                "results": [
                    {
                        "address": "0x00010000",
                        "status": "pass",
                        "equiv_ok": True,
                        "equiv_vectors": 76,
                        "rewritten_code": "int add_offset(int base_value) {\n    return base_value + 4;\n}",
                    },
                    {
                        "address": "0x00010020",
                        "status": "equiv_fail",
                        "equiv_ok": False,
                        "equiv_vectors": 76,
                        "rewritten_code": "int bad_fn(int x) {\n    return x + 99;\n}",
                    },
                ],
            }), encoding="utf-8")

            verified = load_verified_rewrites([rewrites_json])
            self.assertEqual(list(verified.keys()), ["0x00010000"])

            scaffold = root / "scaffold"
            (scaffold / "include/game/core").mkdir(parents=True)
            (scaffold / "src/game/core").mkdir(parents=True)
            hpp = scaffold / "include/game/core/UFG_Core.hpp"
            cpp = scaffold / "src/game/core/UFG_Core.cpp"
            hpp.write_text(
                "#pragma once\nnamespace lbpk::game::core {\n"
                "int fn_00010000(int arg0);\n"
                "int fn_00010020(int arg0);\n"
                "} // namespace lbpk::game::core\n",
                encoding="utf-8",
            )
            cpp.write_text(
                '#include "game/core/UFG_Core.hpp"\n'
                "namespace lbpk::game::core {\n\n"
                "// address: 0x00010000 | size: 16 B | confidence: direct_string\n"
                "// evidence: test\n"
                "int fn_00010000(int arg0) {\n    return arg0 + 4;\n}\n\n"
                "// address: 0x00010020 | size: 16 B | confidence: direct_string\n"
                "int fn_00010020(int arg0) {\n    return arg0 + 1;\n}\n\n"
                "} // namespace lbpk::game::core\n",
                encoding="utf-8",
            )

            stats = apply_rewrites_to_scaffold(scaffold, verified)
            self.assertEqual(stats, {"files_modified": 1, "functions_applied": 1})
            cpp_text = cpp.read_text(encoding="utf-8")
            hpp_text = hpp.read_text(encoding="utf-8")
            self.assertIn("int add_offset(int base_value)", cpp_text)
            self.assertIn("return add_offset(arg0);", cpp_text)
            self.assertIn("int add_offset(int base_value); // 0x00010000", hpp_text)
            self.assertNotIn("bad_fn", cpp_text)

            gxx = shutil.which("g++")
            if gxx:
                subprocess.run(
                    [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", f"-I{scaffold / 'include'}", str(cpp)],
                    check=True,
                )


if __name__ == "__main__":
    unittest.main()
