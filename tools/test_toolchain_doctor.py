#!/usr/bin/env python3
"""Unit tests for the read-only local toolchain inventory."""
import tempfile
import unittest
from pathlib import Path

import toolchain_doctor as doctor


class ToolchainDoctorTests(unittest.TestCase):
    def test_detects_tools_scripts_and_python_modules_without_installing(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "repo"
            root.mkdir()
            (root / "tools").mkdir()
            (root / "tools/verify_ppu_engines.py").write_text("# fixture\n")
            bindir = base / "bin"
            bindir.mkdir()
            tool = bindir / "r2"
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)

            report = doctor.collect_report(
                root,
                path=str(bindir),
                current_python="/usr/bin/python3",
                module_probe=lambda _python: {"capstone": True, "angr": False},
                env={"HOME": str(base)},
            )

        self.assertTrue(report["read_only"])
        self.assertFalse(report["network_used"])
        self.assertTrue(report["binaries"]["radare2"]["available"])
        self.assertEqual(report["binaries"]["radare2"]["path"], str(tool.resolve()))
        self.assertFalse(report["binaries"]["ghidra_headless"]["available"])
        self.assertTrue(report["repository_tools"]["tools/verify_ppu_engines.py"])
        self.assertFalse(report["repository_tools"]["tools/verify_annotation_codegen.py"])
        self.assertTrue(report["python_interpreters"][0]["modules"]["capstone"])
        self.assertFalse(report["cached_analysis"]["ghidra_ppu_function_inventory"]["available"])

    def test_ghidra_home_candidate_is_found_without_path_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            ghidra = Path(temp) / "ghidra"
            support = ghidra / "support"
            support.mkdir(parents=True)
            exe = support / "analyzeHeadless"
            exe.write_text("#!/bin/sh\nexit 0\n")
            exe.chmod(0o755)
            self.assertEqual(
                doctor.ghidra_headless(path="", env={"GHIDRA_HOME": str(ghidra)}),
                str(exe.resolve()),
            )

    def test_python_venv_symlink_is_preserved_for_module_probe(self):
        with tempfile.TemporaryDirectory() as temp:
            venv_python = Path(temp) / "bin/python"
            venv_python.parent.mkdir()
            venv_python.symlink_to("/usr/bin/python3")
            probed = []
            report = doctor.collect_report(
                Path(temp), current_python=str(venv_python),
                module_probe=lambda interpreter: probed.append(interpreter) or {},
                env={"HOME": temp},
            )
        self.assertEqual(probed, [str(venv_python)])
        self.assertEqual(report["python_interpreters"][0]["executable"], str(venv_python))


if __name__ == "__main__":
    unittest.main()
