#!/usr/bin/env python3
"""Report locally available reverse-engineering tools as compact JSON.

This is a read-only diagnostic. It does not install packages, start services,
open projects, run analysis, or contact the network. Optional Python
interpreters can be supplied in LBPK_EXTRA_PYTHONS (path-separated).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parents[1]
EXECUTABLES = {
    "ghidra_headless": ("analyzeHeadless",),
    "radare2": ("r2",),
    "rizin": ("rizin",),
    "llvm_objdump": ("llvm-objdump", "llvm-objdump-23"),
    "clang": ("clang++", "clang++-23"),
    "gcc": ("g++",),
    "cmake": ("cmake",),
    "ninja": ("ninja",),
    "ollama_cli": ("ollama",),
    "z3_cli": ("z3",),
    "alive2": ("alive-tv",),
}
PYTHON_MODULES = ("capstone", "angr", "pypcode", "networkx", "igraph", "leidenalg", "clang", "z3")
REPO_SCRIPTS = (
    "tools/build_code_inventory.py",
    "tools/ghidra_lifter_map.py",
    "tools/verify_ppu_engines.py",
    "tools/verify_annotation_codegen.py",
    "tools/spu_raw_job_pipeline.py",
    "tools/inventory_spu.py",
    "ps3recomp/tools/clang_lifted_ast.cpp",
    "ps3recomp/tools/prototype_clang_ast.py",
)


def find_executable(names: tuple[str, ...], path: str | None = None) -> str | None:
    for name in names:
        candidate = shutil.which(name, path=path)
        if candidate:
            return str(Path(candidate).resolve())
    return None


def ghidra_headless(path: str | None = None, env: dict[str, str] | None = None) -> str | None:
    found = find_executable(EXECUTABLES["ghidra_headless"], path)
    if found:
        return found
    env = os.environ if env is None else env
    home = env.get("GHIDRA_HOME")
    if home:
        candidates = [Path(home) / "support/analyzeHeadless", Path(home) / "analyzeHeadless"]
    else:
        candidates = []
    user_home = Path(env.get("HOME", str(Path.home())))
    candidates.extend(user_home.glob(".local/opt/ghidra*/support/analyzeHeadless"))
    candidates.extend(Path("/opt").glob("ghidra*/support/analyzeHeadless"))
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    return None


def probe_modules(interpreter: str, modules: tuple[str, ...] = PYTHON_MODULES,
                  timeout: float = 8.0) -> dict[str, bool]:
    snippet = (
        "import importlib.util,json,sys; "
        f"print(json.dumps({{m: importlib.util.find_spec(m) is not None for m in {modules!r}}}))"
    )
    try:
        result = subprocess.run([interpreter, "-c", snippet], capture_output=True,
                            text=True, timeout=timeout, check=False)
        if result.returncode == 0:
            value = json.loads(result.stdout)
            return {name: bool(value.get(name)) for name in modules}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return {name: False for name in modules}


def collect_report(root: Path = ROOT, *, path: str | None = None,
                   current_python: str = sys.executable,
                   extra_pythons: tuple[str, ...] = (),
                   module_probe: Callable[[str], dict[str, bool]] = probe_modules,
                   env: dict[str, str] | None = None) -> dict:
    env = os.environ if env is None else env
    binaries = {}
    for key, names in EXECUTABLES.items():
        executable = ghidra_headless(path, env) if key == "ghidra_headless" else find_executable(names, path)
        binaries[key] = {"available": executable is not None, "path": executable}

    python_rows = []
    for interpreter in dict.fromkeys((current_python, *extra_pythons)):
        # Preserve a venv's bin/python symlink: resolving it would bypass the
        # virtual environment and probe only the base interpreter.
        resolved = os.path.abspath(os.path.expanduser(interpreter))
        python_rows.append({
            "executable": resolved,
            "available": Path(resolved).is_file() and os.access(resolved, os.X_OK),
            "modules": module_probe(resolved),
        })

    scripts = {name: (root / name).is_file() for name in REPO_SCRIPTS}
    ghidra_project = root / "build/analysis/ghidra-ppu-export/function_inventory.json"
    return {
        "schema": "lbpk.toolchain-doctor.v1",
        "read_only": True,
        "network_used": False,
        "repository_root": str(root.resolve()),
        "binaries": binaries,
        "python_interpreters": python_rows,
        "repository_tools": scripts,
        "cached_analysis": {"ghidra_ppu_function_inventory": {
            "available": ghidra_project.is_file(),
            "path": str(ghidra_project) if ghidra_project.is_file() else None,
        }},
        "limitations": [
            "Tool availability does not validate its version, license, or analysis accuracy.",
            "An installed LLM CLI does not prove that a local model is present or selected.",
            "Ghidra analysis is intentionally not launched by this diagnostic.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, help="write JSON here; stdout is used by default")
    parser.add_argument("--python", action="append", default=[], dest="extra_python",
                        help="also probe this interpreter for Python packages; repeatable")
    args = parser.parse_args(argv)
    env_pythons = tuple(p for p in os.environ.get("LBPK_EXTRA_PYTHONS", "").split(os.pathsep) if p)
    report = collect_report(args.root, extra_pythons=tuple(args.extra_python) + env_pythons)
    text = json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
