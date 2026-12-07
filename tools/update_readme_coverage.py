#!/usr/bin/env python3
"""Publish an aggregate-only structural coverage snapshot in README.md.

The source report is generated locally from the game ELF and saved analysis.
Only explicitly allowlisted counts and percentages are exported; addresses,
fingerprints, file hashes, symbols, and game-derived paths are omitted.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
START = "<!-- structural-coverage:start -->"
END = "<!-- structural-coverage:end -->"
STATUS_SCHEMA = "lbpk.public-structural-coverage.v1"


class CoverageFormatError(ValueError):
    pass


def _integer(row: dict[str, Any], key: str) -> int:
    value = row.get(key)
    if not isinstance(value, int) or value < 0:
        raise CoverageFormatError(f"missing or invalid nonnegative integer: {key}")
    return value


def _percent(numerator: int, denominator: int) -> float | None:
    return round(100 * numerator / denominator, 6) if denominator else None


def public_metrics(report: dict[str, Any]) -> dict[str, Any]:
    """Project a private analysis report onto a small public numeric schema."""
    if report.get("schema") != "lbpk.structural-coverage-summary.v1":
        raise CoverageFormatError("unsupported structural coverage summary schema")
    ppu = report.get("ppu", {})
    checks = ppu.get("generated_only_start_entry_word_checks", {})
    cfg = checks.get("generated_entry_cfg_reachability", {})
    accounting = ppu.get("structural_byte_accounting", {})
    spu = report.get("spu", {}).get("structural_byte_coverage", {})
    spu_elf, spu_raw = spu.get("elf", {}), spu.get("raw_job", {})
    hle = report.get("hle_imports", {})

    generated_ppu = _integer(ppu, "generated_functions")
    ppu_total = _integer(ppu, "functions_total")
    ppu_exec_bytes = _integer(ppu, "ghidra_listing_executable_block_bytes")
    ppu_instruction_bytes = _integer(accounting, "ghidra_instruction_bytes")
    evidence_bytes = _integer(cfg, "instruction_evidence_bytes_including_reachable_cfg")
    unclassified_after_cfg = _integer(cfg, "remaining_ghidra_unclassified_bytes_after_cfg")
    elf_pf_x_bytes = _integer(accounting, "total_bytes")

    if generated_ppu > ppu_total or ppu_instruction_bytes > ppu_exec_bytes:
        raise CoverageFormatError("PPU coverage counts exceed their denominators")
    if evidence_bytes != ppu_instruction_bytes + _integer(cfg, "reachable_all_three_decoder_bytes"):
        raise CoverageFormatError("PPU supplemental CFG byte total is inconsistent")
    if evidence_bytes > ppu_exec_bytes or evidence_bytes > elf_pf_x_bytes:
        raise CoverageFormatError("PPU instruction evidence exceeds its executable-byte scope")
    if ppu_exec_bytes != ppu_instruction_bytes + _integer(accounting, "ghidra_defined_data_bytes") + _integer(accounting, "ghidra_unclassified_bytes"):
        raise CoverageFormatError("Ghidra executable block byte partition is inconsistent")

    def spu_metrics(row: dict[str, Any], prefix: str) -> dict[str, Any]:
        scanned = _integer(row, "scanned_bytes")
        body = _integer(row, "ghidra_function_body_union_bytes")
        decoded = _integer(row, "decoder_recognized_bytes")
        if body > scanned or decoded > scanned:
            raise CoverageFormatError(f"{prefix} SPU counts exceed their scanned-byte scope")
        return {
            "images": _integer(row, "images"),
            "function_body_bytes": body,
            "scanned_bytes": scanned,
            "function_body_percent": _percent(body, scanned),
            "decoder_recognized_bytes": decoded,
            "decoder_recognized_percent": _percent(decoded, scanned),
        }

    stubs = _integer(hle, "stubs")
    generated_imports = _integer(hle, "generated_inventory_entries")
    ghidra_imports = _integer(hle, "exact_ghidra_start_count")
    if generated_imports > stubs or ghidra_imports > stubs:
        raise CoverageFormatError("HLE counts exceed the import-stub population")

    return {
        "schema": STATUS_SCHEMA,
        "ppu": {
            "generated_definitions": generated_ppu,
            "inventory_functions": ppu_total,
            "generated_emission_percent": _percent(generated_ppu, ppu_total),
            "ghidra_executable_block_bytes": ppu_exec_bytes,
            "ghidra_instruction_bytes": ppu_instruction_bytes,
            "verified_instruction_evidence_bytes": evidence_bytes,
            "verified_instruction_evidence_percent_of_ghidra_blocks": _percent(evidence_bytes, ppu_exec_bytes),
            "verified_instruction_evidence_percent_of_elf_pf_x": _percent(evidence_bytes, elf_pf_x_bytes),
            "elf_pf_x_bytes": elf_pf_x_bytes,
            "ghidra_unclassified_bytes_after_cfg": unclassified_after_cfg,
        },
        "spu": {
            "elf_images": spu_metrics(spu_elf, "ELF"),
            "raw_job_images": spu_metrics(spu_raw, "raw-job"),
        },
        "hle_import_stubs": {
            "total": stubs,
            "generated_inventory_entries": generated_imports,
            "generated_inventory_percent": _percent(generated_imports, stubs),
            "exact_ghidra_starts": ghidra_imports,
            "exact_ghidra_start_percent": _percent(ghidra_imports, stubs),
        },
    }


def render_section(metrics: dict[str, Any]) -> str:
    if metrics.get("schema") != STATUS_SCHEMA:
        raise CoverageFormatError("unsupported public coverage snapshot schema")
    ppu, spu, hle = metrics["ppu"], metrics["spu"], metrics["hle_import_stubs"]
    elf, raw = spu["elf_images"], spu["raw_job_images"]
    return "\n".join([
        START,
        "### Structural coverage snapshot",
        "",
        "These are separate evidence populations, **not a single decompilation or gameplay-completeness percentage**.",
        "The report is sanitized from the local, hash-pinned analysis; GitHub CI checks that this section matches the versioned numeric snapshot. CI does not need or analyze the game ELF.",
        "",
        "| Population | Current evidence | Scope and meaning |",
        "|---|---:|---|",
        f"| PPU instruction evidence | {ppu['verified_instruction_evidence_percent_of_ghidra_blocks']:.2f}% | {ppu['verified_instruction_evidence_bytes']:,} bytes / {ppu['ghidra_executable_block_bytes']:,} saved Ghidra executable-block bytes; includes supplementary multi-decoder CFG paths |",
        f"| PPU evidence / executable ELF bytes | {ppu['verified_instruction_evidence_percent_of_elf_pf_x']:.2f}% | Same evidence bytes / {ppu['elf_pf_x_bytes']:,} file-backed ELF `PT_LOAD PF_X` bytes; {ppu['ghidra_unclassified_bytes_after_cfg']:,} Ghidra-block bytes remain unclassified after CFG tracing |",
        f"| PPU generated definitions | {ppu['generated_emission_percent']:.4f}% | {ppu['generated_definitions']:,} / {ppu['inventory_functions']:,} inventory entries emitted; this is not function-boundary confirmation |",
        f"| SPU ELF function-body union | {elf['function_body_percent']:.2f}% | {elf['function_body_bytes']:,} / {elf['scanned_bytes']:,} executable-section bytes across {elf['images']} images, using saved Ghidra body ranges |",
        f"| SPU raw-job body union | {raw['function_body_percent']:.2f}% | {raw['function_body_bytes']:,} / {raw['scanned_bytes']:,} blob bytes across {raw['images']} jobs; code/data boundaries are unknown |",
        f"| HLE import stubs in generated inventory | {hle['generated_inventory_percent']:.2f}% | {hle['generated_inventory_entries']:,} / {hle['total']:,}; separate from game-owned PPU coverage |",
        f"| HLE import stubs with exact Ghidra starts | {hle['exact_ghidra_start_percent']:.2f}% | {hle['exact_ghidra_starts']:,} / {hle['total']:,} exact entry starts |",
        "",
        "Decoder agreement and byte coverage do not establish semantic understanding. PPU CFG candidates do not promote new function boundaries; SPU raw-job scans may include data. The versioned snapshot is refreshed from a local report with `python3 tools/update_readme_coverage.py --summary build/analysis/module_coverage_summary_current.json`.",
        END,
    ])


def replace_section(readme: str, section: str) -> str:
    if readme.count(START) != 1 or readme.count(END) != 1:
        raise CoverageFormatError("README must contain exactly one structural coverage marker pair")
    start = readme.index(START)
    end = readme.index(END) + len(END)
    if end < start:
        raise CoverageFormatError("README structural coverage markers are out of order")
    return readme[:start] + section + readme[end:]


def atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as stream:
        stream.write(data)
        temporary = Path(stream.name)
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--summary", type=Path, help="local sanitized structural coverage summary JSON")
    parser.add_argument("--status-json", type=Path, default=ROOT / "docs/coverage_metrics.json",
                        help="versioned aggregate-only metric snapshot")
    parser.add_argument("--readme", type=Path, default=ROOT / "README.md")
    parser.add_argument("--check", action="store_true", help="verify README matches the versioned snapshot")
    args = parser.parse_args(argv)
    try:
        if args.check and args.summary:
            parser.error("--check cannot be combined with --summary")
        if args.summary:
            metrics = public_metrics(json.loads(args.summary.read_text(encoding="utf-8")))
            atomic_write(args.status_json, json.dumps(metrics, indent=2, sort_keys=True) + "\n")
        else:
            metrics = json.loads(args.status_json.read_text(encoding="utf-8"))
            if metrics.get("schema") != STATUS_SCHEMA:
                raise CoverageFormatError("unsupported public coverage snapshot schema")
        original = args.readme.read_text(encoding="utf-8")
        updated = replace_section(original, render_section(metrics))
        if args.check:
            if original != updated:
                print("README structural coverage section is out of date")
                return 1
            print("README structural coverage section matches the public snapshot")
            return 0
        atomic_write(args.readme, updated)
        print(f"Updated {args.readme} from {args.status_json}")
        return 0
    except (OSError, KeyError, TypeError, json.JSONDecodeError, CoverageFormatError) as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
