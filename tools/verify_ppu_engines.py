#!/usr/bin/env python3
"""Cross-check cached PPU function ranges with independent disassemblers.

This consumes an existing Ghidra inventory; it never launches Ghidra and never
modifies generated sources or semantic registries. By default, the registry is
used only to choose a manageable, relevant corpus. A function is selected only
when its address exactly matches a cached Ghidra function start.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA = "lbpk.ppu-engine-verification.v1"


def address(value: Any) -> int:
    """Parse an address represented as an int or a prefixed/unprefixed string."""
    if isinstance(value, int):
        return value
    text = str(value).strip()
    return int(text, 16 if text.lower().startswith("0x") else 16)


def parse_disassembly_json(text: str) -> list[dict[str, Any]]:
    """Parse radare2/rizin JSON even when warnings precede the JSON array."""
    start = text.find("[")
    end = text.rfind("]")
    if start < 0 or end < start:
        raise ValueError("disassembler output contains no JSON array")
    value = json.loads(text[start : end + 1])
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise ValueError("disassembler JSON must be an array of instruction objects")
    return value


def instruction_address(row: dict[str, Any]) -> int:
    """Normalize radare2 `addr` and Rizin `offset` instruction locations."""
    if row.get("addr") is not None:
        return address(row["addr"])
    if row.get("offset") is not None:
        return address(row["offset"])
    raise ValueError(f"disassembly row has no address: {row!r}")


def instruction_bytes(row: dict[str, Any]) -> bytes:
    encoded = row.get("bytes")
    if not isinstance(encoded, str):
        raise ValueError("disassembly row has no hex `bytes` field")
    try:
        return bytes.fromhex(encoded)
    except ValueError as exc:
        raise ValueError(f"invalid instruction bytes {encoded!r}") from exc


def direct_call_targets(rows: list[dict[str, Any]]) -> list[int]:
    """Return unique direct call targets from engine JSON disassembly."""
    targets = set()
    for row in rows:
        if row.get("type") not in ("call", "ucall"):
            continue
        target = row.get("jump")
        if target is not None:
            targets.add(address(target))
    return sorted(targets)


def parse_elf64_load_segments(data: bytes) -> list[dict[str, int]]:
    """Read ELF64 PT_LOAD headers without requiring pyelftools."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("input is not a complete ELF file")
    if data[4] != 2:
        raise ValueError("only ELF64 is supported")
    if data[5] not in (1, 2):
        raise ValueError("invalid ELF data encoding")
    endian = "<" if data[5] == 1 else ">"
    # ELF64 e_phoff is at 0x20, e_phentsize at 0x36, e_phnum at 0x38.
    phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from(endian + "HH", data, 0x36)
    if phentsize < 56:
        raise ValueError(f"ELF64 program-header size is too small: {phentsize}")
    if phoff + phentsize * phnum > len(data):
        raise ValueError("ELF program-header table extends beyond the file")
    segments = []
    for index in range(phnum):
        pos = phoff + index * phentsize
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
            endian + "IIQQQQQQ", data, pos
        )
        if p_type == 1 and p_filesz:
            segments.append({"vaddr": p_vaddr, "offset": p_offset, "filesz": p_filesz})
    return segments


def map_virtual_range(segments: list[dict[str, int]], va: int, size: int) -> int | None:
    """Map a complete virtual range to its file offset, or return None."""
    for segment in segments:
        start = segment["vaddr"]
        if start <= va and va + size <= start + segment["filesz"]:
            return segment["offset"] + (va - start)
    return None


def select_ranges(
    inventory: dict[str, Any], registry: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], list[str]]:
    """Select Ghidra functions by exact start address, preserving misses."""
    functions = inventory.get("functions")
    if not isinstance(functions, list):
        raise ValueError("Ghidra inventory must contain a `functions` array")
    indexed = {}
    for row in functions:
        if not isinstance(row, dict) or row.get("addr") is None:
            continue
        indexed[address(row["addr"])] = row
    if registry is None:
        return list(indexed.values()), []
    symbols = registry.get("symbols")
    if not isinstance(symbols, list):
        raise ValueError("registry must contain a `symbols` array")
    selected, missing = [], []
    seen = set()
    for symbol in symbols:
        addr = address(symbol.get("address", symbol.get("addr")))
        row = indexed.get(addr)
        if row is None:
            missing.append(f"0x{addr:08X}")
        elif addr not in seen:
            selected.append({**row, "registry_name": symbol.get("name")})
            seen.add(addr)
    return selected, missing


def _run_json_disassembly(binary: str, elf: Path, va: int, size: int) -> dict[str, Any]:
    if not shutil.which(binary):
        return {"available": False, "error": f"executable not found: {binary}"}
    command = [binary, "-q", "-c", f"pDj {size} @ {va:#x}", str(elf)]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "error": str(exc), "command": command}
    try:
        rows = parse_disassembly_json(process.stdout)
        payload = b"".join(instruction_bytes(row) for row in rows)
        expected_addresses = [va]
        for row in rows[:-1]:
            expected_addresses.append(expected_addresses[-1] + len(instruction_bytes(row)))
        actual_addresses = [instruction_address(row) for row in rows]
        if not rows:
            contiguous = False
        else:
            contiguous = actual_addresses == expected_addresses
        calls = direct_call_targets(rows)
        return {
            "available": True,
            "command": command,
            "exit_code": process.returncode,
            "instruction_count": len(rows),
            "addresses_contiguous": contiguous,
            "covered_bytes": len(payload),
            "instruction_bytes_sha256": hashlib.sha256(payload).hexdigest(),
            "direct_call_targets": [f"0x{x:08X}" for x in calls],
            "call_targets_complete": all(
                row.get("type") not in ("call", "ucall") or row.get("jump") is not None
                for row in rows
            ),
            "stderr": process.stderr.strip()[:500] or None,
            "parse_error": None,
        }
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "available": True,
            "command": command,
            "exit_code": process.returncode,
            "stderr": process.stderr.strip()[:500] or None,
            "parse_error": str(exc),
            "stdout_prefix": process.stdout[:300],
        }


def _capstone_disassembly(blob: bytes, va: int) -> dict[str, Any]:
    try:
        import capstone
        from capstone import CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN
    except ImportError as exc:
        return {"available": False, "error": f"Capstone Python module unavailable: {exc}"}
    decoder = capstone.Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)
    decoder.detail = True
    decoded = list(decoder.disasm(blob, va))
    covered = b"".join(bytes(insn.bytes) for insn in decoded)
    calls = set()
    for insn in decoded:
        # PPC direct branch-with-link is rendered as `bl`/`bla` by Capstone.
        if insn.mnemonic.lower() in ("bl", "bla") and insn.operands:
            operand = insn.operands[0]
            if operand.type == capstone.ppc.PPC_OP_IMM:
                calls.add(int(operand.imm))
    return {
        "available": True,
        "instruction_count": len(decoded),
        "all_4_byte": all(insn.size == 4 for insn in decoded),
        "covered_bytes": len(covered),
        "instruction_bytes_sha256": hashlib.sha256(covered).hexdigest(),
        "direct_call_targets": [f"0x{x:08X}" for x in sorted(calls)],
    }


def _run_pdc(binary: str, elf: Path, va: int) -> dict[str, Any]:
    if not shutil.which(binary):
        return {"available": False, "error": f"executable not found: {binary}"}
    command = [
        binary,
        "-q",
        "-e",
        "bin.relocs.apply=true",
        "-c",
        f"af @ {va:#x}; pdc @ {va:#x}",
        str(elf),
    ]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": True, "error": str(exc), "command": command}
    text = process.stdout
    return {
        "available": True,
        "command": command,
        "exit_code": process.returncode,
        "pseudo_lines": len(text.splitlines()),
        "contains_orphan_label": "// orphan" in text,
        "relocation_warning": "Relocs has not been applied" in (text + process.stderr),
        "output_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "stderr": process.stderr.strip()[:300] or None,
    }


def verify(
    elf: Path,
    inventory_path: Path,
    registry_path: Path | None,
    r2_binary: str,
    rizin_binary: str,
    pdc_addresses: list[int],
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    data = elf.read_bytes()
    segments = parse_elf64_load_segments(data)
    inventory = json.loads(inventory_path.read_text())
    registry = json.loads(registry_path.read_text()) if registry_path else None
    functions, missing = select_ranges(inventory, registry)
    result_functions = []
    try:
        import capstone
        capstone_version = capstone.__version__
    except ImportError:
        capstone_version = None

    for function in functions:
        va = address(function["addr"])
        size = int(function.get("size_bytes", 0))
        expected_count = int(function.get("instruction_count", 0))
        item: dict[str, Any] = {
            "address": f"0x{va:08X}",
            "name": function.get("registry_name", function.get("name")),
            "size_bytes": size,
            "ghidra_instruction_count": expected_count,
            "ghidra_callees": sorted(
                {f"0x{address(x):08X}" for x in function.get("callees", [])}
            ),
        }
        offset = map_virtual_range(segments, va, size) if size > 0 else None
        if offset is None:
            item["error"] = "function range is not fully file-backed by a PT_LOAD segment"
            errors.append({"address": item["address"], "error": item["error"]})
            result_functions.append(item)
            continue
        blob = data[offset : offset + size]
        item["elf_range_sha256"] = hashlib.sha256(blob).hexdigest()
        cap = _capstone_disassembly(blob, va)
        item["capstone"] = cap
        for key, binary in (("radare2", r2_binary), ("rizin", rizin_binary)):
            item[key] = _run_json_disassembly(binary, elf, va, size)

        expected_digest = item["elf_range_sha256"]
        for engine_name in ("capstone", "radare2", "rizin"):
            engine = item[engine_name]
            if not engine.get("available"):
                if not any(row.get("engine") == engine_name for row in errors):
                    errors.append({
                        "engine": engine_name,
                        "error": engine.get("error", "engine unavailable"),
                    })
                continue
            engine["matches_elf_bytes"] = engine.get("instruction_bytes_sha256") == expected_digest
            engine["matches_ghidra_instruction_count"] = (
                engine.get("instruction_count") == expected_count
            )
            engine["covers_exact_range"] = engine.get("covered_bytes") == size
            if engine_name in ("radare2", "rizin"):
                engine["covers_exact_range"] = (
                    engine["covers_exact_range"] and engine.get("addresses_contiguous") is True
                )
            if engine_name == "capstone":
                engine["covers_exact_range"] = (
                    engine["covers_exact_range"] and engine.get("all_4_byte") is True
                )
            for check in ("matches_elf_bytes", "matches_ghidra_instruction_count", "covers_exact_range"):
                if not engine.get(check, False):
                    errors.append({
                        "address": f"0x{va:08X}",
                        "engine": engine_name,
                        "error": f"{check} failed",
                    })
            if engine.get("exit_code", 0) != 0:
                errors.append({
                    "address": f"0x{va:08X}",
                    "engine": engine_name,
                    "error": f"disassembler exited with {engine['exit_code']}",
                })

        ghidra_calls = set(item["ghidra_callees"])
        item["call_target_comparison"] = {}
        for engine_name in ("capstone", "radare2", "rizin"):
            engine = item[engine_name]
            if not engine.get("available"):
                continue
            engine_calls = set(engine.get("direct_call_targets", []))
            item["call_target_comparison"][engine_name] = {
                "matches_ghidra": engine_calls == ghidra_calls,
                "only_engine": sorted(engine_calls - ghidra_calls),
                "only_ghidra": sorted(ghidra_calls - engine_calls),
            }
        for engine_name in ("capstone", "radare2", "rizin"):
            engine = item[engine_name]
            if engine.get("available") and engine.get("parse_error"):
                errors.append({"address": item["address"], "engine": engine_name,
                               "error": engine["parse_error"]})
        call_mismatches = [
            {"engine": name, **comparison}
            for name, comparison in item["call_target_comparison"].items()
            if not comparison["matches_ghidra"]
        ]
        if call_mismatches:
            item["call_target_disagreements"] = call_mismatches
        result_functions.append(item)

    pdc_results = []
    for va in pdc_addresses:
        pdc_results.append({"address": f"0x{va:08X}", "result": _run_pdc(r2_binary, elf, va)})
    compact_functions = []
    disagreements = []
    for row in result_functions:
        compact = {
            "address": row["address"],
            "name": row.get("name"),
            "size_bytes": row["size_bytes"],
            "ghidra_instruction_count": row["ghidra_instruction_count"],
            "elf_range_sha256": row.get("elf_range_sha256"),
            "engines": {},
        }
        if row.get("error"):
            compact["error"] = row["error"]
        for engine_name in ("capstone", "radare2", "rizin"):
            engine = row.get(engine_name, {})
            compact["engines"][engine_name] = {
                key: engine[key]
                for key in (
                    "available", "instruction_count", "matches_elf_bytes",
                    "matches_ghidra_instruction_count", "covers_exact_range",
                    "call_targets_complete", "error", "parse_error",
                )
                if key in engine
            }
        comparisons = row.get("call_target_comparison", {})
        compact["call_targets_match_ghidra"] = {
            name: value["matches_ghidra"] for name, value in comparisons.items()
        }
        compact_functions.append(compact)
        if row.get("call_target_disagreements"):
            disagreements.append({
                "address": row["address"],
                "name": row.get("name"),
                "expected_ghidra": row["ghidra_callees"],
                "by_engine": {
                    name: {
                        "observed": row[name].get("direct_call_targets", []),
                        **comparison,
                    }
                    for name, comparison in comparisons.items()
                },
            })
    exact_bytes_count = sum(
        all(compact["engines"].get(name, {}).get("matches_elf_bytes") is True
            and compact["engines"].get(name, {}).get("covers_exact_range") is True
            for name in ("capstone", "radare2", "rizin"))
        for compact in compact_functions
    )
    call_agreement_count = sum(
        bool(compact["call_targets_match_ghidra"])
        and all(compact["call_targets_match_ghidra"].values())
        for compact in compact_functions
    )
    return {
        "schema": SCHEMA,
        "source": {
            "elf": str(elf),
            "sha256": hashlib.sha256(data).hexdigest(),
            "elf_class": 64,
            "load_segment_count": len(segments),
            "relocation_note": "This verifier extracts PT_LOAD bytes as stored; it does not apply ELF relocations.",
        },
        "inputs": {
            "ghidra_inventory": str(inventory_path),
            "registry": str(registry_path) if registry_path else None,
            "ghidra_cached_function_count": len(inventory.get("functions", [])),
            "selected_exact_ranges": len(functions),
            "registry_addresses_without_exact_ghidra_start": missing,
        },
        "engines": {
            "capstone": capstone_version,
            "radare2_binary": r2_binary,
            "rizin_binary": rizin_binary,
            "pdc": "optional radare2 pseudo-code only; not an independent decoder",
            "disassembly_command": "{engine} -q -c 'pDj {size_bytes} @ {address}' {elf}",
            "pdc_command": "{r2} -q -e bin.relocs.apply=true -c 'af @ {address}; pdc @ {address}' {elf}",
        },
        "summary": {
            "selected_ranges": len(result_functions),
            "total_range_bytes": sum(int(row.get("size_bytes", 0)) for row in result_functions),
            "total_ghidra_instructions": sum(
                int(row.get("ghidra_instruction_count", 0)) for row in result_functions
            ),
            "all_three_engines_match_elf_bytes_and_cover_range": exact_bytes_count,
            "all_available_engine_call_sets_match_ghidra": call_agreement_count,
        },
        "functions": compact_functions,
        "disagreements": disagreements,
        "pdc_samples": pdc_results,
        "errors": errors,
        "limitations": [
            "Agreement on instruction bytes and boundaries is a decode cross-check, not proof of semantic equivalence.",
            "Call-target comparisons cover statically resolved direct calls; indirect calls and jump tables are not inferred.",
            "The exact-address selection and Ghidra call graph inherit the cached inventory's quality.",
            "Missing registry starts are reported; they are not guessed or dropped silently.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=root / "game/USRDIR/EBOOT.elf")
    parser.add_argument("--ghidra-inventory", type=Path,
                        default=root / "build/analysis/ghidra-ppu-export/function_inventory.json")
    parser.add_argument("--registry", type=Path,
                        default=root / "registry/ppu_symbols.consolidated.json",
                        help="select only registry entries with exact Ghidra starts; pass --all-ghidra to scan all")
    parser.add_argument("--all-ghidra", action="store_true", help="verify every cached Ghidra function")
    parser.add_argument("--r2", default="r2", help="radare2 executable")
    parser.add_argument("--rizin", default="rizin", help="Rizin executable")
    parser.add_argument("--pdc", action="append", default=[], metavar="ADDRESS",
                        help="also save optional radare2 pdc summary for an address (repeatable)")
    parser.add_argument("--output", type=Path,
                        default=root / "build/analysis/registry_engine_concordance.json")
    args = parser.parse_args(argv)
    registry_path = None if args.all_ghidra else args.registry
    try:
        result = verify(args.elf, args.ghidra_inventory, registry_path,
                        args.r2, args.rizin, [address(x) for x in args.pdc])
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"verify_ppu_engines: {exc}", file=sys.stderr)
        return 2
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({
        "output": str(args.output),
        "sha256": result["source"]["sha256"],
        "selected_exact_ranges": result["inputs"]["selected_exact_ranges"],
        "registry_misses": len(result["inputs"]["registry_addresses_without_exact_ghidra_start"]),
        "errors": len(result["errors"]),
    }, indent=2))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
