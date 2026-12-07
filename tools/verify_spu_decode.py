#!/usr/bin/env python3
"""Verify byte provenance and instruction-decode coverage for SPU images.

This tool makes no claim that decoded bytes are reachable code or that an
instruction has a particular semantic role. ELF inputs are scanned only in
file-backed SHF_EXECINSTR sections; raw inputs are scanned as an undifferentiated
blob because their code/data boundaries are not known.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

SCHEMA = "lbpk.spu-decode-coverage.v1"
SHF_EXECINSTR = 0x4
SHT_PROGBITS = 1
EM_SPU = 23


def parse_elf32_be_exec_sections(data: bytes) -> list[dict[str, Any]]:
    """Return file-backed executable sections from a big-endian ELF32 SPU."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("input is not a complete ELF file")
    if data[4] != 1 or data[5] != 2 or data[6] != 1:
        raise ValueError("expected ELF32, big-endian, current ELF version")
    machine = struct.unpack_from(">H", data, 18)[0]
    if machine != EM_SPU:
        raise ValueError(f"expected EM_SPU ({EM_SPU}), found e_machine={machine}")
    shoff = struct.unpack_from(">I", data, 32)[0]
    shentsize, shnum, shstrndx = struct.unpack_from(">HHH", data, 46)
    if shentsize < 40:
        raise ValueError(f"ELF32 section-header size too small: {shentsize}")
    if shoff + shentsize * shnum > len(data):
        raise ValueError("ELF section-header table extends beyond file")
    if shstrndx >= shnum:
        raise ValueError("ELF section-name string-table index is out of range")

    def section_header(index: int) -> tuple[int, ...]:
        return struct.unpack_from(">IIIIIIIIII", data, shoff + index * shentsize)

    names_header = section_header(shstrndx)
    names_off, names_size = names_header[4], names_header[5]
    if names_off + names_size > len(data):
        raise ValueError("ELF section-name string table extends beyond file")
    names = data[names_off : names_off + names_size]

    def section_name(offset: int) -> str:
        if offset >= len(names):
            return f"<invalid-name-offset-{offset}>"
        end = names.find(b"\0", offset)
        if end < 0:
            end = len(names)
        return names[offset:end].decode("utf-8", errors="replace")

    result = []
    for index in range(shnum):
        name, kind, flags, address, offset, size, *_ = section_header(index)
        if kind != SHT_PROGBITS or not flags & SHF_EXECINSTR or not size:
            continue
        if offset + size > len(data):
            raise ValueError(f"executable section {section_name(name)!r} extends beyond file")
        result.append({
            "name": section_name(name), "address": address,
            "file_offset": offset, "size_bytes": size,
            "data": data[offset : offset + size],
        })
    if not result:
        raise ValueError("ELF has no file-backed executable sections")
    return result


def _undecoded_ranges(instructions: list[Any], base: int, decoded_bytes: int) -> list[dict[str, Any]]:
    ranges: list[dict[str, Any]] = []
    start = None
    count = 0
    for instruction in instructions:
        if instruction.mnemonic == ".word":
            if start is None:
                start = instruction.addr
                count = 0
            count += 1
        elif start is not None:
            ranges.append({"address": start, "size_bytes": count * 4})
            start = None
    if start is not None:
        ranges.append({"address": start, "size_bytes": count * 4})
    if decoded_bytes % 4:
        ranges.append({
            "address": base + decoded_bytes - decoded_bytes % 4,
            "size_bytes": decoded_bytes % 4,
            "reason": "trailing_bytes_not_full_instruction",
        })
    return ranges


def analyze(data: bytes, source: str, expected_sha256: str | None = None,
            scan_raw_blob: bool = False) -> dict[str, Any]:
    actual_sha = hashlib.sha256(data).hexdigest()
    if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")

    if data[:4] == b"\x7fELF":
        spans = parse_elf32_be_exec_sections(data)
        coverage_basis = "file_backed_executable_sections"
    elif scan_raw_blob:
        spans = [{"name": "raw_blob", "address": 0, "file_offset": 0,
                  "size_bytes": len(data), "data": data}]
        coverage_basis = "whole_raw_blob_code_data_boundary_unknown"
    else:
        raise ValueError("raw image requires --scan-raw-blob; code/data boundaries are unknown")

    # Import the repository's existing decoder; no second instruction table.
    tools_path = Path(__file__).resolve().parents[1] / "ps3recomp" / "tools"
    sys.path.insert(0, str(tools_path))
    try:
        from spu_disasm import disassemble_spu  # type: ignore
    except ImportError as exc:
        raise ValueError(f"cannot import existing SPU decoder: {exc}") from exc

    sections = []
    for span in spans:
        code = span["data"]
        instructions = disassemble_spu(code, span["address"])
        decoded_bytes = len(code) - len(code) % 4
        decoded_count = len(instructions)
        unknown = sum(ins.mnemonic == ".word" for ins in instructions)
        sections.append({
            "name": span["name"], "address": span["address"],
            "file_offset": span["file_offset"], "size_bytes": span["size_bytes"],
            "decoded_instruction_count": decoded_count - unknown,
            "undecoded_word_count": unknown,
            "instruction_words_scanned": decoded_count,
            "aligned_bytes_scanned": decoded_bytes,
            "undecoded_ranges": _undecoded_ranges(instructions, span["address"], len(code)),
        })
    return {
        "schema": SCHEMA,
        "source": source,
        "image": {"size_bytes": len(data), "sha256": actual_sha,
                  "expected_sha256": expected_sha256, "hash_verified": expected_sha256 is not None},
        "coverage_basis": coverage_basis,
        "sections": sections,
        "summary": {
            "executable_section_count": len(sections),
            "bytes_scanned": sum(row["aligned_bytes_scanned"] for row in sections),
            "decoded_instruction_count": sum(row["decoded_instruction_count"] for row in sections),
            "undecoded_word_count": sum(row["undecoded_word_count"] for row in sections),
            "undecoded_range_count": sum(len(row["undecoded_ranges"]) for row in sections),
        },
        "interpretation_limit": "Decode coverage only; this report does not establish reachability, code/data meaning, or workload semantics.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, nargs="?", help="SPU ELF image or raw workload")
    parser.add_argument("--sha256", help="expected SHA-256; mismatch is fatal")
    parser.add_argument("--registry", type=Path, help="registry/spu.json: resolve image by fingerprint")
    parser.add_argument("--fingerprint", help="exact SPU registry fingerprint (requires --registry)")
    parser.add_argument("--scan-raw-blob", action="store_true",
                        help="scan raw bytes while explicitly leaving code/data boundaries unknown")
    parser.add_argument("--output", type=Path, help="write JSON report to this path (default stdout)")
    args = parser.parse_args()
    if args.registry:
        if not args.fingerprint:
            parser.error("--registry requires --fingerprint")
        try:
            registry = json.loads(args.registry.read_text(encoding="utf-8"))
            row = next(item for item in registry["programs"]
                       if item["fingerprint"].upper() == args.fingerprint.upper())
        except (OSError, KeyError, StopIteration, json.JSONDecodeError) as exc:
            parser.error(f"cannot resolve registry fingerprint {args.fingerprint}: {exc}")
        args.image = args.registry.resolve().parent.parent / row["source"]
        args.sha256 = row.get("sha256")
    elif args.image is None:
        parser.error("provide an image path or select one with --registry and --fingerprint")
    try:
        data = args.image.read_bytes()
        report = analyze(data, str(args.image), args.sha256, args.scan_raw_blob)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"verify_spu_decode: {exc}\n")
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
