#!/usr/bin/env python3
"""Verify registered raw SPU images and emit a decoder-evidence inventory.

This checks source identity (size, SHA-256, runtime FNV-1a), fixed-width
alignment, and a linear decode of every 32-bit word using ps3recomp's SPU
decoder. Direct branch destinations are reported as candidates only: raw job
images may mix code and data, so this tool does not claim that every decoded
word is executed or that every target is an instruction boundary.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "registry/spu.json"
DISASM = ROOT / "ps3recomp/tools/spu_disasm.py"
SPEC = importlib.util.spec_from_file_location("lbpk_spu_disasm", DISASM)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load SPU decoder: {DISASM}")
SPU = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPU)

BRANCH_MNEMONICS = {"br", "bra", "brz", "brnz", "brhz", "brhnz", "brsl", "brasl"}
TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")


def fnv1a64(data: bytes) -> int:
    value = 1469598103934665603
    for byte in data:
        value = ((value ^ byte) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return value


def analyze(record: dict, data: bytes, source: str) -> dict:
    expected_size = int(record["size"])
    expected_sha = str(record["sha256"]).lower()
    expected_fnv = int(record["fingerprint"], 16)
    sha = hashlib.sha256(data).hexdigest()
    fnv = fnv1a64(data)
    identity_ok = len(data) == expected_size and sha == expected_sha and fnv == expected_fnv
    row = {
        "label": record.get("label", record.get("fingerprint")),
        "fingerprint": f"{fnv:016X}",
        "image_id": record.get("image_id"),
        "source": source,
        "expected_size_bytes": expected_size,
        "actual_size_bytes": len(data),
        "expected_sha256": expected_sha,
        "actual_sha256": sha,
        "identity_verified": identity_ok,
        "word_aligned": len(data) % 4 == 0,
        "scan_model": "linear 4-byte words from image offset 0; code/data layout unknown",
        "limitations": [
            "decoded words may be data, padding, or unreachable code",
            "branch targets are candidates and do not prove executable boundaries",
            "DMA arguments, entry contract, and runtime load address are not inferred",
        ],
    }
    if not identity_ok or len(data) % 4:
        row.update({"decoded_words": 0, "unknown_words": None, "mnemonic_counts": {},
                    "branch_candidates": [], "decode_scan_complete": False})
        return row

    counts: dict[str, int] = {}
    unknown_offsets = []
    branches = []
    decoded_words = len(data) // 4
    for offset in range(0, len(data), 4):
        word = int.from_bytes(data[offset:offset + 4], "big")
        insn = SPU.spu_decode(word, offset)
        mnemonic = insn.mnemonic.lower()
        counts[mnemonic] = counts.get(mnemonic, 0) + 1
        if mnemonic == ".word":
            unknown_offsets.append(offset)
        if mnemonic in BRANCH_MNEMONICS:
            # The decoder formats branch operands with a target as a hex field.
            # Ignore any register number or unrelated operands; branch target
            # is the last hexadecimal literal for these direct forms.
            literals = TARGET_RE.findall(insn.operands)
            target = int(literals[-1], 16) if literals else None
            code_end = int(record["code_end"], 0) if record.get("code_end") else None
            branches.append({
                "instruction_offset": offset,
                "word_be": f"{word:08X}",
                "mnemonic": mnemonic,
                "target_candidate": f"0x{target:X}" if target is not None else None,
                "target_aligned": target is None or target % 4 == 0,
                "target_within_image_bytes": target is not None and target < len(data),
                "target_within_registry_code_end": (
                    target is not None and code_end is not None and target < code_end
                ) if code_end is not None else None,
            })

    row.update({
        "decoded_words": decoded_words,
        "unknown_words": len(unknown_offsets),
        "unknown_word_offsets": [f"0x{x:X}" for x in unknown_offsets],
        "mnemonic_counts": dict(sorted(counts.items())),
        "branch_candidates": branches,
        "decode_scan_complete": True,
    })
    return row


def load_records(registry_path: Path, labels: set[str] | None = None) -> list[dict]:
    document = json.loads(registry_path.read_text(encoding="utf-8"))
    if document.get("schema") != 1 or not isinstance(document.get("programs"), list):
        raise ValueError("unsupported SPU registry schema")
    records = [r for r in document["programs"] if r.get("kind") == "raw_job"]
    if labels:
        missing = labels - {str(r.get("label")) for r in records}
        if missing:
            raise ValueError("unknown raw SPU labels: " + ", ".join(sorted(missing)))
        records = [r for r in records if r.get("label") in labels]
    return records


def verify(registry_path: Path, root: Path, labels: set[str] | None = None) -> dict:
    rows = []
    for record in load_records(registry_path, labels):
        relative = Path(record["source"])
        path = (root / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(f"{record.get('label')}: source escapes repository root") from exc
        if not path.is_file():
            rows.append({"label": record.get("label"), "source": str(relative),
                         "identity_verified": False, "error": "source image missing"})
            continue
        rows.append(analyze(record, path.read_bytes(), str(relative)))
    return {
        "schema": "lbpk.spu-raw-static-verification.v1",
        "source_registry": str(registry_path),
        "decoder": "ps3recomp/tools/spu_disasm.py",
        "method": "exact hash check plus linear fixed-width decoding; not control-flow recovery",
        "summary": {
            "images": len(rows),
            "identity_verified": sum(r.get("identity_verified", False) for r in rows),
            "word_aligned": sum(r.get("word_aligned", False) for r in rows),
            "decode_scan_complete": sum(r.get("decode_scan_complete", False) for r in rows),
        },
        "images": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--label", action="append", help="select one raw job label (repeatable)")
    parser.add_argument("--output", type=Path, help="write JSON instead of stdout")
    args = parser.parse_args(argv)
    try:
        report = verify(args.registry, args.root, set(args.label) if args.label else None)
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"schema": "lbpk.spu-raw-static-verification.v1",
                          "error": str(exc)}), file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if all(row.get("identity_verified") for row in report["images"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
