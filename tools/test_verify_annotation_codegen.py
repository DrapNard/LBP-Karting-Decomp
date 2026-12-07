#!/usr/bin/env python3
"""Synthetic ELF and exact guest-byte extraction tests."""
import importlib.util
import struct
import tempfile
from pathlib import Path

MODULE = Path(__file__).with_name("verify_annotation_codegen.py")
SPEC = importlib.util.spec_from_file_location("verify_annotation_codegen", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def tiny_elf64_be() -> bytes:
    ident = b"\x7fELF" + bytes([2, 2, 1]) + bytes(9)
    header = struct.pack(
        ">16sHHIQQQIHHHHHH", ident,
        2, 21, 1, 0x1000, 64, 0, 0, 64, 56, 1, 64, 0, 0,
    )
    phdr = struct.pack(">IIQQQQQQ", 1, 5, 120, 0x1000, 0x1000, 8, 8, 4)
    return header + phdr + bytes(120 - len(header) - len(phdr)) + bytes.fromhex("386000014e800020")


with tempfile.TemporaryDirectory(prefix="ppu-elf-bytes-test-") as temp:
    path = Path(temp) / "fixture.elf"
    path.write_bytes(tiny_elf64_be())
    data, loads = API.load_elf64_be(path)
    assert len(loads) == 1
    assert API.guest_bytes(data, loads, 0x1000, 8).hex() == "386000014e800020"
    try:
        API.guest_bytes(data, loads, 0x0FFC, 8)
    except ValueError as exc:
        assert "maps to 0 PT_LOAD" in str(exc)
    else:
        raise AssertionError("out-of-range guest bytes were accepted")

functions = API.function_map({"functions": [
    {"addr": "0x1000", "size_bytes": 8}, {"addr": "broken"},
]})
assert functions == {0x1000: {"addr": "0x1000", "size_bytes": 8}}
print("PASS: ELF64 big-endian guest-byte mapping is exact and range checked")
