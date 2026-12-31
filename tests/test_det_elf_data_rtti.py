"""Unit tests for tools.deterministic_passes.elf_data_and_rtti."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.deterministic_passes.elf_data_and_rtti import (
    apply_pass,
    format_typed_global_decl,
    resolve_elf_globals,
    unify_shared_obj_with_rtti,
)


def _build_synthetic_elf64_be() -> bytes:
    """Build a minimal valid big-endian ELF64 with .text, .opd, .rodata, and .bss."""
    # Layout:
    # 0x0000..0x0040: ELF64 header
    # 0x0040..0x00b0: 2 PT_LOAD program headers (each 56 bytes)
    # 0x0100..0x0120: .text   (VA 0x00010100, exec)
    # 0x0200..0x0300: .rodata (VA 0x00010200, ro)
    #   +0x00 (0x00010200): "Hello, LBPK!\0"
    #   +0x20 (0x00010220): float 1.5f (0x3fc00000)
    #   +0x28 (0x00010228): double 3.141592653589793
    #   +0x30 (0x00010230): uint32 0x0000002a (small int, not float)
    #   +0x40 (0x00010240): vtable [0x00020000, 0x00020018] (OPD pointers)
    # 0x1000..0x1030: .opd    (VA 0x00020000, rw data, memsz 0x100 -> .bss at 0x00020030)
    #   +0x00 (0x00020000): u64 0x00010100, u64 0
    #   +0x18 (0x00020018): u64 0x00010108, u64 0
    buf = bytearray(0x1100)

    # ELF64 header
    buf[0:16] = b"\x7fELF\x02\x02\x01\x00" + b"\x00" * 8
    struct.pack_into(">HHIQQQIHHHHHH", buf, 16,
                     2,          # e_type = ET_EXEC
                     21,         # e_machine = EM_PPC64
                     1,          # e_version
                     0x00010100, # e_entry
                     0x40,       # e_phoff
                     0,          # e_shoff
                     0,          # e_flags
                     64,         # e_ehsize
                     56,         # e_phentsize
                     2,          # e_phnum
                     64,         # e_shentsize
                     0,          # e_shnum
                     0)          # e_shstrndx

    # PT_LOAD 0: RX (covers .text + .rodata for simplicity: PF_R|PF_X = 5)
    struct.pack_into(">IIQQQQQQ", buf, 0x40,
                     1, 0x5, 0x100, 0x00010100, 0x00010100, 0x200, 0x200, 0x1000)
    # PT_LOAD 1: RW (covers .opd + .bss: PF_R|PF_W = 6)
    struct.pack_into(">IIQQQQQQ", buf, 0x40 + 56,
                     1, 0x6, 0x1000, 0x00020000, 0x00020000, 0x30, 0x100, 0x1000)

    # .text bytes
    buf[0x100:0x110] = b"\x4e\x80\x00\x20" * 4

    # .rodata bytes (offset 0x200 = VA 0x00010200)
    msg = b"Hello, LBPK!\x00"
    buf[0x200 : 0x200 + len(msg)] = msg
    struct.pack_into(">f", buf, 0x220, 1.5)
    struct.pack_into(">d", buf, 0x228, 3.141592653589793)
    struct.pack_into(">I", buf, 0x230, 0x0000002A)
    struct.pack_into(">II", buf, 0x240, 0x00020000, 0x00020018)

    # .opd entries (offset 0x1000 = VA 0x00020000)
    struct.pack_into(">QQ", buf, 0x1000, 0x00010100, 0)
    struct.pack_into(">QQ", buf, 0x1018, 0x00010108, 0)

    return bytes(buf)


class TestResolveElfGlobals(unittest.TestCase):
    def test_graceful_fallback_without_elf(self) -> None:
        self.assertEqual(resolve_elf_globals(["010d4c90", "DAT_010d5fb8"], None), {})
        self.assertEqual(resolve_elf_globals(["010d4c90"], "/nonexistent/path/EBOOT.elf"), {})

    def test_json_analysis_resolution(self) -> None:
        payload = {
            "DAT_01000000": {"type": "const char[]", "value": 'Say "Hi"\n', "is_const": True},
            "0x01000010": {"type": "float", "value": 2.5, "is_const": True},
            "01000018": {"type": "double", "value": 0.125, "is_const": True},
            "DAT_01000020": {"type": "std::uint64_t", "value": 0x1122334455667788, "is_const": False},
            "DAT_01000030": {"type": "vtable", "elements": [0x01300000, 0x01300010], "is_const": True},
            "DAT_01000040": {"bytes_hex": "40400000", "section": ".rodata"},  # 3.0f
        }
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "rodata.json"
            jpath.write_text(json.dumps(payload), encoding="utf-8")
            res = resolve_elf_globals(
                ["01000000", "DAT_01000010", "0x01000018", "01000020", "01000030", "01000040"],
                str(jpath),
            )
        self.assertEqual(res["DAT_01000000"]["type"], "const char[]")
        self.assertEqual(res["DAT_01000010"]["type"], "float")
        self.assertEqual(res["DAT_01000018"]["type"], "double")
        self.assertEqual(res["DAT_01000020"]["type"], "std::uint64_t")
        self.assertEqual(res["DAT_01000030"]["type"], "vtable")
        self.assertEqual(res["DAT_01000040"]["type"], "float")
        self.assertAlmostEqual(res["DAT_01000040"]["value"], 3.0, places=5)

    def test_synthetic_elf64_be_classification(self) -> None:
        elf_bytes = _build_synthetic_elf64_be()
        with tempfile.TemporaryDirectory() as tmp:
            epath = Path(tmp) / "synth.elf"
            epath.write_bytes(elf_bytes)
            res = resolve_elf_globals(
                ["00010200", "00010220", "00010228", "00010230", "00010240", "00020040"],
                str(epath),
            )
        self.assertEqual(res["DAT_00010200"]["type"], "const char[]")
        self.assertEqual(res["DAT_00010200"]["value"], "Hello, LBPK!")
        self.assertEqual(res["DAT_00010220"]["type"], "float")
        self.assertAlmostEqual(res["DAT_00010220"]["value"], 1.5, places=5)
        self.assertEqual(res["DAT_00010228"]["type"], "double")
        self.assertAlmostEqual(res["DAT_00010228"]["value"], 3.141592653589793, places=12)
        self.assertEqual(res["DAT_00010230"]["type"], "std::uint32_t")
        self.assertEqual(res["DAT_00010230"]["value"], 0x2A)
        self.assertEqual(res["DAT_00010240"]["type"], "vtable")
        self.assertEqual(res["DAT_00010240"]["elements"], [0x00020000, 0x00020018])
        self.assertEqual(res["DAT_00020040"]["type"], "std::uint32_t")
        self.assertEqual(res["DAT_00020040"]["value"], 0)
        self.assertFalse(res["DAT_00020040"]["is_const"])

    def test_real_eboot_elf_if_present(self) -> None:
        eboot = Path("game/USRDIR/EBOOT.elf")
        if not eboot.is_file():
            self.skipTest("game/USRDIR/EBOOT.elf not present")
        res = resolve_elf_globals(["010d4c90", "010d5fb8", "01210228"], str(eboot))
        self.assertEqual(res["DAT_010d4c90"]["type"], "const char[]")
        self.assertEqual(res["DAT_010d4c90"]["value"], "Q\\E")
        self.assertEqual(res["DAT_010d5fb8"]["type"], "const char[]")
        self.assertEqual(res["DAT_010d5fb8"]["value"], ".")
        self.assertEqual(res["DAT_01210228"]["type"], "vtable")
        self.assertEqual(res["DAT_01210228"]["elements"][:2], [0x0130EAB8, 0x0130EAE0])


class TestFormatTypedGlobalDecl(unittest.TestCase):
    def test_format_all_types_and_cpp20_compile(self) -> None:
        decls = [
            format_typed_global_decl("DAT_01000000", {"type": "const char[]", "value": 'a"b\\c\n', "is_const": True}),
            format_typed_global_decl("DAT_01000010", {"type": "float", "value": 1.0, "is_const": True}),
            format_typed_global_decl("DAT_01000018", {"type": "double", "value": 2.0, "is_const": True}),
            format_typed_global_decl("DAT_01000020", {"type": "std::uint32_t", "value": 0x1234, "is_const": False}),
            format_typed_global_decl("DAT_01000028", {"type": "std::uint64_t", "value": 0xDEADBEEFCAFEBABE, "is_const": True}),
            format_typed_global_decl("DAT_01000030", {"type": "vtable", "elements": [0x1111, 0x2222], "is_const": True}),
        ]
        self.assertEqual(decls[0], r'inline constexpr char DAT_01000000[] = "a\"b\\c\n";')
        self.assertEqual(decls[1], "inline constexpr float DAT_01000010 = 1.0f;")
        self.assertEqual(decls[2], "inline constexpr double DAT_01000018 = 2.0;")
        self.assertEqual(decls[3], "inline std::uint32_t DAT_01000020 = 0x00001234U;")
        self.assertEqual(decls[4], "inline constexpr std::uint64_t DAT_01000028 = 0xdeadbeefcafebabeULL;")
        self.assertEqual(decls[5], "inline constexpr std::uint32_t DAT_01000030[] = { 0x00001111U, 0x00002222U };")

        gpp = shutil.which("g++")
        if gpp:
            cpp_src = "#include <cstdint>\n" + "\n".join(decls) + "\n"
            proc = subprocess.run(
                [gpp, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-x", "c++", "-fsyntax-only", "-"],
                input=cpp_src,
                text=True,
                capture_output=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)


class TestUnifySharedObjWithRtti(unittest.TestCase):
    def setUp(self) -> None:
        self.rtti_classes = {
            "hkLocalFrameGroup": {
                "name": "hkLocalFrameGroup",
                "qual_name": "lbpk::hkLocalFrameGroup",
                "shared_objs": ["SharedObj_177"],
                "vtable_va": "0x01210228",
                "slots": [
                    {"slot_index": 0, "offset": "0x0"},
                    {"slot_index": 2, "offset": "0x8", "name": "getType"},
                    {"slot_index": 4, "offset": "0x10"},
                ],
            }
        }

    def test_shared_obj_and_vtable_call_rewriting(self) -> None:
        body = (
            "void fn(lbpk::structs::SharedObj_177 *obj, int a1) {\n"
            "    (*(*(obj) + 0x10))(obj, a1, 5);\n"
            "    (**(code **)(*obj + 0x8))(obj);\n"
            "    (*(*(obj)))(obj);\n"
            "}\n"
        )
        out = unify_shared_obj_with_rtti(body, self.rtti_classes)
        self.assertIn("void fn(lbpk::hkLocalFrameGroup *obj, int a1)", out)
        self.assertIn("obj->vfunc_10(a1, 5);", out)
        self.assertIn("obj->getType();", out)
        self.assertIn("obj->vfunc_0();", out)

    def test_vtable_va_inference_and_standalone_deref(self) -> None:
        body = (
            "void ctor(void *self) {\n"
            "    *self = &DAT_01210228;\n"
            "    auto fn_ptr = *(*(self) + 0x10);\n"
            "}\n"
        )
        out = unify_shared_obj_with_rtti(body, self.rtti_classes)
        self.assertIn("auto fn_ptr = self->vfunc_10;", out)

    def test_unmatched_obj_and_slot_preserved(self) -> None:
        body = (
            "void fn(SharedObj_999 *other, lbpk::structs::SharedObj_177 *obj) {\n"
            "    (*(*(other) + 0x10))(other);\n"
            "    (*(*(obj) + 0x99))(obj);\n"
            "}\n"
        )
        out = unify_shared_obj_with_rtti(body, self.rtti_classes)
        self.assertIn("SharedObj_999 *other", out)
        self.assertIn("(*(*(other) + 0x10))(other);", out)
        self.assertIn("(*(*(obj) + 0x99))(obj);", out)

    def test_apply_pass_idempotent_and_deterministic(self) -> None:
        body = "void f(SharedObj_177 *p) { (*(*(p) + 0x10))(p, 1); }\n"
        self.assertEqual(apply_pass(body, None), body)
        once = apply_pass(body, self.rtti_classes)
        twice = apply_pass(once, self.rtti_classes)
        self.assertEqual(once, twice)
        self.assertIn("p->vfunc_10(1);", once)


if __name__ == "__main__":
    unittest.main()
