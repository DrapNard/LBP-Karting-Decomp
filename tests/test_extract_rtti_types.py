import struct
import unittest
from tools.extract_rtti_types import demangle_itanium_type_name, extract_rtti_and_vtables


class ExtractRttiTypesTests(unittest.TestCase):
    def test_demangle_itanium_type_name(self) -> None:
        self.assertEqual(demangle_itanium_type_name("12hkBaseObject"), "hkBaseObject")
        self.assertEqual(
            demangle_itanium_type_name("N24hkContainerTempAllocator9AllocatorE"),
            "hkContainerTempAllocator::Allocator",
        )
        self.assertIsNone(demangle_itanium_type_name("999WrongLen"))
        self.assertIsNone(demangle_itanium_type_name("not_rtti"))

    def test_extract_rtti_and_vtables_synthetic(self) -> None:
        # Build a minimal synthetic memory image at VA 0x10000:
        # 0x10000: .text (2 functions at 0x10000, 0x10020)
        # 0x10100: Base RTTI name "10BaseObject\0"
        # 0x10120: Derived RTTI name "13DerivedObject\0"
        # 0x10200: Base type_info [0, 0x10100]
        # 0x10210: Derived type_info [0, 0x10120, 0x10200]
        # 0x10300: Derived vtable [-0, 0x10210, 0x10000, 0x10020]
        buf = bytearray(0x400)
        buf[0x100:0x100 + 11] = b"10BaseObject\x00"
        buf[0x120:0x120 + 14] = b"13DerivedObject\x00"
        struct.pack_into(">II", buf, 0x200, 0, 0x10100)
        struct.pack_into(">III", buf, 0x210, 0, 0x10120, 0x10200)
        struct.pack_into(">iIII", buf, 0x300, 0, 0x10210, 0x10000, 0x10020)

        elf_info = {
            "va_to_off": lambda va: va - 0x10000 if 0x10000 <= va < 0x10400 else None,
            "rodata_ranges": [(0x10100, 0x100, 0x200)],
            "text_ranges": [(0x10000, 0x0, 0x100)],
            "loads": [(0x10000, 0x0, 0x400)],
        }
        res = extract_rtti_and_vtables(bytes(buf), elf_info, known_func_addrs={0x10000, 0x10020})
        s = res["summary"]
        self.assertEqual(s["type_info_count"], 2)
        self.assertEqual(s["inheritance_edges"], 1)
        self.assertEqual(s["vtable_count"], 1)
        self.assertEqual(s["unique_virtual_functions"], 2)
        self.assertEqual(res["vtables"][0]["class_name"], "DerivedObject")
        self.assertEqual(res["vtables"][0]["base_name"], "BaseObject")

    def test_recover_class_fields_from_this_accesses(self) -> None:
        # 0x10000: mr r31, r3 (0x7c7f1b78); lwz r4, 0x10(r31) (0x809f0010); stfs f1, 0x18(r3) (0xd0230018); blr (0x4e800020)
        buf = bytearray(0x400)
        struct.pack_into(">IIII", buf, 0x0, 0x7C7F1B78, 0x809F0010, 0xD0230018, 0x4E800020)
        buf[0x100:0x100 + 11] = b"10BaseObject\x00"
        struct.pack_into(">II", buf, 0x200, 0, 0x10100)
        struct.pack_into(">iII", buf, 0x300, 0, 0x10200, 0x10000)
        elf_info = {
            "va_to_off": lambda va: va - 0x10000 if 0x10000 <= va < 0x10400 else None,
            "rodata_ranges": [(0x10100, 0x100, 0x200)],
            "text_ranges": [(0x10000, 0x0, 0x100)],
            "loads": [(0x10000, 0x0, 0x400)],
        }
        res = extract_rtti_and_vtables(bytes(buf), elf_info, known_func_addrs={0x10000})
        cls = res["classes"][0]
        fields = {f["offset"]: f["type"] for f in cls["fields"]}
        self.assertEqual(fields.get("0x10"), "u32")
        self.assertEqual(fields.get("0x18"), "f32")
        self.assertGreaterEqual(cls["estimated_size"], 0x1C)


if __name__ == "__main__":
    unittest.main()
