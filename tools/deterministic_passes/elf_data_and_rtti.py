"""Deterministic pass for ELF global data typing and RTTI/SharedObj unification.

Provides:
- resolve_elf_globals(dat_addrs, elf_path=None) -> dict[str, dict]
- format_typed_global_decl(name, info) -> str
- unify_shared_obj_with_rtti(body, rtti_classes) -> str
- apply_pass(body, rtti_classes=None) -> str
"""

from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path
from typing import Any

_DAT_RE = re.compile(r"^(?:DAT_|0x)?([0-9a-fA-F]{1,8})$")
_SHARED_OBJ_TYPE_RE = re.compile(r"\b(?:lbpk::structs::)?(SharedObj_[0-9]+)\b")

# ELF constants
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2
_PT_LOAD = 1
_PF_X = 0x1
_PF_W = 0x2
_SHT_NOBITS = 8
_SHF_WRITE = 0x1
_SHF_EXECINSTR = 0x4


def _normalize_dat_key(addr_or_name: str) -> tuple[str, int] | None:
    m = _DAT_RE.match(addr_or_name.strip())
    if not m:
        return None
    addr = int(m.group(1), 16)
    return f"DAT_{addr:08x}", addr


class _ElfImage:
    """Minimal deterministic ELF32/ELF64 reader supporting LE and BE."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 52 or data[:4] != _ELF_MAGIC:
            raise ValueError("Not a valid ELF binary")
        self.data = data
        self.ei_class = data[4]
        self.ei_data = data[5]
        if self.ei_class not in (_ELFCLASS32, _ELFCLASS64):
            raise ValueError(f"Unsupported ELF class: {self.ei_class}")
        if self.ei_data not in (_ELFDATA2LSB, _ELFDATA2MSB):
            raise ValueError(f"Unsupported ELF endianness: {self.ei_data}")
        self.endian = "<" if self.ei_data == _ELFDATA2LSB else ">"
        self.ptr_size = 4 if self.ei_class == _ELFCLASS32 else 8

        self.segments: list[tuple[int, int, int, int, int]] = []
        self.sections: list[tuple[str, int, int, int, int, int]] = []
        self._parse_headers()

    def _parse_headers(self) -> None:
        e = self.endian
        if self.ei_class == _ELFCLASS32:
            e_phoff, e_shoff = struct.unpack_from(f"{e}II", self.data, 0x1C)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{e}HHHHH", self.data, 0x2A
            )
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 32 > len(self.data):
                    break
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _ = (
                    struct.unpack_from(f"{e}IIIIIIII", self.data, off)
                )
                if p_type == _PT_LOAD:
                    self.segments.append((p_vaddr, p_filesz, p_memsz, p_offset, p_flags))
            self._parse_sections_32(e_shoff, e_shentsize, e_shnum, e_shstrndx)
        else:
            e_phoff, e_shoff = struct.unpack_from(f"{e}QQ", self.data, 0x20)
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                f"{e}HHHHH", self.data, 0x36
            )
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 56 > len(self.data):
                    break
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _ = (
                    struct.unpack_from(f"{e}IIQQQQQQ", self.data, off)
                )
                if p_type == _PT_LOAD:
                    self.segments.append((p_vaddr, p_filesz, p_memsz, p_offset, p_flags))
            self._parse_sections_64(e_shoff, e_shentsize, e_shnum, e_shstrndx)

    def _parse_sections_32(
        self, e_shoff: int, e_shentsize: int, e_shnum: int, e_shstrndx: int
    ) -> None:
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40:
            return
        e = self.endian
        shstr = b""
        if e_shstrndx < e_shnum:
            stroff = e_shoff + e_shstrndx * e_shentsize
            if stroff + 40 <= len(self.data):
                _, _, _, _, s_off, s_sz = struct.unpack_from(f"{e}IIIIII", self.data, stroff)
                shstr = self.data[s_off : s_off + s_sz]
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 40 > len(self.data):
                break
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                f"{e}IIIIII", self.data, off
            )
            name = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", "replace") if shstr else ""
            self.sections.append((name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

    def _parse_sections_64(
        self, e_shoff: int, e_shentsize: int, e_shnum: int, e_shstrndx: int
    ) -> None:
        if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
            return
        e = self.endian
        shstr = b""
        if e_shstrndx < e_shnum:
            stroff = e_shoff + e_shstrndx * e_shentsize
            if stroff + 64 <= len(self.data):
                _, _, _, _, s_off, s_sz = struct.unpack_from(f"{e}IIQQQQ", self.data, stroff)
                shstr = self.data[s_off : s_off + s_sz]
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(self.data):
                break
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                f"{e}IIQQQQ", self.data, off
            )
            name = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", "replace") if shstr else ""
            self.sections.append((name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))

    def va_to_file_offset(self, va: int) -> tuple[int | None, bool, str]:
        """Map virtual address to (file_offset_or_None_if_bss, is_const, section_label)."""
        for name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in self.sections:
            if sh_addr and sh_addr <= va < sh_addr + sh_size:
                is_const = (sh_flags & _SHF_WRITE) == 0
                label = name or (".bss" if sh_type == _SHT_NOBITS else (".rodata" if is_const else ".data"))
                if sh_type == _SHT_NOBITS:
                    return None, False, label
                return sh_offset + (va - sh_addr), is_const, label

        for p_vaddr, p_filesz, p_memsz, p_offset, p_flags in self.segments:
            if p_vaddr <= va < p_vaddr + p_memsz:
                rel = va - p_vaddr
                is_const = (p_flags & _PF_W) == 0
                if rel >= p_filesz:
                    return None, False, ".bss"
                return p_offset + rel, is_const, ".rodata" if is_const else ".data"
        return None, False, ""

    def read_bytes(self, va: int, size: int) -> tuple[bytes | None, bool, str]:
        off, is_const, label = self.va_to_file_offset(va)
        if label == "":
            return None, False, ""
        if off is None:
            return b"", False, label
        return self.data[off : off + size], is_const, label

    def is_executable_va(self, va: int) -> bool:
        for _name, sh_type, sh_flags, sh_addr, _sh_off, sh_size in self.sections:
            if sh_type != _SHT_NOBITS and sh_addr and (sh_flags & _SHF_EXECINSTR):
                if sh_addr <= va < sh_addr + sh_size:
                    return True
        for p_vaddr, p_filesz, _p_memsz, _p_off, p_flags in self.segments:
            if (p_flags & _PF_X) and p_vaddr <= va < p_vaddr + p_filesz:
                return True
        return False

    def is_code_or_opd_ptr(self, ptr_va: int) -> bool:
        if ptr_va == 0:
            return False
        if self.is_executable_va(ptr_va):
            return True
        # PS3 OPD descriptor: 32-bit (func_va, toc) or 64-bit (func_va, toc)
        if ptr_va % 4 == 0:
            raw, _, label = self.read_bytes(ptr_va, 8)
            if raw and len(raw) == 8 and label != ".bss":
                target32 = struct.unpack_from(f"{self.endian}I", raw, 0)[0]
                if self.is_executable_va(target32):
                    return True
                if self.ei_class == _ELFCLASS64:
                    target64 = struct.unpack_from(f"{self.endian}Q", raw, 0)[0]
                    if self.is_executable_va(target64):
                        return True
        return False


def _extract_cstring(raw: bytes, is_ro: bool) -> str | None:
    """Return decoded ASCII C-string if raw starts with a valid null-terminated string."""
    nul = raw.find(b"\x00")
    if nul <= 0:
        return None
    sbytes = raw[:nul]
    for b in sbytes:
        if not (0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)):
            return None
    # Guard against short 1-2 byte sequences that are actually IEEE-754 floats (e.g. 10.0f = 0x41200000)
    if len(sbytes) <= 2:
        if not is_ro:
            return None
        if sbytes[0] >= 0x3F:
            return None
    return sbytes.decode("ascii")


def _looks_like_vtable(
    elf: _ElfImage | None,
    raw: bytes,
    va: int,
    endian: str,
) -> list[int] | None:
    if elf is None or (va % 4) != 0 or len(raw) < 8:
        return None
    # Avoid misclassifying ASCII strings as pointers
    if _extract_cstring(raw, True) is not None:
        return None

    ptrs: list[int] = []
    valid_count = 0
    for i in range(0, min(len(raw), 64) - 3, 4):
        w = struct.unpack_from(f"{endian}I", raw, i)[0]
        if w == 0:
            if valid_count >= 2:
                break
            ptrs.append(0)
            continue
        if elf.is_code_or_opd_ptr(w):
            ptrs.append(w)
            valid_count += 1
        else:
            break
    if valid_count >= 2:
        return ptrs
    return None


def _classify_bytes(
    raw: bytes,
    va: int,
    is_const: bool,
    section: str,
    endian: str = ">",
    elf: _ElfImage | None = None,
) -> dict[str, Any]:
    base = {
        "address": f"0x{va:08x}",
        "section": section,
        "is_const": is_const,
    }
    if not raw:
        return {**base, "type": "std::uint32_t", "value": 0}

    vt_ptrs = _looks_like_vtable(elf, raw, va, endian)
    if vt_ptrs is not None:
        return {**base, "type": "vtable", "elements": vt_ptrs}

    cstr = _extract_cstring(raw, is_const)
    if cstr is not None:
        return {**base, "type": "const char[]", "value": cstr, "is_const": True}

    if len(raw) >= 8 and (va % 8) == 0:
        hi32, lo32 = struct.unpack_from(f"{endian}II", raw, 0)
        dval = struct.unpack_from(f"{endian}d", raw, 0)[0]
        if lo32 != 0 and math.isfinite(dval) and 1e-12 <= abs(dval) <= 1e12:
            return {**base, "type": "double", "value": dval}
        if lo32 == 0 and hi32 >= 0x3FD00000 and hi32 <= 0x43F00000:
            # Distinguish clean 64-bit doubles (e.g. 1.0 = 0x3ff0000000000000) from 32-bit floats
            if (hi32 >> 20) >= 0x3FD and (hi32 & 0x000FFFFF) == 0 and (hi32 >> 20) >= 0x3FF:
                if math.isfinite(dval) and 1e-12 <= abs(dval) <= 1e12:
                    return {**base, "type": "double", "value": dval}

    if len(raw) >= 4 and (va % 4) == 0:
        u32 = struct.unpack_from(f"{endian}I", raw, 0)[0]
        fval = struct.unpack_from(f"{endian}f", raw, 0)[0]
        if u32 != 0 and math.isfinite(fval) and 1e-7 <= abs(fval) <= 1e7:
            return {**base, "type": "float", "value": fval}
        return {**base, "type": "std::uint32_t", "value": u32}

    if len(raw) >= 8:
        u64 = struct.unpack_from(f"{endian}Q", raw, 0)[0]
        return {**base, "type": "std::uint64_t", "value": u64}

    val = int.from_bytes(raw[:4].ljust(4, b"\x00"), "big" if endian == ">" else "little")
    return {**base, "type": "std::uint32_t", "value": val}


def _normalize_json_entry(entry: dict[str, Any], va: int) -> dict[str, Any]:
    if "bytes_hex" in entry and "type" not in entry:
        raw = bytes.fromhex(entry["bytes_hex"])
        endian = entry.get("endian", ">")
        return _classify_bytes(
            raw,
            va,
            bool(entry.get("is_const", entry.get("section") == ".rodata")),
            str(entry.get("section", ".rodata")),
            endian=endian,
        )
    out = dict(entry)
    out.setdefault("address", f"0x{va:08x}")
    out.setdefault("section", ".rodata" if out.get("is_const") else ".data")
    out.setdefault("is_const", out["section"] == ".rodata" or out.get("type") == "const char[]")
    out.setdefault("type", "std::uint32_t")
    if out["type"] == "vtable":
        out.setdefault("elements", [])
    else:
        out.setdefault("value", 0)
    return out


def _load_json_globals(path: Path, normalized_reqs: dict[str, int]) -> dict[str, dict]:
    raw_obj = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw_obj, dict) and ("globals" in raw_obj or "symbols" in raw_obj):
        source = raw_obj.get("globals") or raw_obj.get("symbols") or {}
    else:
        source = raw_obj

    by_addr: dict[int, dict[str, Any]] = {}
    if isinstance(source, dict):
        for k, v in source.items():
            norm = _normalize_dat_key(str(k))
            if norm and isinstance(v, dict):
                by_addr[norm[1]] = v
    elif isinstance(source, list):
        for item in source:
            if not isinstance(item, dict):
                continue
            k = item.get("name") or item.get("address") or item.get("va")
            if k:
                norm = _normalize_dat_key(str(k))
                if norm:
                    by_addr[norm[1]] = item

    result: dict[str, dict] = {}
    for dat_key, va in sorted(normalized_reqs.items()):
        if va in by_addr:
            result[dat_key] = _normalize_json_entry(by_addr[va], va)
    return result


def resolve_elf_globals(dat_addrs: list[str], elf_path: str | None = None) -> dict[str, dict]:
    """Resolve DAT_<addr> globals from an ELF binary or analysis JSON.

    Gracefully returns an empty dict if `elf_path` is None or does not exist.
    """
    normalized_reqs: dict[str, int] = {}
    for item in dat_addrs:
        norm = _normalize_dat_key(item)
        if norm:
            normalized_reqs[norm[0]] = norm[1]

    if not normalized_reqs or not elf_path:
        return {}

    path = Path(elf_path)
    if not path.is_file():
        return {}

    if path.suffix.lower() == ".json":
        return _load_json_globals(path, normalized_reqs)

    data = path.read_bytes()
    if data.lstrip().startswith((b"{", b"[")):
        return _load_json_globals(path, normalized_reqs)

    elf = _ElfImage(data)
    result: dict[str, dict] = {}
    for dat_key, va in sorted(normalized_reqs.items()):
        raw, is_const, section = elf.read_bytes(va, 128)
        if raw is None:
            continue
        result[dat_key] = _classify_bytes(
            raw,
            va,
            is_const=is_const,
            section=section,
            endian=elf.endian,
            elf=elf,
        )
    return result


def _escape_cpp_string(s: str) -> str:
    parts: list[str] = []
    for ch in s:
        if ch == "\\":
            parts.append("\\\\")
        elif ch == '"':
            parts.append('\\"')
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\r":
            parts.append("\\r")
        elif ch == "\t":
            parts.append("\\t")
        else:
            parts.append(ch)
    return "".join(parts)


def _format_float_literal(val: float, is_float32: bool) -> str:
    if not math.isfinite(val):
        return "0.0f" if is_float32 else "0.0"
    text = f"{val:.9g}" if is_float32 else f"{val:.17g}"
    if "." not in text and "e" not in text and "E" not in text:
        text += ".0"
    return f"{text}f" if is_float32 else text


def format_typed_global_decl(name: str, info: dict) -> str:
    """Format a classified DAT_* global into a C++20 zero-warning declaration."""
    gtype = info.get("type", "std::uint32_t")
    is_const = bool(info.get("is_const", False))
    qual = "inline constexpr" if is_const else "inline"

    if gtype in ("const char[]", "char[]"):
        escaped = _escape_cpp_string(str(info.get("value", "")))
        return f'inline constexpr char {name}[] = "{escaped}";'

    if gtype == "float":
        lit = _format_float_literal(float(info.get("value", 0.0)), is_float32=True)
        return f"{qual} float {name} = {lit};"

    if gtype == "double":
        lit = _format_float_literal(float(info.get("value", 0.0)), is_float32=False)
        return f"{qual} double {name} = {lit};"

    if gtype == "std::uint64_t":
        val = int(info.get("value", 0)) & 0xFFFFFFFFFFFFFFFF
        return f"{qual} std::uint64_t {name} = 0x{val:016x}ULL;"

    if gtype == "vtable":
        elems = [int(x) & 0xFFFFFFFF for x in info.get("elements", [])]
        if not elems:
            elems = [0]
        joined = ", ".join(f"0x{x:08x}U" for x in elems)
        return f"{qual} std::uint32_t {name}[] = {{ {joined} }};"

    val = int(info.get("value", 0)) & 0xFFFFFFFF
    return f"{qual} std::uint32_t {name} = 0x{val:08x}U;"


def _build_rtti_index(
    rtti_classes: dict[str, dict],
) -> tuple[dict[str, str], dict[str, str], dict[str, dict[int, str]], dict[str, str]]:
    shared_obj_to_cls: dict[str, str] = {}
    vtable_va_to_cls: dict[str, str] = {}
    cls_slots: dict[str, dict[int, str]] = {}
    cls_qual: dict[str, str] = {}

    for key, info in rtti_classes.items():
        if not isinstance(info, dict):
            continue
        if key.startswith("SharedObj_"):
            target = str(info.get("rtti_class") or info.get("name") or key)
            shared_obj_to_cls[key] = target
            cls_name = target
        else:
            cls_name = str(info.get("name") or key)

        qual = str(info.get("qual_name") or cls_name)
        cls_qual[cls_name] = qual

        if "shared_obj" in info and info["shared_obj"]:
            shared_obj_to_cls[str(info["shared_obj"])] = cls_name
        for sobj in info.get("shared_objs", []):
            shared_obj_to_cls[str(sobj)] = cls_name

        vtable_vas: list[str] = []
        if info.get("vtable_va"):
            vtable_vas.append(str(info["vtable_va"]))
        for vt in info.get("vtables", []):
            if isinstance(vt, str):
                vtable_vas.append(vt)
            elif isinstance(vt, dict) and vt.get("vtable_va"):
                vtable_vas.append(str(vt["vtable_va"]))
        for vt_va in vtable_vas:
            norm = _normalize_dat_key(vt_va)
            if norm:
                vtable_va_to_cls[f"{norm[1]:08x}"] = cls_name

        slots_map = cls_slots.setdefault(cls_name, {})
        raw_slots = info.get("slots") or info.get("vtable_slots") or []
        if isinstance(raw_slots, dict):
            for off_k, mname in raw_slots.items():
                off_int = int(off_k, 16) if isinstance(off_k, str) and off_k.startswith("0x") else int(off_k)
                slots_map[off_int] = str(mname)
        elif isinstance(raw_slots, list):
            for idx, sl in enumerate(raw_slots):
                if isinstance(sl, dict):
                    if "offset" in sl:
                        off_raw = sl["offset"]
                        off_int = (
                            int(off_raw, 16)
                            if isinstance(off_raw, str) and off_raw.startswith("0x")
                            else int(off_raw)
                        )
                    else:
                        off_int = int(sl.get("slot_index", idx)) * 4
                    mname = str(sl.get("name") or f"vfunc_{off_int:x}")
                    slots_map[off_int] = mname

    return shared_obj_to_cls, vtable_va_to_cls, cls_slots, cls_qual


def _infer_var_classes(
    body: str,
    shared_obj_to_cls: dict[str, str],
    vtable_va_to_cls: dict[str, str],
    cls_qual: dict[str, str],
) -> dict[str, str]:
    var_to_cls: dict[str, str] = {}
    qual_to_cls = {q: c for c, q in cls_qual.items()}

    # 1. Explicit SharedObj_NNN *var declarations
    for m in re.finditer(
        r"\b(?:lbpk::structs::)?(SharedObj_[0-9]+)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\b",
        body,
    ):
        sobj, var = m.group(1), m.group(2)
        if sobj in shared_obj_to_cls:
            var_to_cls[var] = shared_obj_to_cls[sobj]

    # 2. Explicit RTTI ClassName *var declarations
    for m in re.finditer(
        r"\b([A-Za-z_][A-Za-z0-9_:]*)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\b",
        body,
    ):
        tname, var = m.group(1), m.group(2)
        if tname in cls_qual:
            var_to_cls[var] = tname
        elif tname in qual_to_cls:
            var_to_cls[var] = qual_to_cls[tname]

    # 3. Vtable pointer initialization: *var = &DAT_xxxxxxxx; or *(...)var = 0xxxxxxxxx;
    for m in re.finditer(
        r"\*\s*(?:\([^)]+\)\s*)?\(?([A-Za-z_][A-Za-z0-9_]*)\)?\s*=\s*(?:&\s*DAT_|0x)([0-9a-fA-F]{6,8})\b",
        body,
    ):
        var, hex_va = m.group(1), m.group(2).lower().zfill(8)
        if hex_va in vtable_va_to_cls:
            var_to_cls[var] = vtable_va_to_cls[hex_va]

    return var_to_cls


def _strip_leading_this_arg(args_str: str, obj_var: str) -> str:
    stripped = args_str.strip()
    if not stripped:
        return ""
    if stripped == obj_var:
        return ""
    m = re.match(rf"^{re.escape(obj_var)}\s*,\s*(.*)$", stripped, flags=re.DOTALL)
    if m:
        return m.group(1).strip()
    return stripped


def unify_shared_obj_with_rtti(body: str, rtti_classes: dict[str, dict]) -> str:
    """Map SharedObj_* accesses and raw vtable dereferences to RTTI types & virtual calls."""
    if not body or not rtti_classes:
        return body

    shared_obj_to_cls, vtable_va_to_cls, cls_slots, cls_qual = _build_rtti_index(rtti_classes)
    var_to_cls = _infer_var_classes(body, shared_obj_to_cls, vtable_va_to_cls, cls_qual)

    out = body

    # Replace SharedObj_* type names with qualified RTTI class names
    def _replace_sobj(match: re.Match[str]) -> str:
        sobj = match.group(1)
        cls_name = shared_obj_to_cls.get(sobj)
        if cls_name is None:
            return match.group(0)
        return cls_qual.get(cls_name, cls_name)

    out = _SHARED_OBJ_TYPE_RE.sub(_replace_sobj, out)

    def _resolve_method(obj_var: str, offset: int) -> str | None:
        cls_name = var_to_cls.get(obj_var)
        if cls_name is None:
            return None
        slots = cls_slots.get(cls_name, {})
        if offset not in slots:
            return None
        return slots[offset]

    # Rewrite vtable call expressions:
    # e.g. (*(*(obj) + 0x10))(obj, a1) or (**(code **)(*obj + 0x10))(obj, a1)
    vcall_pattern = re.compile(
        r"\(\s*\*\s*(?:\*\s*)?(?:\(\s*code\s*\*\*\s*\)\s*)?"
        r"\(\s*\*\s*(?:\([^)]+\)\s*)?\(?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)?"
        r"(?:\s*\+\s*(0x[0-9a-fA-F]+|[0-9]+))?\s*\)\s*\)"
        r"\s*\(([^()]*)\)"
    )

    def _replace_vcall(match: re.Match[str]) -> str:
        obj_var = match.group(1)
        off_tok = match.group(2)
        args_str = match.group(3)
        offset = int(off_tok, 16) if (off_tok and off_tok.startswith("0x")) else (int(off_tok) if off_tok else 0)
        mname = _resolve_method(obj_var, offset)
        if mname is None:
            return match.group(0)
        cleaned_args = _strip_leading_this_arg(args_str, obj_var)
        return f"{obj_var}->{mname}({cleaned_args})"

    out = vcall_pattern.sub(_replace_vcall, out)

    # Rewrite standalone vtable dereferences: *(*(obj) + 0x10)
    vderef_pattern = re.compile(
        r"\*\s*\(\s*\*\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"
        r"(?:\s*\+\s*(0x[0-9a-fA-F]+|[0-9]+))?\s*\)"
    )

    def _replace_vderef(match: re.Match[str]) -> str:
        obj_var = match.group(1)
        off_tok = match.group(2)
        offset = int(off_tok, 16) if (off_tok and off_tok.startswith("0x")) else (int(off_tok) if off_tok else 0)
        mname = _resolve_method(obj_var, offset)
        if mname is None:
            return match.group(0)
        return f"{obj_var}->{mname}"

    out = vderef_pattern.sub(_replace_vderef, out)

    return out


def apply_pass(body: str, rtti_classes: dict | None = None) -> str:
    """Apply deterministic ELF data / RTTI unification pass to a C++ function body."""
    if not body:
        return body
    if rtti_classes:
        return unify_shared_obj_with_rtti(body, rtti_classes)
    return body
