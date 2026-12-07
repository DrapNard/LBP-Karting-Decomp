from pathlib import Path
import struct
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--start", default="0x00B76E00")
parser.add_argument("--end", default="0x00B7B100")
args = parser.parse_args()

start = int(args.start, 0)
end = int(args.end, 0)

data = Path("game/USRDIR/EBOOT.elf").read_bytes()
assert data[:6] == b"\x7fELF\x02\x02"

phoff = struct.unpack_from(">Q", data, 32)[0]
phsize, phnum = struct.unpack_from(">HH", data, 54)

segments = []

for i in range(phnum):
    t, flags, off, va, _, size, _, _ = struct.unpack_from(
        ">IIQQQQQQ", data, phoff + i * phsize
    )

    if t == 1:
        segments.append((off, va, size, flags))

def executable(addr):
    return any(
        va <= addr < va + size and flags & 1
        for off, va, size, flags in segments
    )

def read_guest(addr, size):
    for off, va, length, flags in segments:
        if va <= addr and addr + size <= va + length:
            pos = off + addr - va
            return data[pos:pos + size]
    raise ValueError(f"Unmapped address: {addr:08X}")

# OPD region identified previously by ppu_loader.
opd_base = 0x012E64F8
opd_size = 0x33498

entry = struct.unpack_from(">Q", data, 24)[0]

assert opd_base <= entry < opd_base + opd_size

assert struct.unpack(
    ">II", read_guest(entry, 8)
) == (0x00AC7AEC, 0x01321990), "Unexpected EBOOT version"

opd = {}

for offset in range(0, opd_size, 8):
    addr = opd_base + offset
    code, toc = struct.unpack(">II", read_guest(addr, 8))

    if executable(code) and code % 4 == 0:
        opd[addr] = (code, toc)

print("========== OPD REGISTRY ==========")
print("Valid descriptors:", len(opd))

print("\n========== TARGET DESCRIPTORS ==========")

for addr, (code, toc) in opd.items():
    if start <= code < end:
        print(
            f"OPD={addr:08X} "
            f"function={code:08X} TOC={toc:08X}"
        )

candidates = set()
tables = 0

def inspect_run(run):
    global tables

    if len(run) < 3:
        return

    hits = [
        i for i, (_, _, code) in enumerate(run)
        if start <= code < end
    ]

    if not hits:
        return

    tables += 1
    print(f"\n========== VTABLE CANDIDATE {tables} ==========")
    print(f"Pointer run: 0x{run[0][0]:08X}")
    print("Consecutive descriptors:", len(run))

    indices = set()

    for i in hits:
        indices.update(
            range(max(0, i-12), min(len(run), i+13))
        )

    for i in sorted(indices):
        addr, descriptor, code = run[i]
        mark = "*" if start <= code < end else " "

        print(
            f"{mark} slot={i:3} "
            f"ea={addr:08X} "
            f"opd={descriptor:08X} "
            f"func_{code:08X}"
        )

        candidates.add(code)

for off, va, size, flags in segments:
    run = []
    blob = memoryview(data)[off:off + size - size % 4]

    for i, (value,) in enumerate(
        struct.iter_unpack(">I", blob)
    ):
        ea = va + i * 4

        if value in opd and not (
            opd_base <= ea < opd_base + opd_size
        ):
            run.append((ea, value, opd[value][0]))
        else:
            inspect_run(run)
            run = []

    inspect_run(run)

print("\n========== CANDIDATE FUNCTIONS ==========")

for addr in sorted(candidates):
    print(f"func_{addr:08X}")

print("\n========== SUMMARY ==========")
print("Candidate tables:", tables)
print("Candidate functions:", len(candidates))
