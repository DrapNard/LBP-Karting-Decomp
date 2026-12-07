from pathlib import Path
import json
import re
import subprocess
import hashlib

log = Path("wwise-vtables.log").read_text()

tables = {
    "012E43D0": {
        "name": "wwise::VorbisMemorySource",
        "expected_slots": 18,
        "slots": []
    },
    "012E4420": {
        "name": "wwise::VorbisStreamSource",
        "expected_slots": 21,
        "slots": []
    }
}

current = None

for line in log.splitlines():
    m = re.search(r"Pointer run: 0x([0-9A-F]+)", line)

    if m:
        current = tables.get(m[1])
        continue

    if current is None:
        continue

    m = re.search(
        r"slot=\s*(\d+)\s+ea=([0-9A-F]+)"
        r"\s+opd=([0-9A-F]+)\s+func_([0-9A-F]+)",
        line
    )

    if m:
        slot, ea, opd, function = m.groups()

        current["slots"].append({
            "slot": int(slot),
            "offset": int(slot) * 4,
            "address": "0x" + ea,
            "opd": "0x" + opd,
            "function": "0x" + function
        })

symbols = {
    int(s["address"], 16): s
    for s in json.loads(
        Path("registry/ppu_symbols.json").read_text()
    )["symbols"]
}

targets = set()
registry = []

for address, table in tables.items():
    slots = table["slots"]

    assert len(slots) == table["expected_slots"]
    assert [s["slot"] for s in slots] == list(range(len(slots)))

    for s in slots:
        addr = int(s["function"], 16)

        assert int(s["address"], 16) == int(address, 16) + s["offset"]

        s["name"] = symbols.get(addr, {}).get("name")
        targets.add(s["function"][2:])

    registry.append({
        "address": "0x" + address,
        "name": table["name"],
        "confidence": "inferred",
        "abi_verified": False,
        "source": "wwise-vtables.log",
        "slots": slots
    })

Path("registry/wwise_vtables.json").write_text(
    json.dumps({
        "schema": 1,
        "pointer_size": 4,
        "endianness": "big",
        "vtables": registry
    }, indent=2) + "\n"
)

print("[OK] Vtable registry generated")

# Locate only generated source files containing relevant methods.
pattern = (
    r"^void func_(" + "|".join(sorted(targets)) +
    r")\(ppu_context\* ctx\) \{"
)

files = subprocess.check_output([
    "rg", "-l", pattern,
    "generated/ppu", "--glob", "*.cpp"
], text=True).splitlines()

definition = re.compile(pattern)
found = set()
seen = set()

with open("wwise-virtual-methods.log", "w") as out:
    for path in sorted(files):
        active = None
        body = []

        with open(path) as src:
            for line in src:
                m = definition.match(line)

                if m:
                    active = m[1]
                    body = []

                if active is None:
                    continue

                body.append(line)

                if line.rstrip() != "}":
                    continue

                code = "".join(body)
                digest = hashlib.sha256(code.encode()).hexdigest()
                found.add(active)

                if (active, digest) not in seen:
                    seen.add((active, digest))

                    out.write(
                        f"\n========== {active} ==========\n"
                        f"File: {path}\n"
                    )

                    out.write(code)

                active = None
                body = []

    out.write("\nMissing: " + repr(sorted(targets - found)) + "\n")

print("[OK] Functions extracted:", len(found))
print("[OK] Unique function bodies:", len(seen))
print("Missing:", sorted(targets - found))
