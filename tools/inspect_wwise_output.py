from pathlib import Path
import collections
import subprocess
import mmap
import re

trace = Path("wwise-native-abi.log").read_text()

signatures = collections.defaultdict(list)

pattern = re.compile(
    r"fp=0F745070A8FACCC1 seq=(\d+) "
    r"phase=BEFORE dma=2 ea=[0-9A-F]+ "
    r"raw_size=[0-9A-F]+ data=([0-9A-F]+)"
)

for seq, data in pattern.findall(trace):
    signature = bytes.fromhex(data)
    if len(signature) >= 32:
        signatures[signature].append(seq)

print("========== MEDIA SIGNATURES ==========")
print("Unique signatures:", len(signatures))

root = Path("game/USRDIR/DATA/AUDIO")
counts = collections.Counter()

for path in sorted(root.rglob("*")):
    if path.suffix.lower() not in (".pck", ".bnk"):
        continue

    if not path.is_file() or not path.stat().st_size:
        continue

    with path.open("rb") as f:
        with mmap.mmap(
            f.fileno(), 0, access=mmap.ACCESS_READ
        ) as data:

            for signature, sequences in signatures.items():
                key = ",".join(sequences)
                pos = 0

                while True:
                    pos = data.find(signature, pos)

                    if pos < 0:
                        break

                    counts[key] += 1

                    if counts[key] <= 20:
                        print(
                            f"[MATCH] seq={key} "
                            f"file={path.relative_to(root)} "
                            f"offset=0x{pos:X}"
                        )

                    pos += len(signature)

print("\n========== MATCH COUNTS ==========")

for signature, sequences in signatures.items():
    key = ",".join(sequences)
    print(f"seq={key} matches={counts[key]}")

targets = {
    "00B4B3A0",
    "00B7B084",
    "00B7AA04",
    "00B7AF84",
    "00B76E0C",
    "00B78438",
    "00B784DC"
}

pattern = (
    r"^void func_(" + "|".join(sorted(targets)) +
    r")\(ppu_context\* ctx\) \{"
)

definition = re.compile(pattern)

result = subprocess.run([
    "rg", "-l", pattern,
    "generated/ppu", "--glob", "*.cpp"
], capture_output=True, text=True)

if result.returncode not in (0, 1):
    raise RuntimeError(result.stderr)

found = set()

print("\n========== PCM CONSUMER FUNCTIONS ==========")

for path in result.stdout.splitlines():
    active = None

    with open(path) as f:
        for line in f:
            match = definition.match(line)

            if match:
                active = match[1]
                found.add(active)
                print(f"\n--- {active} ---")
                print("File:", path)

            if active:
                print(line, end="")

                if line.rstrip() == "}":
                    active = None

print("\nMissing:", sorted(targets - found))
