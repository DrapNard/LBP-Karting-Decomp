from pathlib import Path
from collections import defaultdict
import re
import mmap

log = Path("wwise-media-trace.log").read_text()

pattern = re.compile(
    r"\[wwise-media\] OPEN seq=(\d+) "
    r"src=([0-9A-F]+) lr=([0-9A-F]+) "
    r"ea=([0-9A-F]+) available=(\d+) "
    r"captured=(\d+) header=([0-9A-F]+)"
)

records = []
index = defaultdict(list)

for seq, src, lr, ea, available, captured, raw in \
        pattern.findall(log):

    data = bytes.fromhex(raw)

    if len(data) != int(captured) or len(data) < 64:
        continue

    record = {
        "seq": seq,
        "src": src,
        "lr": lr,
        "header": data,
        "matches": []
    }

    records.append(record)
    index[data[:64]].append(record)

root = Path("game/USRDIR/DATA/AUDIO")

for p in sorted(root.rglob("*")):
    if p.suffix.lower() not in (".bnk", ".pck"):
        continue

    if not p.is_file() or p.stat().st_size < 64:
        continue

    with p.open("rb") as f:
        with mmap.mmap(
            f.fileno(), 0, access=mmap.ACCESS_READ
        ) as data:

            pos = 0

            while True:
                pos = data.find(b"RIFX", pos)

                if pos < 0:
                    break

                candidates = index.get(
                    data[pos:pos + 64], []
                )

                for r in candidates:
                    h = r["header"]

                    if data[pos:pos + len(h)] == h:
                        r["matches"].append(
                            (str(p.relative_to(root)), pos)
                        )

                pos += 4

print("========== MEDIA IDENTIFICATION ==========")

unique = 0

for r in records:
    matches = r["matches"]
    unique += len(matches) == 1

    print(
        f"seq={r['seq']} src={r['src']} "
        f"lr={r['lr']} "
        f"bytes={len(r['header'])} "
        f"matches={len(matches)}"
    )

    for path, pos in matches[:10]:
        print(f"  {path} offset=0x{pos:X}")

print("\n========== SUMMARY ==========")
print("Captured:", len(records))
print("Unique matches:", unique)
print("Ambiguous:", sum(
    len(r["matches"]) > 1 for r in records
))
print("Unmatched:", sum(
    not r["matches"] for r in records
))

print("\n========== OUTPUT ABI ==========")

for line in log.splitlines():
    if "[wwise-media] PUBLISH" in line:
        print(line)
