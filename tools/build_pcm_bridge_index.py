from pathlib import Path
import hashlib
import json

root = Path("game/USRDIR/DATA/AUDIO")
cache = Path("cache/audio")
index = json.loads((cache / "native-index.json").read_text())

rows = []
verified = set()

for key, r in index["media"].items():
    if (
        r["format"] not in ("pcm", "flac")
        or r["channels"] != 1
        or r["pcm_bits"] != 16
        or r["loop_enabled"] is not False
    ):
        continue

    if (
        r["format"] == "flac"
        and r["samples"] > 1048576
    ):
        continue

    length, digest = key.split(":")
    length = int(length)

    assert 12 <= length <= 4096

    with (root / r["package"]).open("rb") as f:
        f.seek(r["offset"])
        prefix = f.read(length)

    assert len(prefix) == length
    assert hashlib.sha256(prefix).hexdigest() == digest

    path = cache / r["output"]

    if path not in verified:
        assert hashlib.sha256(
            path.read_bytes()
        ).hexdigest() == r["output_sha256"]
        verified.add(path)

    rows.append(
        f"{prefix.hex()}\t"
        f"{r['sample_rate']}\t"
        f"{r['samples']}\t"
        f"{r['output']}\t{r['id']}"
    )

tmp = cache / "pcm-bridge-index.tmp"
tmp.write_text("\n".join(rows) + "\n")
tmp.replace(cache / "pcm-bridge-index.tsv")

print("[PCM BRIDGE] Eligible media:", len(rows))
print("[PCM BRIDGE] Verified WAV files:", len(verified))
