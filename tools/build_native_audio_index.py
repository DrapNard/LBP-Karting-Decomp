from pathlib import Path
from collections import defaultdict, Counter
import hashlib
import json
import struct
import re
import subprocess

ROOT = Path("game/USRDIR/DATA/AUDIO")
CACHE = Path("cache/audio")

manifest = json.loads(
    (CACHE / "manifest.json").read_text()
)

index = defaultdict(list)
stats = Counter()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def media_key(data):
    return f"{len(data)}:{sha(data)}"

# Build a verified index of original media.
for r in manifest["records"]:
    if r.get("status") not in ("cached", "converted"):
        continue

    try:
        path = ROOT / r["package"]

        with path.open("rb") as f:
            f.seek(r["offset"])
            data = f.read(r["size"])

        if len(data) != r["size"]:
            raise ValueError("truncated source")

        if sha(data) != r["source_sha256"]:
            raise ValueError("source hash mismatch")

        if data[:4] != b"RIFX" or data[8:12] != b"WAVE":
            raise ValueError("unsupported container")

        total = struct.unpack_from(">I", data, 4)[0] + 8

        if not 12 <= total <= len(data):
            raise ValueError("incomplete media")

        if not (CACHE / r["output"]).is_file():
            raise ValueError("missing cache object")

        key = media_key(data[:min(total, 4096)])

        entry = {
            k: r.get(k) for k in (
                "id", "package", "offset", "size",
                "language", "source_sha256",
                "output_sha256", "output", "format",
                "channels", "sample_rate", "samples",
                "pcm_bits", "loop_enabled",
                "loop_start", "loop_end",
                "loop_end_exclusive"
            )
        }

        index[key].append(entry)
        stats["verified"] += 1

    except (OSError, KeyError, ValueError) as e:
        stats[f"skip: {e}"] += 1

resolved = {}
ambiguous = 0

for key, entries in index.items():
    # Resolve duplicate banks only if the resulting
    # audio and playback metadata are identical.
    identities = {
        tuple(r[k] for k in (
            "output_sha256",
            "channels", "sample_rate", "samples",
            "pcm_bits", "loop_enabled",
            "loop_start", "loop_end",
            "loop_end_exclusive"
        ))
        for r in entries
    }

    if len(identities) != 1:
        ambiguous += 1
        continue

    resolved[key] = {
        **entries[0],
        "references": len(entries),
        "source_hashes": sorted({
            r["source_sha256"] for r in entries
        })
    }

out = CACHE / "native-index.json"
tmp = out.with_suffix(".tmp")

tmp.write_text(json.dumps({
    "schema": 1,
    "prefix_bytes": 4096,
    "media": resolved
}, indent=2) + "\n")

tmp.replace(out)

print("========== NATIVE AUDIO INDEX ==========")
print("Source verification:", dict(stats))
print("Unique prefix keys:", len(index))
print("Resolved keys:", len(resolved))
print("Ambiguous keys excluded:", ambiguous)

# Validate actual runtime media and PCM.
sessions = {}
decoded = {}
validation = Counter()

absolute_error = 0
maximum_error = 0
compared = 0

trace = Path("wwise-media-trace.log")

if not trace.exists():
    raise SystemExit("Index built; runtime trace unavailable")

print("\n========== RUNTIME VALIDATION ==========")

for line in trace.read_text().splitlines():
    fields = dict(re.findall(
        r"(\w+)=([0-9A-F]+)", line
    ))

    if "[wwise-media] OPEN " in line:
        source = fields["src"]
        sessions.pop(source, None)

        data = bytes.fromhex(fields["header"])
        record = resolved.get(media_key(data))

        if record is None:
            validation["unresolved_open"] += 1
            continue

        sessions[source] = {
            "record": record,
            "position": 0
        }

        validation["resolved_open"] += 1

        print(
            f"[OPEN] src={source} "
            f"id={record['id']} "
            f"refs={record['references']} "
            f"format={record['format']} "
            f"channels={record['channels']} "
            f"rate={record['sample_rate']} "
            f"samples={record['samples']}"
        )

    elif "[wwise-media] PUBLISH " in line:
        source = fields["src"]
        session = sessions.get(source)

        if session is None:
            validation["unknown_source"] += 1
            continue

        r = session["record"]

        # First validation restricted to the observed
        # mono PCM16 publication ABI.
        if (
            r["channels"] != 1
            or r["pcm_bits"] != 16
            or r["sample_rate"] != int(fields["r6"], 16)
            or int(fields["r7"], 16) != 4
        ):
            validation["unsupported_layout"] += 1
            continue

        path = CACHE / r["output"]

        if path not in decoded:
            if sha(path.read_bytes()) != r["output_sha256"]:
                raise RuntimeError(f"Corrupted cache: {path}")

            pcm = subprocess.check_output([
                "ffmpeg", "-v", "error",
                "-i", str(path),
                "-map", "0:a:0",
                "-c:a", "pcm_s16be",
                "-f", "s16be", "-"
            ])

            if len(pcm) != r["samples"] * 2:
                raise RuntimeError(f"PCM length mismatch: {path}")

            decoded[path] = pcm

        pcm = decoded[path]
        pos = session["position"]
        frames = int(fields["frames"])

        observed = bytes.fromhex(fields.get("data", ""))
        expected = pcm[pos*2:pos*2 + len(observed)]

        session["position"] += frames

        if not observed or len(expected) != len(observed):
            validation["invalid_range"] += 1
            continue

        errors = [
            abs(a - b)
            for (a,), (b,) in zip(
                struct.iter_unpack(">h", observed),
                struct.iter_unpack(">h", expected)
            )
        ]

        absolute_error += sum(errors)
        maximum_error = max(maximum_error, max(errors))
        compared += len(errors)

        validation[
            "exact_block" if observed == expected
            else "different_block"
        ] += 1

print("\n========== PCM COMPARISON ==========")
print(dict(validation))
print("Compared samples:", compared)
print("Maximum absolute error:", maximum_error)

if compared:
    print("Mean absolute error:", absolute_error / compared)
