#!/usr/bin/env python3
"""Synthetic tests for exact SPU evidence joins."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile

MODULE = Path(__file__).resolve().parents[1] / "tools/correlate_spu_evidence.py"
SPEC = importlib.util.spec_from_file_location("correlate_spu_evidence", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def test_exact_offsets_reports_all_occurrences():
    assert API.exact_offsets(b"abcXabc", b"abc") == [0, 4]
    assert API.exact_offsets(b"abc", b"") == []


def test_virtual_range_maps_only_within_one_file_backed_load():
    segment = SimpleNamespace(p_type=1, p_filesz=16, p_vaddr=0x1000, p_offset=4)
    elf = SimpleNamespace(elf_offset=0, program_headers=[segment], raw_data=b"xxxx0123456789abcdef")
    assert API.read_virtual_range(elf, 0x1004, 4) == (8, b"4567")
    assert API.read_virtual_range(elf, 0x100F, 2) is None


def test_only_exact_fingerprint_and_size_profiles_join():
    with tempfile.TemporaryDirectory(prefix="spu-evidence-test-") as temp:
        root = Path(temp)
        profile = root / "runtime.json"
        profile.write_text(json.dumps({"schema": 2, "workloads": [
            {"fingerprint": "AABBCCDDEEFF0011", "size": 16, "kind": "async_task",
             "executions": 3, "dma": {"get_count": 1, "put_count": 2,
                                          "get_bytes": 64, "put_bytes": 32},
             "captures": [{"taskset_ea": 0x1000, "task_id": 2, "context_ea": 0x2000,
                           "context_bytes": 64, "context_captured_bytes": 0,
                           "dma_regions": [{"direction": "get", "ea": 0x3000,
                                            "lsa": 0x100, "bytes": 64}]}]},
            {"fingerprint": "AABBCCDDEEFF0011", "size": 20, "executions": 9,
             "dma": {}, "captures": []},
            {"fingerprint": "1122334455667788", "size": 16, "executions": 5,
             "dma": {}, "captures": []},
        ]}), encoding="utf-8")
        joined = API.collect_profiles([profile], {"AABBCCDDEEFF0011": 16}, root)
        row = joined["AABBCCDDEEFF0011"]
        assert len(row["matching_profiles"]) == 1
        assert row["matching_profiles"][0]["executions"] == 3
        assert row["contradictions"] == [{"profile": "runtime.json", "profile_size": 20,
                                          "registry_size": 16}]
        sample = row["dma_capture_samples"][0]
        assert sample["taskset_ea"] == 0x1000 and sample["task_id"] == 2
        assert sample["dma_regions"] == [{"direction": "get", "ea": 0x3000,
                                          "lsa": 0x100, "bytes": 64}]


def test_raw_to_executable_requires_full_exact_bytes():
    raw = {"record": {"fingerprint": "1" * 16}, "bytes": b"alpha"}
    exact = {"record": {"fingerprint": "ELF1"}, "segments": [
        {"index": 2, "vaddr": 0x3000, "bytes": b"xxalphayy"}]}
    near = {"record": {"fingerprint": "ELF2"}, "segments": [
        {"index": 1, "vaddr": 0x4000, "bytes": b"xxalphA!yy"}]}
    result = API.direct_raw_to_executable_matches([raw], [exact, near])
    assert result["1" * 16] == [{"elf_fingerprint": "ELF1", "segment_index": 2,
                                  "segment_vaddr": "0x3000", "match_vaddr": "0x3002",
                                  "match_bytes": 5}]


def test_abi_trace_correlates_image_ea_and_limits_dma_claims():
    with tempfile.TemporaryDirectory(prefix="spu-abi-trace-test-") as temp:
        path = Path(temp) / "trace.log"
        descriptor = b"\x00\x00\x00\x00\x01\x23\x45\x60" + bytes(8)
        path.write_text("\n".join([
            "[wwise-abi] fp=1122334455667788 seq=1 phase=BEFORE job=01535580 size=16 rc=0 desc=" + descriptor.hex(),
            "[wwise-abi] fp=1122334455667788 seq=1 phase=BEFORE dma=0 ea=1000 raw_size=00000004 data=01020304",
            "[wwise-abi] fp=1122334455667788 seq=1 phase=AFTER job=01535580 size=16 rc=0 desc=" + descriptor.hex(),
            "[wwise-abi] fp=1122334455667788 seq=1 phase=AFTER dma=0 ea=1000 raw_size=00000004 data=01020305",
        ]) + "\n", encoding="utf-8")
        result = API.parse_abi_trace(path, {"1122334455667788": 0x01234560})
        row = result["1122334455667788"]
        assert row["sequences"] == 1
        assert row["descriptor_size_mismatches"] == 0
        assert row["guest_ea_offsets_in_descriptor"] == ["0x4"]
        assert row["before_after_comparable_snapshots"] == 1
        assert row["same_range_snapshot_hashes_changed"] == 1
        assert row["dma_direction_recorded"] is False


test_exact_offsets_reports_all_occurrences()
test_virtual_range_maps_only_within_one_file_backed_load()
test_only_exact_fingerprint_and_size_profiles_join()
test_raw_to_executable_requires_full_exact_bytes()
test_abi_trace_correlates_image_ea_and_limits_dma_claims()
print("PASS: exact SPU source, executable-segment, runtime-profile and ABI-trace joins")
