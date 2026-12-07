#!/usr/bin/env python3
"""Synthetic checks for raw SPU registry verification."""
import hashlib
import importlib.util
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools/verify_spu_raw_images.py"
SPEC = importlib.util.spec_from_file_location("verify_spu_raw_images", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


def make_record(data: bytes, **extra):
    row = {
        "label": "job_fixture",
        "fingerprint": f"{API.fnv1a64(data):016X}",
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "image_id": 7,
    }
    row.update(extra)
    return row


# `br` with a word-relative displacement of +1 => candidate target 0x4.
def test_exact_identity_and_linear_branch_candidates():
    words = (0x06400000 | (1 << 7)).to_bytes(4, "big") + (0xFFFFFFFF).to_bytes(4, "big")
    report = API.analyze(make_record(words, code_end="0x4"), words, "fixture.bin")
    assert report["identity_verified"] and report["word_aligned"]
    assert report["decoded_words"] == 2
    assert report["unknown_word_offsets"] == ["0x4"]
    assert len(report["branch_candidates"]) == 1
    branch = report["branch_candidates"][0]
    assert branch["target_candidate"] == "0x4"
    assert branch["target_aligned"] and branch["target_within_image_bytes"]
    assert branch["target_within_registry_code_end"] is False
    assert "code/data layout unknown" in report["scan_model"]


def test_identity_mismatch_skips_decode():
    data = b"\x00\x00\x00\x01"
    record = make_record(data)
    record["sha256"] = "0" * 64
    report = API.analyze(record, data, "fixture.bin")
    assert not report["identity_verified"]
    assert not report["decode_scan_complete"]
    assert report["branch_candidates"] == []


def test_non_word_size_is_not_partially_decoded():
    data = b"\x00\x00\x00\x01x"
    report = API.analyze(make_record(data), data, "fixture.bin")
    assert report["identity_verified"]
    assert not report["word_aligned"]
    assert not report["decode_scan_complete"]


print("PASS: raw SPU identity, alignment and branch-candidate reports")
