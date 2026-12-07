#!/usr/bin/env python3
"""Safety and schema tests for the optional local model proposal tool."""
import importlib.util
from pathlib import Path
import unittest

MODULE = Path(__file__).parents[1] / "tools/propose_local_hypotheses.py"
SPEC = importlib.util.spec_from_file_location("propose_local_hypotheses", MODULE)
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)


class HypothesisRunnerTests(unittest.TestCase):
    def setUp(self):
        self.bundle = {
            "artifact": {"address": "0x10000", "sha256": "fixture-sha"},
            "evidence": [
                {"id": "insn-1", "kind": "instruction", "value": "lwz r3, 0x38(r3)", "source": "fixture"},
                {"id": "insn-2", "kind": "instruction", "value": "addi r3, r3, 1", "source": "fixture"},
            ],
        }

    def test_only_loopback_endpoint_is_accepted(self):
        self.assertEqual(API.check_local_url("http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        for endpoint in ("https://127.0.0.1:11434", "http://example.org", "http://192.168.1.3:11434"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                API.check_local_url(endpoint)

    def test_bundle_requires_unique_evidence_ids(self):
        bad = {"evidence": [{"id": "x"}, {"id": "x"}]}
        with self.assertRaisesRegex(ValueError, "unique"):
            API.validate_bundle(API.canonical_json(bad))

    def test_model_output_is_marked_unverified_and_hashes_provenance(self):
        observed = {}

        def fake_digest(url, model):
            self.assertEqual(url, API.LOCAL_API)
            self.assertEqual(model, "fixture-model")
            return "sha256:fixture"

        def fake_request(url, payload):
            observed.update(url=url, payload=payload)
            return {"response": API.json.dumps({
                "hypotheses": [{
                    "statement": "The two instructions form an increment candidate.",
                    "evidence_refs": ["insn-1", "insn-2"],
                    "confidence": "medium",
                    "kind": "inference",
                }],
                "unresolved_questions": ["What caller supplies the base pointer?"],
            })}

        result = API.create_hypotheses(self.bundle, "fixture-model", request=fake_request,
                                       digest_lookup=fake_digest)
        self.assertEqual(result["status"], "unverified_hypotheses")
        self.assertEqual(result["provenance"]["model_digest"], "sha256:fixture")
        self.assertEqual(result["provenance"]["input_sha256"],
                         API.hashlib.sha256(API.canonical_json(self.bundle)).hexdigest())
        self.assertEqual(result["hypotheses"][0]["evidence_refs"], ["insn-1", "insn-2"])
        self.assertEqual(observed["payload"]["options"]["num_gpu"], 0)
        self.assertEqual(observed["payload"]["options"]["temperature"], 0)
        self.assertIn("must not be auto-applied", " ".join(result["limitations"]))

    def test_unknown_evidence_reference_is_rejected(self):
        def bad_request(_url, _payload):
            return {"response": API.json.dumps({
                "hypotheses": [{"statement": "claim", "evidence_refs": ["invented"],
                                "confidence": "high", "kind": "observation"}],
                "unresolved_questions": [],
            })}

        with self.assertRaisesRegex(RuntimeError, "absent from the input"):
            API.create_hypotheses(self.bundle, "fixture-model", request=bad_request,
                                  digest_lookup=lambda *_: "digest")


if __name__ == "__main__":
    unittest.main()
