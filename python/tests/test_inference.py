"""
The Python inference module (docs/verifiable-inference.md), offline: held to
spec-vectors.json byte for byte and to the same checks as recorders/js/inference.mjs.

    python3 -m unittest discover -s recorders/python/tests -p test_inference.py
"""
import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from riskrouter_recorder.inference import (model_digest, model_digest_of_manifest, inference_nonce,  # noqa: E402
                                           inference_record, commit_inference, check_inference, eat_nonce)

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
VECTORS = json.load(open(os.environ.get("RR_VECTORS", os.path.join(ROOT, "spec-vectors.json")), encoding="utf-8"))["inference"]
PREIMAGES = {"model-00002-of-00002.safetensors": "weights, second shard", "config.json": '{"layers":32}',
             "model-00001-of-00002.safetensors": "weights, first shard"}


def sha(s):
    return hashlib.sha256(s.encode("utf-8") if isinstance(s, str) else s).hexdigest()


def jwt(claims):
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    return "%s.%s.sig" % (enc(b'{"alg":"ES384"}'), enc(json.dumps(claims).encode()))


class Vectors(unittest.TestCase):
    def test_model_digest_and_nonce(self):
        self.assertEqual(model_digest_of_manifest(VECTORS["manifest"]), VECTORS["model_digest"])
        d = tempfile.mkdtemp(prefix="rr-inf-")
        files = []
        for name, text in PREIMAGES.items():
            with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                fh.write(text)
            files.append(os.path.join(d, name))
        self.assertEqual(model_digest(files), VECTORS["model_digest"])
        self.assertEqual(model_digest(list(reversed(files))), VECTORS["model_digest"])
        self.assertEqual(inference_nonce(VECTORS["model_digest"], VECTORS["input_digest"]), VECTORS["nonce"])


class Checks(unittest.TestCase):
    M = VECTORS["model_digest"]

    def test_commitment_is_hashes_only_and_fast(self):
        kept = []

        class Stub:
            def record(self, record, kind=None, chain=None):
                kept.append((record, kind))
        prompt = "Customer cu-1 asks whether water damage is covered. " + "context " * 500
        times = []
        for _ in range(200):
            t = time.perf_counter()
            r = inference_record(system_ref="s", model_digest=self.M, input=prompt, output="Covered, clause 4.2", decoding="t0")
            times.append(time.perf_counter() - t)
        times.sort()
        self.assertLess(times[100], 0.001)
        commit_inference(Stub(), system_ref="s", model_digest=self.M, input=prompt, output="Covered, clause 4.2", decoding="t0")
        text = json.dumps(kept)
        self.assertNotIn("cu-1", text)
        self.assertNotIn("clause 4.2", text)
        self.assertEqual(kept[0][1], "ai.inference")

    def test_reexecution_and_attestation(self):
        nonce = inference_nonce(self.M, sha("in"))
        token = jwt({"eat_nonce": nonce})
        r = inference_record(system_ref="s", model_digest=self.M, input="in", output="out", decoding="t0",
                             attestation={"kind": "nvidia-cc-gpu", "token": token})
        self.assertEqual(eat_nonce(token), [nonce])
        ok = check_inference(r, input="in", output="out", model_digest=self.M, attestation_token=token)
        self.assertFalse([l for l in ok if l[0] == "failed"], ok)
        self.assertTrue(any("vendor's verifier" in l[1] for l in ok if l[0] == "skipped"))
        self.assertTrue(any(l[0] == "failed" for l in check_inference(r, output="out!")))
        replay = jwt({"eat_nonce": inference_nonce(self.M, sha("another prompt"))})
        r2 = inference_record(system_ref="s", model_digest=self.M, input="in", output="out", decoding="t0",
                              attestation={"kind": "nvidia-cc-gpu", "token": replay})
        self.assertTrue(any("another nonce" in l[1] for l in check_inference(r2, attestation_token=replay) if l[0] == "failed"))


if __name__ == "__main__":
    unittest.main()
