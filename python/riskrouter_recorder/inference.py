"""
Verifiable inference: commit to a model call now, prove it later (docs/verifiable-inference.md).

    from riskrouter_recorder import Recorder
    from riskrouter_recorder.inference import model_digest, commit_inference, check_inference

    recorder = Recorder(journal="evidence.jsonl")
    MODEL = model_digest(["weights/model-00001.safetensors", "weights/config.json"])   # once per version
    commit_inference(recorder, system_ref="claims-assistant", model_digest=MODEL, input=prompt, output=answer,
                     decoding="vllm 0.6.3; temperature 0; seed 7",
                     attestation={"kind": "nvidia-cc-gpu", "token": token})

Only hashes are taken on the agent's path (microseconds); the weights, the prompt and the
answer never leave you, and only the record's salted digest is sent. The proof follows by
re-execution, by a confidential-computing attestation requested with this call's nonce, or by
a proof file checked with its own proof system. check_inference never verifies an
attestation's signature: that is the hardware vendor's verifier's work.

The same construction as recorders/js/inference.mjs, held to spec-vectors.json byte for byte.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import uuid

KIND = "ai.inference"
PACK = "ai-act"
PACK_VERSION = 1
MODEL_FORMAT = "riskrouter-inference-model|1"
NONCE_FORMAT = "riskrouter-inference-nonce|1"
ATTESTATION_KINDS = ("none", "nvidia-cc-gpu", "amd-sev-snp", "intel-tdx", "other")
_DIGEST = re.compile(r"^[0-9a-f]{64}\Z")


def _sha256(data):
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else bytes(data)).hexdigest()


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def model_digest_of_manifest(manifest):
    """The model digest (frozen) from [{"name": ..., "sha256": ...}], in any order."""
    if not manifest:
        raise ValueError("the manifest names at least one file")
    names = set()
    for f in manifest:
        name, digest = f.get("name"), f.get("sha256")
        if not isinstance(name, str) or not name or "\n" in name or "\r" in name or not _DIGEST.match(digest or ""):
            raise ValueError("each manifest entry is {name, sha256}: a name without line breaks and a 64-hex digest")
        if name in names:
            raise ValueError("%s is named twice" % name)
        names.add(name)
    body = "".join("%s %s\n" % (f["sha256"], f["name"]) for f in sorted(manifest, key=lambda f: f["name"].encode("utf-8")))
    return _sha256(MODEL_FORMAT + "\n" + body)


def model_digest(files, root=None):
    """The model digest of weight files, named by their path relative to root (default: the first file's folder)."""
    if not files:
        raise ValueError("name at least one weight file")
    base = os.path.abspath(root or os.path.dirname(os.path.abspath(files[0])))
    manifest = []
    for f in files:
        name = os.path.relpath(os.path.abspath(f), base).replace(os.sep, "/")
        if name.startswith(".."):
            raise ValueError("%s is not under %s" % (f, base))
        manifest.append({"name": name, "sha256": _file_sha256(f)})
    return model_digest_of_manifest(manifest)


def inference_nonce(model_digest_hex, input_digest_hex):
    """The nonce (frozen): SHA-256(UTF-8("riskrouter-inference-nonce|1|" + model_digest + "|" + input_digest))."""
    if not _DIGEST.match(model_digest_hex or "") or not _DIGEST.match(input_digest_hex or ""):
        raise ValueError("the model and input digests are 64 lowercase hex characters")
    return _sha256("%s|%s|%s" % (NONCE_FORMAT, model_digest_hex, input_digest_hex))


def inference_record(system_ref, model_digest, input, output, decoding, attestation=None, proof=None,
                     record_id=None, answered_at=None):
    """The ai.inference record for one call (pack ai-act). Only hashes are taken here."""
    if not _DIGEST.match(model_digest or ""):
        raise ValueError("model_digest is the 64-hex digest from model_digest()")
    if not system_ref or not decoding:
        raise ValueError("system_ref and decoding are required")
    when = answered_at or datetime.datetime.now(datetime.timezone.utc)
    input_digest = _sha256(input)
    record = {
        "pack": PACK, "pack_version": PACK_VERSION, "kind": KIND,
        "record_id": record_id or "inf-%s" % uuid.uuid4(),
        "system_ref": system_ref, "model_digest": model_digest,
        "input_digest": input_digest, "output_digest": _sha256(output),
        "decoding": str(decoding)[:200],
        "attestation_kind": attestation["kind"] if attestation else "none",
        "answered_at": when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if attestation:
        if attestation.get("kind") not in ATTESTATION_KINDS[1:]:
            raise ValueError("attestation kind is one of %s" % ", ".join(ATTESTATION_KINDS[1:]))
        if attestation.get("token") is None:
            raise ValueError("attestation token is the report or token exactly as the verifier returned it")
        record["attestation_nonce"] = inference_nonce(model_digest, input_digest)
        record["attestation_digest"] = _sha256(attestation["token"])
    if proof:
        if not proof.get("system") or proof.get("bytes") is None:
            raise ValueError("proof needs system and bytes")
        record["proof_system"] = str(proof["system"])[:80]
        record["proof_digest"] = _sha256(proof["bytes"])
    return record


def commit_inference(recorder, **call):
    """Commit a call through a Recorder; returns the record."""
    record = inference_record(**call)
    recorder.record(record, kind=KIND)
    return record


def eat_nonce(token):
    """The nonces an EAT (RFC 9711) token in JWT form carries, or None. Its signature is not checked here."""
    if isinstance(token, (bytes, bytearray)):
        token = token.decode("utf-8", "replace")
    parts = str(token).strip().split(".")
    if len(parts) != 3:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except Exception:
        return None
    n = claims.get("eat_nonce") if isinstance(claims, dict) else None
    if n is None:
        return None
    return [str(x) for x in n] if isinstance(n, list) else [str(n)]


def check_inference(record, input=None, output=None, model_digest=None, attestation_token=None, proof_bytes=None):
    """Lines of ("ok" | "failed" | "skipped", text), like the verifiers'."""
    out = []

    def same(what, want, got):
        out.append(("ok", "%s matches the record" % what) if want == got else ("failed", "%s does not match the record" % what))

    if not isinstance(record, dict) or record.get("kind") != KIND:
        return [("failed", "not an %s record" % KIND)]
    if input is not None:
        same("input", record.get("input_digest"), _sha256(input))
    else:
        out.append(("skipped", "input: not shown"))
    if output is not None:
        same("output", record.get("output_digest"), _sha256(output))
    else:
        out.append(("skipped", "output: not shown"))
    if model_digest is not None:
        same("model", record.get("model_digest"), model_digest)
    else:
        out.append(("skipped", "model: not shown"))
    if record.get("attestation_digest"):
        nonce = inference_nonce(record["model_digest"], record["input_digest"])
        out.append(("ok", "attestation nonce: derived from this model and input") if record.get("attestation_nonce") == nonce
                   else ("failed", "attestation nonce: not the one this model and input give"))
        if attestation_token is not None:
            same("attestation token", record["attestation_digest"], _sha256(attestation_token))
            carried = eat_nonce(attestation_token)
            if carried:
                out.append(("ok", "attestation: the token carries this call's nonce (eat_nonce)") if nonce in carried
                           else ("failed", "attestation: the token was issued for another nonce"))
            else:
                out.append(("skipped", "attestation: not an EAT token in JWT form; check its nonce with the vendor's tools"))
            out.append(("skipped", "attestation signature: check it with the hardware vendor's verifier"))
        else:
            out.append(("skipped", "attestation token: not shown"))
    if record.get("proof_digest"):
        if proof_bytes is not None:
            same("proof file", record["proof_digest"], _sha256(proof_bytes))
        else:
            out.append(("skipped", "proof file: not shown"))
        out.append(("skipped", "proof: check it with %s's own verifier" % (record.get("proof_system") or "its proof system")))
    return out
