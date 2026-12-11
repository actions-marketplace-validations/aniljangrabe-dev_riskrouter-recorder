"""Leased model weights and attested GPU sessions (docs/gpu-leases.md), checked from the records and their tokens.

Written separately from recorders/js/gpu.mjs and held to the same verdicts. It checks the lease logic and the tokens;
the receipts themselves are checked with the verifier (tools/python/riskrouter_verify.py).

    nonce = SHA-256(UTF-8("riskrouter-gpu-event|1|" + lease_digest + "|" + session_ref + "|" + event + "|" + model_digest))
"""
import hashlib

from .inference import verify_jwt, eat_nonce, _nras_parts

__all__ = ["event_nonce", "check_lease"]


def event_nonce(lease_digest, session_ref, event, model_digest):
    return hashlib.sha256(("riskrouter-gpu-event|1|%s|%s|%s|%s" % (lease_digest, session_ref, event, model_digest)).encode("utf-8")).hexdigest()


def _iso(t):
    t = str(t or "")
    for suffix in ("+00:00", "Z"):
        if t.endswith(suffix):
            t = t[: -len(suffix)]
    return t.split(".")[0] + "Z"


def check_lease(doc, jwks=None):
    """(ok, message) for a riskrouter-weights-lease-file|1, receipts aside."""
    if doc.get("format") != "riskrouter-weights-lease-file|1":
        return False, "not a riskrouter-weights-lease-file|1"
    lease = (doc.get("lease") or {}).get("record") or {}
    le = ((doc.get("lease") or {}).get("proof") or {}).get("entry") or {}
    if lease.get("kind") != "ai.weights-lease":
        return False, "the lease is not an ai.weights-lease"
    events = sorted(doc.get("events") or [], key=lambda b: ((b.get("proof") or {}).get("entry") or {}).get("leaf_index", 0))
    open_sessions, released = set(), False
    for b in events:
        r, e = b.get("record") or {}, (b.get("proof") or {}).get("entry") or {}
        tag = "%s of session %s" % (r.get("event"), r.get("session_ref"))
        t = _iso(e.get("created_at"))
        if r.get("kind") != "ai.gpu-event" or r.get("lease_digest") != le.get("record_digest") or r.get("model_digest") != lease.get("model_digest"):
            return False, "%s names another lease or model" % tag
        if e.get("distributor_id") != le.get("distributor_id") or not e.get("leaf_index", -1) > le.get("leaf_index", 0):
            return False, "%s was sealed under another key or before the lease" % tag
        if not lease["not_before"] <= t <= lease["not_after"]:
            return False, "%s was sealed outside the lease" % tag
        if released:
            return False, "%s comes after the weights were released" % tag
        if r.get("event") == "session-end" and r.get("session_ref") not in open_sessions:
            return False, "%s ends a session that never started" % tag
        nonce = event_nonce(le.get("record_digest"), r.get("session_ref"), r.get("event"), lease.get("model_digest"))
        if r.get("attestation_nonce") != nonce:
            return False, "%s carries another nonce" % tag
        token = (doc.get("tokens") or {}).get(e.get("record_digest"))
        if token is None or hashlib.sha256(str(token).encode("utf-8")).hexdigest() != r.get("attestation_digest"):
            return False, "%s: the token is missing or not the one sealed" % tag
        if nonce not in (eat_nonce(token) or []):
            return False, "%s: the token was issued for another nonce" % tag
        if jwks is not None:
            overall, _ = _nras_parts(token)
            good, _, claims = verify_jwt(overall, jwks)
            if not good or claims.get("x-nvidia-overall-att-result") is not True:
                return False, "%s: the token's signature or result does not hold" % tag
        if r.get("event") == "session-start":
            open_sessions.add(r.get("session_ref"))
        elif r.get("event") == "session-end":
            open_sessions.discard(r.get("session_ref"))
        elif r.get("event") == "release":
            released = True
    if open_sessions:
        return False, "sessions never ended: %s" % ", ".join(sorted(open_sessions))
    return True, "%d attested event(s), every session closed" % len(events)
