"""Human oversight signed with a passkey (docs/signed-oversight.md; AI Act Article 14(4)(d)).

Written separately from recorders/js/oversight.mjs, to the same frozen forms. Enrol a person's passkey once
(enrolment_record), have the browser sign challenge(decision_digest, overseer_ref, action) with user verification
required, then seal signed_oversight_record and bundle the three receipts with oversight_file. It never shows that the
person read or understood the output, that the authenticator is genuine, or that nobody else held it.

No dependencies. Apache-2.0, like the rest of recorders/.
"""
import base64
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone

OVERSIGHT_FORMAT = "riskrouter-oversight|1"
ACTIONS = ("confirmed", "overridden", "reversed", "not-used", "stopped")
_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def _b64u(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _iso(t=None):
    return (t or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def challenge(decision_digest, overseer_ref, action):
    """The 32 bytes the passkey signs."""
    if not re.match(r"^[0-9a-f]{64}$", decision_digest or ""):
        raise ValueError("decision_digest is the sealed decision's record_digest")
    if not _REF.match(overseer_ref or ""):
        raise ValueError("overseer_ref is a reference, never a name")
    if action not in ACTIONS:
        raise ValueError("action is one of " + ", ".join(ACTIONS))
    return hashlib.sha256(("riskrouter-oversight|1|%s|%s|%s" % (decision_digest, overseer_ref, action)).encode("utf-8")).digest()


def thumbprint(jwk):
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("the passkey is not an ES256 (P-256) key")
    return _b64u(hashlib.sha256(('{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (jwk["x"], jwk["y"])).encode("utf-8")).digest())


def assertion_digest(a):
    return hashlib.sha256(("riskrouter-oversight-assertion|1|%s|%s|%s" % (a["authenticator_data"], a["client_data_json"], a["signature"])).encode("utf-8")).hexdigest()


def enrolment_record(system_ref, overseer_ref, credential_id, public_key, rp_id, enrolled_at=None, record_id=None):
    if not _REF.match(overseer_ref or ""):
        raise ValueError("overseer_ref is a reference, never a name")
    return {"pack": "ai-act", "pack_version": 1, "kind": "ai.overseer-key",
            "record_id": record_id or "ovk-%s-%s" % (overseer_ref, uuid.uuid4().hex[:8]), "system_ref": system_ref,
            "overseer_ref": overseer_ref, "credential_ref": hashlib.sha256(_unb64u(credential_id)).hexdigest(),
            "key_thumbprint": thumbprint(public_key), "rp_id": rp_id, "enrolled_at": _iso(enrolled_at)}


def signed_oversight_record(system_ref, decision_digest, overseer_ref, action, assertion, rp_id, origin, acted_at=None, record_id=None):
    """assertion: credential_id, authenticator_data, client_data_json, signature, all base64url."""
    cd = json.loads(_unb64u(assertion["client_data_json"]).decode("utf-8"))
    if cd.get("challenge") != _b64u(challenge(decision_digest, overseer_ref, action)):
        raise ValueError("the assertion was not made over this decision, person and action")
    return {"pack": "ai-act", "pack_version": 1, "kind": "ai.signed-oversight", "record_id": record_id or "ovs-%s" % uuid.uuid4(),
            "system_ref": system_ref, "decision_digest": decision_digest, "overseer_ref": overseer_ref, "action": action,
            "credential_ref": hashlib.sha256(_unb64u(assertion["credential_id"])).hexdigest(),
            "assertion_digest": assertion_digest(assertion), "rp_id": rp_id, "origin": origin, "acted_at": _iso(acted_at)}


def oversight_file(enrolment, decision, oversight, assertion, public_key):
    keep = ("credential_id", "authenticator_data", "client_data_json", "signature")
    return {"format": OVERSIGHT_FORMAT, "enrolment": enrolment, "decision": decision, "oversight": oversight,
            "assertion": {k: assertion[k] for k in keep}, "public_key": {k: public_key[k] for k in ("kty", "crv", "x", "y")}}
