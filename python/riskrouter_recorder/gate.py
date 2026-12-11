"""Seal before you act (docs/seal-before-act.md).

An agent about to act on the world first seals an ai.action-intent record (the tool and the digest of the exact
arguments) and waits for the log to confirm it; only then does the action run, and its end is sealed as an
ai.action-outcome naming the intent. If the log cannot confirm the intent, the action does not run: the gate
fails closed. Same records and the same riskrouter-gate|1 file as recorders/js/gate.mjs.

    from riskrouter_recorder.gate import seal_before_act, gate_evidence
    out = seal_before_act(recorder, system_ref="payments", action_id="act-42", tool="payments.initiate",
                          args={"invoice": "INV-2291"}, act=lambda: pay("INV-2291"))
"""
import hashlib
import json
from datetime import datetime, timezone

__all__ = ["seal_before_act", "gate_evidence", "GateClosed", "GATE_FORMAT"]

GATE_FORMAT = "riskrouter-gate|1"


class GateClosed(Exception):
    def __init__(self, message, intent_digest=None, state=None):
        super().__init__(message)
        self.intent_digest, self.state = intent_digest, state


def _digest(value):
    if isinstance(value, bytes):
        data = value
    elif isinstance(value, str):
        data = value.encode("utf-8")
    else:
        data = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def seal_before_act(recorder, system_ref, action_id, tool, args, act):
    """Seal the intent, wait for the log, act, seal the outcome. Raises GateClosed without acting when the
    intent is not confirmed; re-raises the action's own exception after sealing a failed outcome."""
    intent = recorder.record({"pack": "ai-act", "pack_version": 1, "kind": "ai.action-intent", "record_id": action_id,
                              "system_ref": system_ref, "action_id": action_id, "tool": tool,
                              "arguments_digest": _digest(args), "intended_at": _now()})
    flushed = recorder.flush()
    state = recorder.lookup(intent["record_digest"]) or {}
    if state.get("state") != "recorded":
        if flushed.get("local_only"):
            why = "the recorder has no key, so the log cannot confirm anything"
        elif state.get("state") == "refused":
            why = "the log refused the intent (%s)" % state.get("code")
        elif flushed.get("error"):
            why = "the log could not be reached (%s)" % flushed["error"]
        else:
            why = "the log did not confirm the intent"
        raise GateClosed("the action was not taken: " + why, intent["record_digest"], state.get("state"))
    error, result = None, None
    try:
        result = act()
    except Exception as e:   # sealed as failed, then raised again
        error = e
    outcome = recorder.record({"pack": "ai-act", "pack_version": 1, "kind": "ai.action-outcome",
                               "record_id": action_id + "-outcome", "system_ref": system_ref, "action_id": action_id,
                               "intent_digest": intent["record_digest"], "status": "failed" if error else "completed",
                               "result_digest": _digest(str(error) if error else result), "completed_at": _now()})
    recorder.flush()   # best effort: a failure leaves the outcome pending for the next flush
    if error is not None:
        raise error
    return {"result": result, "intent": intent["record_digest"], "outcome": outcome["record_digest"]}


def gate_evidence(recorder, intent, outcome):
    """The file an auditor checks: both receipts, once both are recorded."""
    return {"format": GATE_FORMAT, "intent": recorder.bundle(intent), "outcome": recorder.bundle(outcome)}
