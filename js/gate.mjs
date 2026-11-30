/**
 * gate: seal before you act (docs/seal-before-act.md).
 *
 * An agent about to act on the world (pay, send, write, delete) first seals what it is about to do,
 * an `ai.action-intent` record holding the tool and the digest of the exact arguments, and waits
 * for the log to confirm it. Only then does the action run. Its end, completed or failed, is sealed
 * as an `ai.action-outcome` naming the intent's digest. If the log cannot confirm the intent (no
 * key, an outage, a refusal), the action does not run: the gate fails closed.
 *
 * What it gives an auditor: the intent's leaf comes before the outcome's in the log, both under the
 * same key, and the outcome names the intent, so the record of what was going to be done existed in
 * the log before the record of what was done. Bundle both with gateEvidence() as a
 * `riskrouter-gate|1` file; tools/records.mjs check and the Python verifier check it.
 *
 * What it does not: prove an agent never acted without the gate (an action taken outside it leaves
 * no intent), or that the arguments given to the gate were the ones the tool really received.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';

export const GATE_FORMAT = 'riskrouter-gate|1';
export class GateClosed extends Error {
  constructor(message, detail = {}) { super(message); this.name = 'GateClosed'; Object.assign(this, detail); }
}

const sha = (v) => crypto.createHash('sha256').update(typeof v === 'string' ? v : Buffer.isBuffer(v) ? v : JSON.stringify(v ?? null)).digest('hex');
const iso = (d = new Date()) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');

/**
 * Seal the intent, wait for the log, act, seal the outcome.
 * Returns { result, intent, outcome } with the digests; throws GateClosed (and does not act) when the
 * intent is not confirmed, and rethrows the action's own error after sealing a failed outcome.
 */
export async function sealBeforeAct(recorder, { systemRef, actionId, tool, args, act, now = () => new Date() }) {
  if (typeof act !== 'function') throw new TypeError('act is the function that performs the action');
  const intent = recorder.record({
    pack: 'ai-act', pack_version: 1, kind: 'ai.action-intent', record_id: actionId,
    system_ref: systemRef, action_id: actionId, tool, arguments_digest: sha(args), intended_at: iso(now())
  });
  const flushed = await recorder.flush();
  const state = recorder.lookup(intent.record_digest);
  if (state?.state !== 'recorded') {
    const why = flushed?.local_only ? 'the recorder has no key, so the log cannot confirm anything'
      : state?.state === 'refused' ? `the log refused the intent (${state.code})`
        : flushed?.error ? `the log could not be reached (${flushed.error})` : 'the log did not confirm the intent';
    throw new GateClosed(`the action was not taken: ${why}`, { intent_digest: intent.record_digest, state: state?.state ?? null });
  }
  let result, error = null;
  try { result = await act(); } catch (e) { error = e; }
  const outcome = recorder.record({
    pack: 'ai-act', pack_version: 1, kind: 'ai.action-outcome', record_id: `${actionId}-outcome`,
    system_ref: systemRef, action_id: actionId, intent_digest: intent.record_digest,
    status: error ? 'failed' : 'completed', result_digest: sha(error ? String(error?.message ?? error) : result), completed_at: iso(now())
  });
  await recorder.flush();   // best effort: a failure leaves the outcome pending, to be sent with the next flush
  if (error) throw error;
  return { result, intent: intent.record_digest, outcome: outcome.record_digest };
}

/** The file an auditor checks: both receipts, once both are recorded. */
export async function gateEvidence(recorder, { intent, outcome }) {
  return { format: GATE_FORMAT, intent: await recorder.bundle(intent), outcome: await recorder.bundle(outcome) };
}

/** Wrap a tool function so every call goes through the gate. */
export function gated(recorder, { systemRef, tool, fn, actionId = () => `act-${crypto.randomUUID()}` }) {
  return async (...args) => (await sealBeforeAct(recorder, { systemRef, actionId: actionId(...args), tool, args, act: () => fn(...args) })).result;
}
