/**
 * gpu: leased model weights and attested GPU sessions, sealed event by event (docs/gpu-leases.md).
 *
 * A model owner leases its weights to a firm that runs them on confidential-computing GPUs. Disputes follow: were the
 * weights used outside the lease, by whom, after it ended? The lease is sealed as an `ai.weights-lease` record (the
 * model's digest, the parties' references, the window). Each event on the GPU (the weights loaded, a session started,
 * a session ended, the weights released) is sealed as an `ai.gpu-event`, with the digest of a confidential-computing
 * attestation requested with a nonce bound to this lease, this session, this event and this model:
 *
 *   nonce = SHA-256(UTF-8("riskrouter-gpu-event|1|" + lease_digest + "|" + session_ref + "|" + event + "|" + model_digest))
 *
 * A checker, given the receipts, the tokens and the vendor's key set, sees: every event names this lease and this model,
 * falls inside the lease's window by the log's own time, carries a token signed by the vendor's key with this event's
 * nonce and a passing result, and the events come in order (a session ends after it starts, nothing after the release).
 *
 * What it does not show: that the GPU's memory was wiped at the end. No vendor attests that today; the end-of-session
 * attestation shows the GPU was still in confidential-computing mode then, nothing more. Nor that weights never ran on
 * hardware that was not attested, which no record can show. Tested with tokens signed by keys we generated in the
 * vendor's format, not yet with a real GPU's.
 *
 * Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';
import { verifyJwt, eatNonce, nrasParts } from './inference.mjs';

export const LEASE_KIND = 'ai.weights-lease';
export const EVENT_KIND = 'ai.gpu-event';
export const EVENTS = ['load', 'session-start', 'session-end', 'release'];
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const sha = (v) => crypto.createHash('sha256').update(typeof v === 'string' ? Buffer.from(v, 'utf8') : Buffer.from(v)).digest('hex');
const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');

export function leaseRecord({ leaseRef, modelDigest, lessorRef, lesseeRef, termsDigest, notBefore, notAfter, recordId }) {
  if (![leaseRef, lessorRef, lesseeRef].every((r) => REF.test(r || ''))) throw new Error('leaseRef, lessorRef and lesseeRef are references, never names');
  if (!DIGEST.test(modelDigest || '') || !DIGEST.test(termsDigest || '')) throw new Error('modelDigest (modelDigest() over the weights) and termsDigest are 64 hex');
  if (!(new Date(notBefore) < new Date(notAfter))) throw new Error('the lease runs from notBefore to notAfter');
  return { kind: LEASE_KIND, record_id: recordId || `lease-${leaseRef}`, lease_ref: leaseRef, model_digest: modelDigest, lessor_ref: lessorRef,
    lessee_ref: lesseeRef, terms_digest: termsDigest, not_before: iso(notBefore), not_after: iso(notAfter) };
}

/** The nonce to request the attestation for one event with. */
export const eventNonce = ({ leaseDigest, sessionRef, event, modelDigest }) => sha(`riskrouter-gpu-event|1|${leaseDigest}|${sessionRef}|${event}|${modelDigest}`);

export function eventRecord({ leaseDigest, leaseRef, modelDigest, sessionRef, event, attestationToken, at = new Date(), recordId }) {
  if (!EVENTS.includes(event)) throw new Error(`event is one of ${EVENTS.join(', ')}`);
  if (!DIGEST.test(leaseDigest || '') || !REF.test(sessionRef || '')) throw new Error('leaseDigest (the sealed lease\'s record digest) and sessionRef are required');
  if (attestationToken == null) throw new Error('an event carries the attestation requested with eventNonce()');
  return { kind: EVENT_KIND, record_id: recordId || `gpu-${sessionRef}-${event}`, lease_ref: leaseRef, lease_digest: leaseDigest, model_digest: modelDigest,
    session_ref: sessionRef, event, attestation_nonce: eventNonce({ leaseDigest, sessionRef, event, modelDigest }),
    attestation_digest: sha(String(attestationToken)), at: iso(at) };
}

/**
 * Check a lease file: { format: "riskrouter-weights-lease-file|1", lease: <bundle>, events: [<bundle>], tokens: { <event record digest>: token } }.
 * checkBundle(bundle) checks a receipt against the log (tools/conformance.mjs checkArtefact); jwks is the vendor's key set.
 */
export async function checkLease(doc, { checkBundle, jwks }) {
  const lines = [];
  const fail = (m) => [...lines, { failed: m }];
  if (doc?.format !== 'riskrouter-weights-lease-file|1') return fail('not a riskrouter-weights-lease-file|1');
  for (const l of await checkBundle(doc.lease || {})) lines.push(l.ok ? { ok: `lease: ${l.ok}` } : l.failed ? { failed: `lease: ${l.failed}` } : { skipped: `lease: ${l.skipped}` });
  const L = doc.lease?.record || {}, le = doc.lease?.proof?.entry || {};
  if (L.kind !== LEASE_KIND) return fail('the lease is not an ai.weights-lease');
  const events = [...(doc.events || [])].sort((a, b) => (a.proof?.entry?.leaf_index ?? 0) - (b.proof?.entry?.leaf_index ?? 0));
  const open = new Set();
  let released = false;
  for (const b of events) {
    for (const l of await checkBundle(b)) if (l.failed) lines.push({ failed: `event ${b.record?.record_id}: ${l.failed}` });
    const r = b.record || {}, e = b.proof?.entry || {};
    const tag = `${r.event} of session ${r.session_ref}`;
    const logTime = String(e.created_at || '').replace(/(\.\d+)?(Z|\+00:00)$/, 'Z');
    const why = r.kind !== EVENT_KIND ? 'is not an ai.gpu-event'
      : r.lease_digest !== le.record_digest ? 'names another lease'
        : r.model_digest !== L.model_digest ? 'names another model than the lease'
          : e.distributor_id !== le.distributor_id ? 'was sealed under another key than the lease'
            : !(e.leaf_index > le.leaf_index) ? 'was sealed before the lease'
              : logTime < L.not_before || logTime > L.not_after ? `was sealed at ${logTime}, outside the lease (${L.not_before} to ${L.not_after})`
                : released ? 'comes after the weights were released'
                  : r.event === 'session-end' && !open.has(r.session_ref) ? 'ends a session that never started'
                    : r.attestation_nonce !== eventNonce({ leaseDigest: le.record_digest, sessionRef: r.session_ref, event: r.event, modelDigest: L.model_digest }) ? 'carries another nonce than this event\'s' : null;
    if (why) { lines.push({ failed: `${tag} ${why}` }); continue; }
    const token = doc.tokens?.[e.record_digest];
    if (token == null || sha(String(token)) !== r.attestation_digest) { lines.push({ failed: `${tag}: its attestation token is missing or not the one sealed` }); continue; }
    if (!(eatNonce(token) || []).includes(r.attestation_nonce)) { lines.push({ failed: `${tag}: the token was issued for another nonce` }); continue; }
    if (jwks) {
      const { overall } = nrasParts(token);
      const v = verifyJwt(overall, jwks);
      if (!v.ok) { lines.push({ failed: `${tag}: the token's signature: ${v.reason}` }); continue; }
      if (v.claims['x-nvidia-overall-att-result'] !== true) { lines.push({ failed: `${tag}: the vendor's result is not a pass` }); continue; }
    }
    if (r.event === 'session-start') open.add(r.session_ref);
    if (r.event === 'session-end') open.delete(r.session_ref);
    if (r.event === 'release') released = true;
    lines.push({ ok: `${tag}: inside the lease, attested${jwks ? ' (vendor signature and pass checked)' : ''} with this event's nonce, at leaf ${e.leaf_index}` });
  }
  if (lines.some((l) => l.failed)) return lines;
  if (open.size) lines.push({ failed: `session${open.size === 1 ? '' : 's'} ${[...open].join(', ')} never ended` });
  else lines.push({ ok: `lease ${L.lease_ref}: ${events.length} attested event(s), every session closed${released ? ', weights released, nothing after' : ''}` });
  if (!jwks) lines.push({ skipped: 'the tokens\' signatures: pass the vendor\'s key set' });
  lines.push({ skipped: 'that memory was wiped at the end: no vendor attests it; the end attestation shows confidential mode was still on, nothing more' });
  return lines;
}
