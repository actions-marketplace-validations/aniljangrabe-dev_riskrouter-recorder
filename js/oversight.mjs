/**
 * oversight: human oversight bound to a passkey (docs/signed-oversight.md; AI Act Article 14(4)(d)).
 *
 * Three steps, all on your side; only salted digests reach the log:
 *
 *   1. enrol(recorder, { overseerRef, credentialId, publicKey, rpId })  once per person and passkey:
 *      seals an `ai.overseer-key` record (the reference, the credential's digest, the key's RFC 7638 thumbprint).
 *   2. Show the person the decision (already sealed; you hold its record_digest) and ask the browser for an assertion
 *      over challenge(decisionDigest, overseerRef, action), with userVerification: "required":
 *
 *        const assertion = await navigator.credentials.get({ publicKey: {
 *          challenge, rpId, allowCredentials: [{ type: 'public-key', id: credentialId }], userVerification: 'required' } });
 *
 *      The challenge names the decision, the person and what they did, so the signature fits nothing else.
 *   3. signOff(recorder, { ..., assertion }) seals an `ai.signed-oversight` record with the assertion's digest;
 *      oversightFile() bundles the three receipts, the assertion and the key as a `riskrouter-oversight|1` file that
 *      tools/oversight.mjs, the conformance suite and the Python verifier check offline.
 *
 * It shows that the holder of the enrolled passkey, with user verification (PIN or biometric), signed this verdict on
 * this sealed decision, and how long after the decision was sealed. It never shows that the person read or understood
 * the output, that the authenticator is a genuine device, or that nobody else held it.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';

export const OVERSIGHT_FORMAT = 'riskrouter-oversight|1';
export const ACTIONS = ['confirmed', 'overridden', 'reversed', 'not-used', 'stopped'];
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const b64u = (b) => Buffer.from(b).toString('base64url');
const iso = (d = new Date()) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

/** The 32 bytes the passkey signs: frozen, riskrouter-oversight|1. */
export function challenge(decisionDigest, overseerRef, action) {
  if (!/^[0-9a-f]{64}$/.test(decisionDigest)) throw new Error('decisionDigest is the sealed decision\'s record_digest');
  if (!REF.test(overseerRef || '')) throw new Error('overseerRef is a reference, never a name');
  if (!ACTIONS.includes(action)) throw new Error(`action is one of ${ACTIONS.join(', ')}`);
  return sha(Buffer.from(`riskrouter-oversight|1|${decisionDigest}|${overseerRef}|${action}`, 'utf8'));
}
export function thumbprint(jwk) {
  if (jwk?.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('the passkey is not an ES256 (P-256) key');
  return b64u(sha(Buffer.from(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`, 'utf8')));
}
const asB64u = (v) => (typeof v === 'string' ? v : b64u(Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : v)));
/** An assertion as the browser returns it (ArrayBuffers) or already base64url, in the file's shape. */
export function normaliseAssertion(a) {
  const r = a.response || a;
  return {
    credential_id: asB64u(a.rawId ?? a.credential_id ?? a.id), authenticator_data: asB64u(r.authenticatorData ?? r.authenticator_data),
    client_data_json: asB64u(r.clientDataJSON ?? r.client_data_json), signature: asB64u(r.signature)
  };
}
export const assertionDigest = (a) => sha(Buffer.from(`riskrouter-oversight-assertion|1|${a.authenticator_data}|${a.client_data_json}|${a.signature}`, 'utf8')).toString('hex');

/** The enrolment record of a person's passkey. publicKey: the credential's P-256 public key as a JWK. */
export function enrolmentRecord({ systemRef, overseerRef, credentialId, publicKey, rpId, enrolledAt = new Date(), recordId }) {
  if (!REF.test(overseerRef || '')) throw new Error('overseerRef is a reference, never a name');
  return {
    pack: 'ai-act', pack_version: 1, kind: 'ai.overseer-key', record_id: recordId || `ovk-${overseerRef}-${crypto.randomUUID().slice(0, 8)}`,
    system_ref: systemRef, overseer_ref: overseerRef, credential_ref: sha(Buffer.from(asB64u(credentialId), 'base64url')).toString('hex'),
    key_thumbprint: thumbprint(publicKey), rp_id: rpId, enrolled_at: iso(enrolledAt)
  };
}
export function enrol(recorder, o) { return recorder.record(enrolmentRecord(o)); }

/** The signed-oversight record for an assertion over challenge(decisionDigest, overseerRef, action). */
export function signedOversightRecord({ systemRef, decisionDigest, overseerRef, action, assertion, rpId, origin, actedAt = new Date(), recordId }) {
  const a = normaliseAssertion(assertion);
  const cd = JSON.parse(Buffer.from(a.client_data_json, 'base64url').toString('utf8'));
  if (cd.challenge !== b64u(challenge(decisionDigest, overseerRef, action))) throw new Error('the assertion was not made over this decision, person and action');
  return {
    pack: 'ai-act', pack_version: 1, kind: 'ai.signed-oversight', record_id: recordId || `ovs-${crypto.randomUUID()}`,
    system_ref: systemRef, decision_digest: decisionDigest, overseer_ref: overseerRef, action,
    credential_ref: sha(Buffer.from(a.credential_id, 'base64url')).toString('hex'), assertion_digest: assertionDigest(a),
    rp_id: rpId, origin, acted_at: iso(actedAt)
  };
}
export function signOff(recorder, o) { return recorder.record(signedOversightRecord(o)); }

/** The evidence file: three bundles (from recorder.bundle), the assertion and the key. */
export function oversightFile({ enrolment, decision, oversight, assertion, publicKey }) {
  const { kty, crv, x, y } = publicKey;
  return { format: OVERSIGHT_FORMAT, enrolment, decision, oversight, assertion: normaliseAssertion(assertion), public_key: { kty, crv, x, y } };
}
