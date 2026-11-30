/**
 * escrow: the records that make an escrow's history undisputable (docs/escrow-and-parametric.md).
 *
 * RiskRouter never holds money and never decides a release: a licensed bank, notary or escrow agent does. What it
 * fixes is the record. The agent seals the escrow's terms when it opens, then each release decision as it is made,
 * naming the terms' digest. Later, anyone given the receipts checks that every release followed the terms it names,
 * that releases never exceed the amount held, and in what order they were sealed. Amounts are integer cents.
 *
 *   escrow.terms    { escrow_ref, agreement_digest, currency, amount_cents, conditions_digest, escrow_agent_ref, opened_at }
 *   escrow.release  { escrow_ref, terms_digest, decision: released | returned | withheld, amount_cents, to_party_ref,
 *                     evidence_digests: [...], decided_by_ref, decided_at }
 *
 * The documents themselves (the agreement, the conditions, the evidence for a release) stay with the parties; only
 * their SHA-256 is in the records, and only the records' salted digests reach the log. Put an escrow's records in a
 * completeness chain (chain: `escrow:<escrow_ref>`) so a release left out shows as a gap.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';

const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const CURRENCY = /^[A-Z]{3}$/;
const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
export const sha256 = (v) => crypto.createHash('sha256').update(typeof v === 'string' ? Buffer.from(v, 'utf8') : Buffer.from(v)).digest('hex');

function check(cond, msg) { if (!cond) throw new Error(msg); }

export function escrowTerms({ escrowRef, agreementDigest, currency, amountCents, conditionsDigest, escrowAgentRef, openedAt = new Date(), recordId }) {
  check(REF.test(escrowRef || ''), 'escrowRef is your reference for the escrow, never a name');
  check(DIGEST.test(agreementDigest || '') && DIGEST.test(conditionsDigest || ''), 'agreementDigest and conditionsDigest are SHA-256 hex of the documents');
  check(CURRENCY.test(currency || ''), 'currency is an ISO 4217 code');
  check(Number.isSafeInteger(amountCents) && amountCents > 0, 'amountCents is a positive whole number of cents');
  check(REF.test(escrowAgentRef || ''), 'escrowAgentRef is the licensed agent\'s reference');
  return { kind: 'escrow.terms', record_id: recordId || `escrow-${escrowRef}-terms`, escrow_ref: escrowRef, agreement_digest: agreementDigest,
    currency, amount_cents: amountCents, conditions_digest: conditionsDigest, escrow_agent_ref: escrowAgentRef, opened_at: iso(openedAt) };
}

export const DECISIONS = ['released', 'returned', 'withheld'];

export function escrowRelease({ escrowRef, termsDigest, decision, amountCents, toPartyRef, evidenceDigests = [], decidedByRef, decidedAt = new Date(), recordId }) {
  check(REF.test(escrowRef || ''), 'escrowRef is required');
  check(DIGEST.test(termsDigest || ''), 'termsDigest is the record digest of the sealed escrow.terms');
  check(DECISIONS.includes(decision), `decision is one of ${DECISIONS.join(', ')}`);
  check(Number.isSafeInteger(amountCents) && amountCents >= 0 && (decision === 'withheld' || amountCents > 0), 'amountCents is whole cents, more than zero unless withheld');
  check(decision === 'withheld' || REF.test(toPartyRef || ''), 'toPartyRef names who receives it');
  check(Array.isArray(evidenceDigests) && evidenceDigests.every((d) => DIGEST.test(d)), 'evidenceDigests are SHA-256 hex');
  check(REF.test(decidedByRef || ''), 'decidedByRef is the agent\'s reference for who decided');
  return { kind: 'escrow.release', record_id: recordId || `escrow-${escrowRef}-${crypto.randomUUID().slice(0, 8)}`, escrow_ref: escrowRef, terms_digest: termsDigest,
    decision, amount_cents: amountCents, ...(decision === 'withheld' ? {} : { to_party_ref: toPartyRef }), evidence_digests: evidenceDigests,
    decided_by_ref: decidedByRef, decided_at: iso(decidedAt) };
}

/** The file an arbitrator checks: the terms' receipt and every release's. */
export async function escrowFile(recorder, { terms, releases }) {
  return { format: 'riskrouter-escrow-file|1', terms: await recorder.bundle(terms), releases: await Promise.all(releases.map((d) => recorder.bundle(d))) };
}
