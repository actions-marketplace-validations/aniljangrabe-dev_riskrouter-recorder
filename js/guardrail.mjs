/**
 * guardrail: seal what a semantic guardrail computed, at the moment it ran (docs/guardrails.md).
 *
 * A guardrail that compares an AI output's embedding with approved (or forbidden) reference embeddings decides
 * "within bounds" or "outside". After an incident, the question is what it computed then, not what it would compute
 * today. guardrailCheck() seals an `ai.guardrail-check` record holding: the output's digest, the embedding model's
 * digest, a salted commitment to the output's embedding (quantised to integers), the reference set's digest, the
 * similarity score, the threshold, the direction and the result. The prompt is never part of it.
 *
 * Later, given the embedding and its salt (the "opening", kept by you) and the reference vectors, anyone can recompute
 * the score and the result in integer arithmetic, with tools/guardrail.mjs or the Python verifier, and see they are the
 * ones sealed before any dispute. Frozen (docs/guardrails.md, vector `guardrail`):
 *
 *   quantise          round(x * 10000) for each component, a safe integer
 *   embedding digest  SHA-256(UTF-8("riskrouter-embedding|1|" + salt_hex + "|" + components joined by ","))
 *   reference set     SHA-256(UTF-8("riskrouter-reference-set|1\n" + for each reference in order: ref + "|" + components joined by "," + "\n"))
 *   score_bp          trunc(10000 * dot(a, b) / isqrt(|a|^2 * |b|^2)), in BigInt, the highest over the references;
 *                     "at-least" needs it at or above the threshold (near an approved reference), "at-most" at or
 *                     below it (away from every forbidden reference)
 *
 * It shows what the guardrail computed and that it was fixed at the time. It never shows that the embedding captures
 * the output's meaning, that the embedding model produced exactly this vector (models are not bit-reproducible across
 * hardware), or that an output within bounds was harmless.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';

export const CHECK_FORMAT = 'riskrouter-guardrail-check|1';
export const SCALE = 10000;
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

export function quantise(vector) {
  if (!Array.isArray(vector) || !vector.length) throw new Error('an embedding is a non-empty list of numbers');
  return vector.map((x) => {
    const q = Math.round(Number(x) * SCALE);
    if (!Number.isSafeInteger(q)) throw new Error('an embedding component is not a finite number of a usable size');
    return q === 0 ? 0 : q;
  });
}
export const embeddingDigest = (ints, saltHex) => sha(`riskrouter-embedding|1|${saltHex}|${ints.join(',')}`);
export const referenceSetDigest = (refs) => sha(`riskrouter-reference-set|1\n${refs.map((r) => `${r.ref}|${r.vector.join(',')}\n`).join('')}`);

function isqrt(n) {
  if (n < 0n) throw new Error('negative');
  if (n < 2n) return n;
  let x = BigInt(Math.floor(Math.sqrt(Number(n))));
  while (x * x > n) x -= 1n;
  while ((x + 1n) * (x + 1n) <= n) x += 1n;
  return x;
}
/** Cosine similarity in basis points (-10000..10000), exact. */
export function scoreBp(a, b) {
  if (a.length !== b.length) throw new Error('the vectors are of different lengths');
  let dot = 0n, na = 0n, nb = 0n;
  for (let i = 0; i < a.length; i++) { const x = BigInt(a[i]), y = BigInt(b[i]); dot += x * y; na += x * x; nb += y * y; }
  const den = isqrt(na * nb);
  if (den === 0n) throw new Error('a zero vector has no direction');
  return Number((BigInt(SCALE) * dot) / den);
}
/** The best score over the references, and which one. */
export function bestScore(ints, refs) {
  let best = null;
  for (const r of refs) { const s = scoreBp(ints, r.vector); if (!best || s > best.score_bp) best = { score_bp: s, ref: r.ref }; }
  return best;
}

/**
 * Compute and build the record. embedding: the output's embedding (floats); references: [{ ref, vector }] (floats);
 * direction: "at-least" (must be near an approved reference) or "at-most" (must stay away from forbidden ones).
 * Returns { record, opening, references } — keep the opening (embedding and salt) and the quantised references.
 */
export function guardrailCheck({ systemRef, policyRef, outputDigest, embeddingModelDigest, embedding, references, thresholdBp, direction = 'at-least', checkedAt = new Date(), recordId }) {
  if (!REF.test(systemRef || '') || !REF.test(policyRef || '')) throw new Error('systemRef and policyRef are references');
  for (const d of [outputDigest, embeddingModelDigest]) if (!/^[0-9a-f]{64}$/.test(d || '')) throw new Error('outputDigest and embeddingModelDigest are SHA-256 hex');
  if (!['at-least', 'at-most'].includes(direction)) throw new Error('direction is at-least or at-most');
  if (!Number.isSafeInteger(thresholdBp) || thresholdBp < -SCALE || thresholdBp > SCALE) throw new Error('thresholdBp is a whole number from -10000 to 10000');
  if (!Array.isArray(references) || !references.length || references.some((r) => !REF.test(r.ref || ''))) throw new Error('references are [{ ref, vector }], at least one');
  const ints = quantise(embedding);
  const refs = references.map((r) => ({ ref: r.ref, vector: quantise(r.vector) }));
  const salt_hex = crypto.randomBytes(16).toString('hex');
  const best = bestScore(ints, refs);
  const within = direction === 'at-least' ? best.score_bp >= thresholdBp : best.score_bp <= thresholdBp;
  const record = {
    pack: 'ai-act', pack_version: 1, kind: 'ai.guardrail-check', record_id: recordId || `grd-${crypto.randomUUID()}`, system_ref: systemRef, policy_ref: policyRef,
    output_digest: outputDigest, embedding_model_digest: embeddingModelDigest, embedding_digest: embeddingDigest(ints, salt_hex), dimensions: ints.length,
    reference_set_digest: referenceSetDigest(refs), references: refs.length, nearest_ref: best.ref, score_bp: best.score_bp,
    threshold_bp: thresholdBp, direction, result: within ? 'within' : 'outside', checked_at: new Date(checkedAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
  };
  return { record, opening: { embedding: ints, salt_hex }, references: refs };
}

/** The file an auditor checks: the record's receipt, the opening and the references. */
export const checkFile = ({ bundle, opening, references }) => ({ format: CHECK_FORMAT, bundle, opening, references });
