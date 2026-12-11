/**
 * parametric: the records that let anyone recompute a parametric trigger (docs/escrow-and-parametric.md).
 *
 * In parametric cover, a payout follows an index (rainfall, wind speed, an earthquake's magnitude, a flight's delay)
 * crossing a threshold. RiskRouter is not the insurer, never decides the trigger and never pays: the licensed insurer
 * does. What it fixes is the evidence. The insurer seals the trigger's terms when the policy starts, each observation
 * of the index as it arrives (with the digest of the raw data file it came from), and its evaluation, naming the terms
 * and the observations it used. Later, anyone given the receipts recomputes the result from the sealed observations
 * and the sealed terms, and sees each observation was sealed before the evaluation that used it.
 *
 *   parametric.terms        { policy_ref, index_ref, unit, aggregate: max | min | sum, op: ge | le, threshold,
 *                             window_from, window_to, insurer_ref }
 *   parametric.observation  { policy_ref, index_ref, source_ref, source_digest, value, unit, observed_at }
 *   parametric.evaluation   { policy_ref, terms_digest, observation_digests: [...], value, triggered, evaluated_by_ref, evaluated_at }
 *
 * Values are whole numbers in the stated unit (tenths of a millimetre, centi-knots): never a float.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const UNIT = /^[A-Za-z0-9._/%-]{1,32}$/;
const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
function check(cond, msg) { if (!cond) throw new Error(msg); }

export const AGGREGATES = ['max', 'min', 'sum'];
export const OPS = ['ge', 'le'];

export function parametricTerms({ policyRef, indexRef, unit, aggregate, op, threshold, windowFrom, windowTo, insurerRef, recordId }) {
  check(REF.test(policyRef || '') && REF.test(indexRef || '') && REF.test(insurerRef || ''), 'policyRef, indexRef and insurerRef are references, never names');
  check(UNIT.test(unit || ''), 'unit names the whole-number unit, such as mm10 or knots');
  check(AGGREGATES.includes(aggregate) && OPS.includes(op), `aggregate is ${AGGREGATES.join('|')}, op is ${OPS.join('|')}`);
  check(Number.isSafeInteger(threshold), 'threshold is a whole number in the unit');
  check(new Date(windowFrom) < new Date(windowTo), 'the window runs from windowFrom to windowTo');
  return { kind: 'parametric.terms', record_id: recordId || `pt-${policyRef}`, policy_ref: policyRef, index_ref: indexRef, unit, aggregate, op, threshold,
    window_from: iso(windowFrom), window_to: iso(windowTo), insurer_ref: insurerRef };
}

export function parametricObservation({ policyRef, indexRef, sourceRef, sourceDigest, value, unit, observedAt, recordId }) {
  check(REF.test(policyRef || '') && REF.test(indexRef || '') && REF.test(sourceRef || ''), 'policyRef, indexRef and sourceRef are required');
  check(DIGEST.test(sourceDigest || ''), 'sourceDigest is SHA-256 hex of the raw data file the value was read from');
  check(Number.isSafeInteger(value), 'value is a whole number in the unit');
  check(UNIT.test(unit || ''), 'unit is required');
  return { kind: 'parametric.observation', record_id: recordId || `po-${policyRef}-${iso(observedAt)}`, policy_ref: policyRef, index_ref: indexRef,
    source_ref: sourceRef, source_digest: sourceDigest, value, unit, observed_at: iso(observedAt) };
}

/** The aggregate and the trigger, exactly as a checker recomputes them. */
export function evaluate(terms, observations) {
  const vals = observations.map((o) => o.value);
  const value = terms.aggregate === 'max' ? Math.max(...vals) : terms.aggregate === 'min' ? Math.min(...vals) : vals.reduce((a, b) => a + b, 0);
  return { value, triggered: terms.op === 'ge' ? value >= terms.threshold : value <= terms.threshold };
}

export function parametricEvaluation({ terms, termsDigest, observations, observationDigests, evaluatedByRef, evaluatedAt = new Date(), recordId }) {
  check(DIGEST.test(termsDigest || '') && observationDigests.length === observations.length && observationDigests.every((d) => DIGEST.test(d)), 'name the sealed terms and observations by their record digests');
  check(observations.length > 0, 'an evaluation uses at least one observation');
  check(REF.test(evaluatedByRef || ''), 'evaluatedByRef is required');
  const { value, triggered } = evaluate(terms, observations);
  return { kind: 'parametric.evaluation', record_id: recordId || `pe-${terms.policy_ref}-${iso(evaluatedAt)}`, policy_ref: terms.policy_ref, terms_digest: termsDigest,
    observation_digests: observationDigests, value, triggered, evaluated_by_ref: evaluatedByRef, evaluated_at: iso(evaluatedAt) };
}

/** The file anyone checks: the terms', the observations' and the evaluation's receipts. */
export async function parametricFile(recorder, { terms, observations, evaluation }) {
  return { format: 'riskrouter-parametric-file|1', terms: await recorder.bundle(terms),
    observations: await Promise.all(observations.map((d) => recorder.bundle(d))), evaluation: await recorder.bundle(evaluation) };
}
