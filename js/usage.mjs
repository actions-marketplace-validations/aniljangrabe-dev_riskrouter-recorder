#!/usr/bin/env node
/**
 * usage: evidence of how often a retrieval system used each rights holder's content (docs/rag-usage.md).
 *
 * When a RAG system hands a model passages, retrievalRecord() (inference.mjs) seals what was handed over. For a licence
 * that pays per use, each rights holder also needs to know how many of those retrievals used their content, and to be
 * able to rely on the count. recordUsage() seals one `ai.usage` record per source a retrieval used, in that source's own
 * completeness chain (usage:<source_ref>): the source, the retrieval record's digest, how many of its passages came from
 * the source, and when. usageReport() gives the holder a `riskrouter-usage-report|1`: the log's blind statement of their
 * chain (every position, no place or time in the log) and every record in it. They count their uses and see the log
 * holds no other for them; nothing about any other holder, and no passage or query, is in it.
 *
 * It is evidence for a count, never a payment, an invoice or a price: what a use is worth, and paying for it, stay
 * between the parties (rules 2, 11 and 14). It shows the uses that were recorded in the chain; that a retrieval which
 * used the content was recorded at all is what an auditor checks with checkUsageCoverage(), given the retrieval records.
 * It does not show that the model relied on the passages.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';

export const KIND = 'ai.usage';
export const REPORT_FORMAT = 'riskrouter-usage-report|1';
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
export const usageChain = (sourceRef) => `usage:${sourceRef}`;

/**
 * Seal the uses one retrieval made. retrievalDigest: the record_digest of its ai.retrieval record. sources: { source_ref:
 * passages used }. The recorder needs a chainSecret. Returns [{ source_ref, record_digest }].
 */
export function recordUsage(recorder, { retrievalDigest, sources, usedAt = new Date() }) {
  if (!DIGEST.test(retrievalDigest || '')) throw new Error('retrievalDigest is the 64-hex record_digest of the ai.retrieval record');
  const out = [];
  for (const [source_ref, passages] of Object.entries(sources || {}).sort()) {
    if (!REF.test(source_ref)) throw new Error(`source ${JSON.stringify(source_ref)} is not a reference (letters, digits and . _ : / - only; never a name)`);
    if (!Number.isSafeInteger(passages) || passages < 1) throw new Error('passages per source is a whole number of at least 1');
    const record = { kind: KIND, record_id: `use-${crypto.randomUUID()}`, source_ref, retrieval_digest: retrievalDigest, passages, used_at: iso(usedAt) };
    out.push({ source_ref, record_digest: recorder.record(record, { kind: KIND, chain: usageChain(source_ref) }).record_digest });
  }
  return out;
}

/** What a rights holder receives: the blind statement of their usage chain and every record in it. */
export async function usageReport(recorder, sourceRef) {
  const bundle = await recorder.blindCompleteness(usageChain(sourceRef));
  return { format: REPORT_FORMAT, source_ref: sourceRef, bundle };
}

/**
 * For an auditor given every retrieval and the sources each used ({ record_digest, sources: { source_ref: n } }), and
 * the holders' reports: every use of every source is in that source's report, and no report holds a use of a retrieval
 * not given. Lines of { ok | failed }.
 */
export function checkUsageCoverage(retrievals, reports) {
  const bySource = new Map(reports.map((r) => [r.source_ref, new Map(r.bundle.records.map(({ record }) => [record.retrieval_digest, record.passages]))]));
  const known = new Set(retrievals.map((r) => r.record_digest));
  for (const r of retrievals) {
    for (const [s, n] of Object.entries(r.sources || {})) {
      const got = bySource.get(s)?.get(r.record_digest);
      if (got === undefined) return [{ failed: `retrieval ${r.record_digest.slice(0, 12)}… used ${s}, and ${s}'s report does not hold it` }];
      if (got !== n) return [{ failed: `retrieval ${r.record_digest.slice(0, 12)}… used ${n} passage(s) of ${s}; its report says ${got}` }];
    }
  }
  for (const [s, uses] of bySource) for (const d of uses.keys()) if (!known.has(d)) return [{ failed: `${s}'s report holds a use of a retrieval that was not given (${d.slice(0, 12)}…)` }];
  return [{ ok: `every use of every source by the ${retrievals.length} retrieval(s) given is in that source's report, and no report holds another` }];
}
