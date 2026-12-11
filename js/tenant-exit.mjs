/**
 * tenant-exit: hand a leaving customer its whole history (docs/tenant-exit.md; DORA Article 28(8)).
 *
 * Seal each customer's records in a chain of its own (recorder.record(rec, { chain: 'tenant:<ref>' }), with a
 * chainSecret), and when the customer leaves:
 *
 *   const file = await exportTenant(recorder, { chain: 'tenant:acme', tenantRef: 'acme' });
 *
 * gives a `riskrouter-tenant-exit|1` file: the log's signed statement of that chain and a full receipt for every
 * position. It refuses to export a history it cannot show completely. The new provider then seals
 * continuationRecord(file) in its own log, and attachContinuation(file, bundle) adds that receipt to the file, so the
 * history continues there without a gap. tools/tenant-exit.mjs and the Python verifier check it offline.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';
import { recordDigest } from './recorder.mjs';

export const EXIT_FORMAT = 'riskrouter-tenant-exit|1';
const REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

function chainPayload({ chain_tag, length, head, from, to, links_digest }) {
  return ['riskrouter-evidence-chain', 'v1', chain_tag, String(length), String(head.tree_size), head.root_hash, head.timestamp, String(from), String(to), links_digest].join('|');
}
const finalPage = (pages) => pages.find((p) => p.to === p.length) || pages.at(-1);

/** The exit file for one tenant's chain; throws if any position cannot be shown. */
export async function exportTenant(recorder, { chain, tenantRef, now = new Date() }) {
  if (!REF.test(tenantRef || '')) throw new Error('tenantRef is a reference, never a name');
  const comp = await recorder.completeness(chain);
  const byDigest = new Map(comp.records.map((r) => [recordDigest(r.salt_hex, r.record), r]));
  const links = comp.chain.flatMap((p) => p.links || []);
  const last = finalPage(comp.chain);
  if (links.length !== last.length) throw new Error(`the statement lists ${links.length} of ${last.length} position(s); fetch every page`);
  const receipts = [];
  for (const l of links.sort((a, b) => a.chain_seq - b.chain_seq)) {
    if (!byDigest.has(l.record_digest)) throw new Error(`position ${l.chain_seq} is not in this journal: the history cannot be handed over complete`);
    receipts.push(await recorder.bundle(l.record_digest));
  }
  return { format: EXIT_FORMAT, tenant_ref: tenantRef, chain_tag: last.chain_tag, exported_at: new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z'), chain: comp.chain, receipts };
}

/** The record the new provider seals in its log: where the old history ended. */
export function continuationRecord(exitFile, { recordId } = {}) {
  const p = finalPage(Array.isArray(exitFile.chain) ? exitFile.chain : [exitFile.chain]);
  return {
    kind: 'tenant.continuation', record_id: recordId || `cont-${exitFile.tenant_ref}-${crypto.randomUUID().slice(0, 8)}`, tenant_ref: exitFile.tenant_ref,
    from_chain_tag: p.chain_tag, from_length: p.length, from_last_record_digest: (p.links || []).at(-1)?.record_digest ?? null,
    from_tree_size: Number(p.head.tree_size), from_root_hash: p.head.root_hash,
    from_statement_digest: crypto.createHash('sha256').update(chainPayload(p), 'utf8').digest('hex')
  };
}

/** The exit file with the new log's receipt for the continuation. */
export const attachContinuation = (exitFile, bundle) => ({ ...exitFile, continuation: bundle });
