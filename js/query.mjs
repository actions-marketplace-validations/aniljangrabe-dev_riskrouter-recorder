/**
 * query: compile a supervisor's question into a dossier that answers it over a whole chain, showing only the fields
 * the question needs (docs/query-dossier.md).
 *
 *   const recorder = createRecorder({ ..., chainSecret, disclosureSecret });   // records kept field-sealed
 *   recorder.record(decision, { chain: 'credit-decisions' });
 *   ...
 *   const d = await compileDossier(recorder, { chain: 'credit-decisions',
 *     query: 'where kind = credit.decision and outcome = declined and decided_at between 2026-01-01T00:00:00Z and 2026-03-31T23:59:59Z require human_involved = true' });
 *
 * gives a riskrouter-query-dossier|1: the log's signed statement of the chain, one disclosure per position showing only
 * the fields the query names, and the answer. tools/query.mjs and the Python verifier recompute the answer from the
 * disclosures and refuse a dossier that hides a position, shows a field the query does not need, or misstates the
 * answer. It refuses to compile when a position of the chain is not in this journal.
 *
 * The query language: conditions joined by "and", after "where" (which records the question is about) and "require"
 * (what each of them must meet): field = v, != v, < v, <= v, > v, >= v, between a and b, in (a, b), exists, missing.
 * Values are "quoted strings", whole numbers, true, false, null, or bare words. Strings compare in code-unit order, so
 * UTC timestamps written the same way compare as times.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';
import { canonicalRecord } from './recorder.mjs';

export const DOSSIER_FORMAT = 'riskrouter-query-dossier|1';
const OPS = ['eq', 'ne', 'lt', 'le', 'gt', 'ge', 'between', 'in', 'exists'];

/** Parse the text form into { where, require }. */
export function parseQuery(text) {
  const toks = String(text).match(/"(?:[^"\\]|\\.)*"|<=|>=|!=|[=<>(),]|[^\s=<>!(),"]+/g) || [];
  let i = 0;
  const next = () => toks[i++];
  const value = () => {
    const t = next();
    if (t === undefined) throw new Error('a value is missing');
    if (t.startsWith('"')) return JSON.parse(t);
    if (t === 'true' || t === 'false') return t === 'true';
    if (t === 'null') return null;
    if (/^-?\d+$/.test(t) && Number.isSafeInteger(Number(t))) return Number(t);
    return t;
  };
  const cond = () => {
    const field = next(), op = next();
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(field || '')) throw new Error(`${field} is not a field name`);
    const map = { '=': 'eq', '!=': 'ne', '<': 'lt', '<=': 'le', '>': 'gt', '>=': 'ge' };
    if (map[op]) return { field, op: map[op], value: value() };
    if (op === 'between') { const a = value(); if (next() !== 'and') throw new Error('between a and b'); return { field, op: 'between', value: [a, value()] }; }
    if (op === 'in') { if (next() !== '(') throw new Error('in ( a, b )'); const vs = [value()]; while (toks[i] === ',') { i++; vs.push(value()); } if (next() !== ')') throw new Error('in ( a, b )'); return { field, op: 'in', value: vs }; }
    if (op === 'exists') return { field, op: 'exists', value: true };
    if (op === 'missing') return { field, op: 'exists', value: false };
    throw new Error(`unknown operator ${op}`);
  };
  const out = { where: [], require: [] };
  let into = null;
  while (i < toks.length) {
    const t = next();
    if (t === 'where' || t === 'require') { into = out[t]; into.push(cond()); } else if (t === 'and' && into) into.push(cond()); else throw new Error(`unexpected ${t}`);
  }
  return out;
}

const same = (a, b) => canonicalRecord({ v: a }) === canonicalRecord({ v: b });
const cmp = (a, b) => (typeof a === typeof b && (typeof a === 'string' || typeof a === 'number') ? (a < b ? -1 : a > b ? 1 : 0) : null);
function holds(c, rec) {
  const has = Object.hasOwn(rec, c.field);
  if (c.op === 'exists') return has === c.value;
  if (!has) return false;
  const v = rec[c.field];
  if (c.op === 'eq') return same(v, c.value);
  if (c.op === 'ne') return !same(v, c.value);
  if (c.op === 'in') return c.value.some((x) => same(v, x));
  if (c.op === 'between') { const lo = cmp(v, c.value[0]), hi = cmp(v, c.value[1]); return lo !== null && hi !== null && lo >= 0 && hi <= 0; }
  const r = cmp(v, c.value);
  return r !== null && ({ lt: r < 0, le: r <= 0, gt: r > 0, ge: r >= 0 })[c.op];
}

/** The dossier for a query over one chain of field-sealed records. */
export async function compileDossier(recorder, { chain, query, now = new Date() }) {
  const q = typeof query === 'string' ? parseQuery(query) : { where: query.where || [], require: query.require || [] };
  for (const c of [...q.where, ...q.require]) if (!OPS.includes(c.op)) throw new Error(`unknown operator ${c.op}`);
  const names = [...new Set([...q.where, ...q.require].map((c) => c.field))].sort();
  const comp = await recorder.completeness(chain);
  const links = comp.chain.flatMap((p) => p.links || []).sort((a, b) => a.chain_seq - b.chain_seq);
  const length = (comp.chain.find((p) => p.to === p.length) || comp.chain.at(-1)).length;
  if (links.length !== length) throw new Error(`the statement lists ${links.length} of ${length} position(s); fetch every page`);
  const positions = [];
  const failing = [];
  let matching = 0;
  for (const l of links) {
    const look = recorder.lookup(l.record_digest);
    if (!look) throw new Error(`position ${l.chain_seq} is not in this journal: the dossier could not show every position`);
    const d = await recorder.disclose(l.record_digest, names);
    positions.push(d);
    const rec = Object.fromEntries(Object.entries(d.disclosed).map(([k, v]) => [k, v.value]));
    if (q.where.every((c) => holds(c, rec))) { matching++; if (!q.require.every((c) => holds(c, rec))) failing.push(l.chain_seq); }
  }
  const query_digest = crypto.createHash('sha256').update(canonicalRecord(q), 'utf8').digest('hex');
  return {
    format: DOSSIER_FORMAT, query: q, ...(typeof query === 'string' ? { query_text: query } : {}), query_digest,
    compiled_at: new Date(now).toISOString().replace(/\.\d{3}Z$/, 'Z'), chain: comp.chain, positions,
    answer: { population: length, matching, meeting_requirement: matching - failing.length, failing_positions: failing }
  };
}
