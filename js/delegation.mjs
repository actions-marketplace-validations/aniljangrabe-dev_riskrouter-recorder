#!/usr/bin/env node
/**
 * delegation: which agent, under whose instruction, was allowed to make this tool call
 * (docs/delegation.md).
 *
 * In a network of agents, a person or an orchestrating agent delegates a task to an agent,
 * which may delegate part of it again, until one of them calls a tool: a payment, a file
 * write, an external MCP server. Each delegation is a small token signed by the one who
 * delegates; each tool call is a statement signed by the agent that made it, naming the
 * delegation it acted under and the digests of what it sent and what came back. A checker
 * walks from the call back to a root it trusts and verifies every signature, that each
 * link was handed down by the agent the link above it named, that the scope of tools only
 * narrows, and that every step happened inside its time window. Sealing each token's and
 * each call's digest in the log fixes when each existed, so none can be made up afterwards.
 *
 * Frozen (spec-vectors.json, `delegation`):
 *   agent id      the first 16 hex of SHA-256(UTF-8(JSON [x, y])) of the agent's P-256 key, as for signed entries
 *   delegation    { "format": "riskrouter-delegation|1", "parent": <64-hex digest of the parent delegation> or "root",
 *                   "issuer", "issuer_key", "subject", "intent_digest", "scope": [tool names, sorted, unique],
 *                   "depth", "issued_at", "not_after", "signature" }
 *   tool call     { "format": "riskrouter-tool-call|1", "delegation": <digest>, "agent", "agent_key", "tool",
 *                   "arguments_digest", "result_digest", "called_at", "signature" }
 *   signature     ECDSA P-256 / SHA-256, raw r||s, base64, over UTF-8(RFC 8785 of the object without "signature")
 *   digest        SHA-256(UTF-8(RFC 8785 of the whole object, signature included))
 *
 * What it shows, and what it does not: that each step was signed by the key it names, in a
 * chain that starts at a root you trust. Not that an agent's key was not stolen, not that the
 * agent did what the intent asked, and not that a call made with no statement never happened.
 * The intent itself, the arguments and the result never leave you: only their digests are in
 * the tokens, and only the tokens' digests reach the log.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';
import { canonicalRecord } from './recorder.mjs';

export const DELEGATION_FORMAT = 'riskrouter-delegation|1';
export const TOOL_CALL_FORMAT = 'riskrouter-tool-call|1';
const DIGEST = /^[0-9a-f]{64}$/;
const AGENT = /^[0-9a-f]{16}$/;
const TOOL = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const MAX_DEPTH = 32;

const sha = (data) => crypto.createHash('sha256').update(typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data)).digest('hex');
const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
const unsigned = (o) => { const { signature, ...rest } = o; return rest; };
const publicJwk = (k) => ({ kty: 'EC', crv: 'P-256', x: k.x, y: k.y });

/** An agent's id from its public key (as a distributor's signing key id is derived). */
export function agentId(jwk) {
  return sha(JSON.stringify([jwk.x, jwk.y])).slice(0, 16);
}
/** A new agent key: { id, publicKey (JWK), privateKey (KeyObject) }. Keep the private key with the agent. */
export function newAgent() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicJwk(publicKey.export({ format: 'jwk' }));
  return { id: agentId(jwk), publicKey: jwk, privateKey };
}
/** The digest that names a delegation or a tool call (signature included). */
export const digestOf = (obj) => sha(canonicalRecord(obj));
/** The digest of any bytes or text: an instruction, a tool's arguments, a tool's response. */
export const contentDigest = (v) => sha(typeof v === 'string' ? v : Buffer.isBuffer(v) ? v : JSON.stringify(v));

function sign(obj, privateKey) {
  const sig = crypto.sign('sha256', Buffer.from(canonicalRecord(obj), 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return { ...obj, signature: sig.toString('base64') };
}
function verifySig(obj, jwk) {
  try {
    const key = crypto.createPublicKey({ key: publicJwk(jwk), format: 'jwk' });
    const sig = Buffer.from(String(obj.signature || ''), 'base64');
    return sig.length === 64 && crypto.verify('sha256', Buffer.from(canonicalRecord(unsigned(obj)), 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}

/**
 * Delegate: the issuer (a person's or an agent's key) hands a subject agent a task.
 * parent is the delegation the issuer itself acts under, or null for a root.
 */
export function delegate({ issuer, subject, parent = null, intent, scope, notAfter, issuedAt = new Date() }) {
  const tools = [...new Set(scope)].sort();
  if (!tools.length || !tools.every((t) => TOOL.test(t))) throw new Error('scope lists the tools allowed, each a short name');
  if (parent) {
    if (parent.subject !== issuer.id) throw new Error('only the subject of the parent delegation can delegate under it');
    const outside = tools.filter((t) => !parent.scope.includes(t));
    if (outside.length) throw new Error(`the parent delegation does not allow ${outside.join(', ')}`);
  }
  const token = {
    format: DELEGATION_FORMAT,
    parent: parent ? digestOf(parent) : 'root',
    issuer: issuer.id, issuer_key: issuer.publicKey,
    subject: typeof subject === 'string' ? subject : subject.id,
    intent_digest: DIGEST.test(intent || '') ? intent : contentDigest(intent),
    scope: tools,
    depth: parent ? parent.depth + 1 : 0,
    issued_at: iso(issuedAt), not_after: iso(notAfter)
  };
  if (token.depth > MAX_DEPTH) throw new Error(`a chain is at most ${MAX_DEPTH} deep`);
  return sign(token, issuer.privateKey);
}

/** The signed statement of one tool call, made by the agent under a delegation. */
export function toolCall({ agent, delegation, tool, args, result, calledAt = new Date() }) {
  return sign({
    format: TOOL_CALL_FORMAT, delegation: digestOf(delegation),
    agent: agent.id, agent_key: agent.publicKey, tool,
    arguments_digest: contentDigest(args ?? ''), result_digest: contentDigest(result ?? ''),
    called_at: iso(calledAt)
  }, agent.privateKey);
}

/** The records to seal for a delegation and a tool call (pack ai-act): digests and agent ids only. */
export function delegationRecord(token, systemRef) {
  return { pack: 'ai-act', pack_version: 1, kind: 'ai.delegation', record_id: `dlg-${digestOf(token).slice(0, 16)}`,
    system_ref: systemRef, token_digest: digestOf(token), ...(token.parent === 'root' ? {} : { parent_digest: token.parent }),
    issuer_agent: token.issuer, subject_agent: token.subject, depth: token.depth, issued_at: token.issued_at };
}
export function toolCallRecord(call, systemRef) {
  return { pack: 'ai-act', pack_version: 1, kind: 'ai.tool-call', record_id: `call-${digestOf(call).slice(0, 16)}`,
    system_ref: systemRef, call_digest: digestOf(call), delegation_digest: call.delegation,
    agent: call.agent, tool: call.tool, called_at: call.called_at };
}

/**
 * Check a tool call against the delegations it rests on, back to a root issued by one of `roots`
 * (agent ids you trust to start chains: a person's key, an operator's). Lines of { ok }, { failed }
 * or { skipped }; `chain` lists the links from the root down.
 */
export function verifyChain(call, delegations, { roots } = {}) {
  const lines = [];
  const fail = (m) => { lines.push({ failed: m }); return { lines, chain: [] }; };
  if (call?.format !== TOOL_CALL_FORMAT) return fail(`not a ${TOOL_CALL_FORMAT} statement`);
  if (!AGENT.test(call.agent || '') || agentId(call.agent_key || {}) !== call.agent) return fail('the call names an agent its key is not');
  if (!verifySig(call, call.agent_key)) return fail('the call is not signed by the agent it names');
  if (!TOOL.test(call.tool || '') || !DIGEST.test(call.arguments_digest || '') || !DIGEST.test(call.result_digest || '') || !TS.test(call.called_at || '')) return fail('the call is malformed');
  lines.push({ ok: `tool call ${call.tool} signed by agent ${call.agent} at ${call.called_at}` });
  const byDigest = new Map((delegations || []).map((d) => [digestOf(d), d]));
  const chain = [];
  let want = call.delegation, holder = call.agent, needTool = call.tool, at = call.called_at, child = null;
  for (let hop = 0; ; hop++) {
    if (hop > MAX_DEPTH) return fail('the chain is deeper than allowed or loops');
    const d = byDigest.get(want);
    if (!d) return fail(`delegation ${String(want).slice(0, 16)}… is not among those shown`);
    if (d.format !== DELEGATION_FORMAT) return fail('a link is not a delegation');
    if (agentId(d.issuer_key || {}) !== d.issuer || !verifySig(d, d.issuer_key)) return fail(`delegation ${want.slice(0, 16)}… is not signed by the issuer it names`);
    if (d.subject !== holder) return fail(`delegation ${want.slice(0, 16)}… was given to ${d.subject}, not to ${holder}`);
    if (!Array.isArray(d.scope) || !d.scope.includes(needTool)) return fail(`delegation ${want.slice(0, 16)}… does not allow ${needTool}`);
    if (child && !child.scope.every((t) => d.scope.includes(t))) return fail(`a delegation below ${want.slice(0, 16)}… allows tools this one does not`);
    if (!TS.test(d.issued_at || '') || !TS.test(d.not_after || '') || at < d.issued_at || at > d.not_after) return fail(`${child ? 'a delegation below' : 'the call'} falls outside the window of delegation ${want.slice(0, 16)}…`);
    if (child && child.not_after > d.not_after) return fail(`a delegation below ${want.slice(0, 16)}… outlives it`);
    if (child && child.depth !== d.depth + 1) return fail('the depths do not follow each other');
    chain.unshift({ digest: want, issuer: d.issuer, subject: d.subject, intent_digest: d.intent_digest, scope: d.scope, depth: d.depth });
    if (d.parent === 'root') {
      if (d.depth !== 0) return fail('a root delegation has depth 0');
      if (!roots) lines.push({ skipped: `root issuer ${d.issuer}: pass the ids you trust to start chains to check it` });
      else if (!roots.includes(d.issuer)) return fail(`the chain starts at ${d.issuer}, which is not a root you trust`);
      else lines.push({ ok: `the chain starts at ${d.issuer}, a root you trust` });
      break;
    }
    if (!DIGEST.test(d.parent || '')) return fail('a parent is not a digest');
    holder = d.issuer; at = d.issued_at; child = d; want = d.parent;
  }
  lines.push({ ok: `${chain.length} delegation${chain.length === 1 ? '' : 's'}, each signed by the agent the link above handed it to, scope only narrowing, every step inside its window` });
  lines.push({ skipped: 'that each digest was sealed in the log, and when: check the records\' receipts (records.mjs check)' });
  return { lines, chain };
}
