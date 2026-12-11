#!/usr/bin/env node
/**
 * eudi: check an SD-JWT credential presentation (the format of the EU Digital Identity Wallet's PID and attestations),
 * and seal the fact of the check without sealing who the person is (docs/eudi.md).
 *
 * A wallet presents an SD-JWT: the issuer's signed JWT, the disclosures the holder chose to reveal, and a key-binding
 * JWT signed with the holder's key over a hash of the rest, for this verifier (aud) and this request (nonce). The check
 * follows the SD-JWT specification (IETF, RFC 9901): the issuer's ES256 signature with a key the checker trusts, each
 * disclosure's digest present exactly once in the issuer-signed claims, expiry, and the key-binding JWT (typ kb+jwt,
 * signed by the key in cnf, sd_hash over the presentation, the expected aud and nonce, a recent iat).
 *
 * What is sealed: an `identity.presentation` record with the presentation's SHA-256, the issuer, the credential type, the
 * NAMES of the claims disclosed and the result. Never a claim's value: the person's data stays in the verifier's own
 * records, under its own retention, and only the record's salted digest reaches the log (rule 15).
 *
 * Status (5 December 2026). A credential carrying status.status_list { idx, uri } is checked against that list: the
 * Token Status List (IETF OAuth, draft-ietf-oauth-status-list), a JWT of typ statuslist+jwt whose status_list holds
 * `bits` per credential, zlib-compressed, base64url. checkStatus() verifies the list's ES256 signature with a key the
 * checker trusts, that its sub is the uri, that it is current (exp, or iat + ttl, or a maximum age the checker sets),
 * and reads the credential's entry: 0 valid, 1 invalid (revoked), 2 suspended. The checker fetches the list itself.
 * statusRecord() seals the fact of the check (`identity.status-check`): the list's digest, when it was issued and the
 * result; never the index, which would single out the credential.
 *
 * Issuer trust (5 December 2026). With trustAnchors, a presentation whose issuer JWT carries an x5c chain is checked
 * against them: the issuer's signature by the first certificate, each certificate signed by the next, the last by an
 * anchor, all valid at the time asked, and the issuer (iss) named in the first certificate's subject alternative names.
 * Which anchors to trust (the EU trusted lists, a national list, a sector's) stays the checker's decision.
 *
 * It does not decide whether an issuer is trustworthy, check a list it was not given, or support algorithms other than
 * ES256.
 *
 * No dependencies. Apache-2.0, like the rest of recorders/.
 */
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const b64u = (s) => Buffer.from(String(s), 'base64url');
const sha = (s) => crypto.createHash('sha256').update(s, 'ascii').digest('base64url');
const json = (s) => JSON.parse(b64u(s).toString('utf8'));

function verifyEs256(jwk, signingInput, sigB64u) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
    const sig = b64u(sigB64u);
    return sig.length === 64 && crypto.verify('sha256', Buffer.from(signingInput, 'ascii'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  } catch { return false; }
}

/**
 * Check a presentation. issuerKeys: the issuer JWKs the checker trusts; nonce and aud: what this verifier asked for.
 * Returns { ok, reason?, issuer, vct, claims (the disclosed values, for the verifier's own use), disclosed (names) }.
 */
/**
 * The issuer's x5c chain against anchors the checker trusts. Returns { ok, jwk, subject } or { ok: false, reason }.
 * The first certificate must name iss (an https URL's host, or the URL itself) among its subject alternative names.
 */
export function issuerFromChain(header, iss, { trustAnchors, now = new Date() }) {
  const x5c = Array.isArray(header?.x5c) ? header.x5c : [];
  if (!x5c.length) return { ok: false, reason: 'the issuer JWT carries no x5c chain' };
  let certs;
  try { certs = x5c.map((d) => new crypto.X509Certificate(Buffer.from(String(d), 'base64'))); } catch { return { ok: false, reason: 'a certificate in x5c does not parse' }; }
  const anchors = (Array.isArray(trustAnchors) ? trustAnchors : [trustAnchors]).flatMap((a) => (a instanceof crypto.X509Certificate ? [a]
    : String(a || '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)?.map((p) => new crypto.X509Certificate(p)) || []));
  if (!anchors.length) return { ok: false, reason: 'no trust anchors supplied' };
  const t = new Date(now).getTime();
  for (const [i, c] of certs.entries()) {
    if (t < Date.parse(c.validFrom) || t > Date.parse(c.validTo)) return { ok: false, reason: `certificate ${i} is not valid at ${new Date(t).toISOString()}` };
    const next = certs[i + 1];
    if (next && !(c.checkIssued(next) && c.verify(next.publicKey))) return { ok: false, reason: `certificate ${i} is not signed by the next in x5c` };
  }
  const last = certs.at(-1);
  const anchor = anchors.find((a) => a.fingerprint256 === last.fingerprint256) || anchors.find((a) => last.checkIssued(a) && last.verify(a.publicKey));
  if (!anchor) return { ok: false, reason: 'the x5c chain ends at no trust anchor supplied' };
  if (t < Date.parse(anchor.validFrom) || t > Date.parse(anchor.validTo)) return { ok: false, reason: 'the trust anchor is not valid at the time asked' };
  const san = String(certs[0].subjectAltName || '');
  let host = null;
  try { host = new URL(String(iss)).host; } catch { /* iss is not a URL */ }
  const names = san.split(/,\s*/).map((n) => n.replace(/^(DNS|URI):/, ''));
  if (!names.includes(String(iss)) && !(host && names.includes(host))) return { ok: false, reason: `the issuer ${iss} is not named in the certificate (${san || 'no subject alternative names'})` };
  const jwk = certs[0].publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return { ok: false, reason: 'the issuer certificate\'s key is not P-256' };
  return { ok: true, jwk, subject: certs[0].subject.replace(/\n/g, ', '), anchor: anchor.subject.split('\n').find((l) => l.startsWith('CN=')) || anchor.subject };
}

export const STATUS = { 0: 'valid', 1: 'invalid', 2: 'suspended' };

/**
 * A credential's entry in a Token Status List. ref: the credential's status.status_list ({ idx, uri }). token: the
 * status list JWT the checker fetched from uri. keys: the JWKs the checker trusts to sign it (often the issuer's).
 * maxAgeSeconds: how old a list without exp or ttl may be. Returns { ok, status, value, list_digest, iat } or { ok: false, reason }.
 */
export function checkStatus(ref, token, { keys, now = new Date(), maxAgeSeconds = 86400 }) {
  const bad = (reason) => ({ ok: false, reason });
  if (!ref || !Number.isSafeInteger(ref.idx) || ref.idx < 0 || typeof ref.uri !== 'string') return bad('the credential carries no status.status_list { idx, uri }');
  const [h64, p64, s64, extra] = String(token || '').split('.');
  if (!s64 || extra !== undefined) return bad('the status list is not a JWS');
  let h, p;
  try { h = json(h64); p = json(p64); } catch { return bad('the status list is not JSON'); }
  if (h.typ !== 'statuslist+jwt' || h.alg !== 'ES256') return bad('the status list is not an ES256 statuslist+jwt');
  const usable = (keys || []).filter((k) => !h.kid || !k.kid || k.kid === h.kid);
  if (!usable.some((k) => verifyEs256(k, `${h64}.${p64}`, s64))) return bad('the status list\'s signature does not verify with a key you trust');
  if (p.sub !== ref.uri) return bad(`the status list is for ${p.sub}, not ${ref.uri}`);
  const t = Math.floor(new Date(now).getTime() / 1000);
  if (typeof p.iat !== 'number' || p.iat > t + 60) return bad('the status list has no issue time, or one in the future');
  if (p.exp !== undefined && t >= p.exp) return bad('the status list has expired');
  if (p.exp === undefined && t - p.iat > (Number.isSafeInteger(p.ttl) ? p.ttl : maxAgeSeconds)) return bad('the status list is older than it may be used (ttl, or the maximum age you set)');
  const bits = p.status_list?.bits;
  if (![1, 2, 4, 8].includes(bits) || typeof p.status_list?.lst !== 'string') return bad('status_list is not { bits: 1, 2, 4 or 8, lst }');
  let list;
  try { list = zlib.inflateSync(b64u(p.status_list.lst)); } catch { return bad('lst is not zlib-compressed bytes'); }
  const at = ref.idx * bits;
  if (at + bits > list.length * 8) return bad(`index ${ref.idx} is past the end of the list`);
  const value = (list[Math.floor(at / 8)] >> (at % 8)) & ((1 << bits) - 1);
  return { ok: true, status: STATUS[value] ?? `application-specific (${value})`, value, iat: p.iat,
    list_digest: crypto.createHash('sha256').update(String(token), 'utf8').digest('hex') };
}

/** The record to seal for a status check: the list's digest, when it was issued and the result; never the index. */
export function statusRecord(presentation, status, { verifierRef, checkedAt = new Date(), recordId }) {
  if (!status.ok) throw new Error('only a completed status check is sealed');
  const iso = (d) => new Date(d).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return {
    kind: 'identity.status-check', record_id: recordId || `status-${crypto.randomUUID()}`, verifier_ref: verifierRef,
    presentation_digest: crypto.createHash('sha256').update(String(presentation), 'utf8').digest('hex'),
    status_list_digest: status.list_digest, status_list_issued_at: iso(status.iat * 1000), result: status.status, checked_at: iso(checkedAt)
  };
}

export function verifyPresentation(presentation, { issuerKeys = [], trustAnchors = null, nonce, aud, now = new Date(), maxAgeSeconds = 300, types = ['dc+sd-jwt', 'vc+sd-jwt'] }) {
  const bad = (reason) => ({ ok: false, reason });
  const parts = String(presentation).split('~');
  if (parts.length < 2) return bad('not an SD-JWT (no ~)');
  const kb = parts.pop();
  if (!kb) return bad('no key-binding JWT: the presentation is not bound to this request');
  const [jwt, ...disclosures] = parts;
  const [h64, p64, s64, extra] = jwt.split('.');
  if (!s64 || extra !== undefined) return bad('the issuer-signed part is not a JWS');
  let header, payload;
  try { header = json(h64); payload = json(p64); } catch { return bad('the issuer-signed part is not JSON'); }
  if (header.alg !== 'ES256') return bad(`alg ${header.alg} is not ES256`);
  if (types && !types.includes(header.typ)) return bad(`typ ${header.typ} is not one of ${types.join(', ')}`);
  let keys = (issuerKeys || []).filter((k) => !header.kid || !k.kid || k.kid === header.kid);
  let chain = null;
  if (trustAnchors) {
    chain = issuerFromChain(header, payload.iss, { trustAnchors, now });
    if (!chain.ok) return bad(`issuer trust: ${chain.reason}`);
    keys = [chain.jwk];
  }
  if (!keys.some((k) => verifyEs256(k, `${h64}.${p64}`, s64))) return bad('the issuer\'s signature does not verify with a key you trust');
  const t = Math.floor(new Date(now).getTime() / 1000);
  if (payload.exp !== undefined && t >= payload.exp) return bad('the credential has expired');
  if (payload.nbf !== undefined && t < payload.nbf) return bad('the credential is not valid yet');
  if ((payload._sd_alg ?? 'sha-256') !== 'sha-256') return bad('_sd_alg is not sha-256');

  // Disclosures: each digest must be referenced exactly once, by the issuer-signed claims or another disclosure.
  const byDigest = new Map();
  for (const d of disclosures) {
    if (!d) return bad('an empty disclosure');
    let arr;
    try { arr = json(d); } catch { return bad('a disclosure is not JSON'); }
    if (!Array.isArray(arr) || (arr.length !== 3 && arr.length !== 2) || typeof arr[0] !== 'string') return bad('a disclosure is not [salt, name, value] or [salt, value]');
    if (arr.length === 3 && (typeof arr[1] !== 'string' || ['_sd', '...'].includes(arr[1]))) return bad('a disclosure names a reserved claim');
    const digest = sha(d);
    if (byDigest.has(digest)) return bad('a disclosure is given twice');
    byDigest.set(digest, { arr, used: false });
  }
  const disclosed = [];
  const take = (digest, path) => {
    const e = byDigest.get(digest);
    if (!e) return undefined;
    if (e.used) throw new Error('a disclosure digest is referenced twice');
    e.used = true;
    return e;
  };
  const walk = (node, path) => {
    if (Array.isArray(node)) {
      const out = [];
      for (const item of node) {
        if (item && typeof item === 'object' && !Array.isArray(item) && Object.keys(item).length === 1 && typeof item['...'] === 'string') {
          const e = take(item['...'], path);
          if (e) { if (e.arr.length !== 2) throw new Error('an array element disclosure has a name'); disclosed.push(`${path}[]`); out.push(walk(e.arr[1], `${path}[]`)); }
        } else out.push(walk(item, `${path}[]`));
      }
      return out;
    }
    if (node && typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) if (k !== '_sd' && k !== '_sd_alg') out[k] = walk(v, path ? `${path}.${k}` : k);
      for (const digest of Array.isArray(node._sd) ? node._sd : []) {
        const e = take(digest, path);
        if (!e) continue;   // a decoy, or a claim not disclosed
        if (e.arr.length !== 3) throw new Error('an object property disclosure has no name');
        const name = e.arr[1];
        if (Object.hasOwn(out, name)) throw new Error(`claim ${name} is both plain and disclosed`);
        const p = path ? `${path}.${name}` : name;
        disclosed.push(p);
        out[name] = walk(e.arr[2], p);
      }
      return out;
    }
    return node;
  };
  let claims;
  try { claims = walk(payload, ''); } catch (e) { return bad(e.message); }
  if ([...byDigest.values()].some((e) => !e.used)) return bad('a disclosure is not referenced by the issuer-signed claims');

  // Key binding.
  const [kh64, kp64, ks64, kextra] = kb.split('.');
  if (!ks64 || kextra !== undefined) return bad('the key-binding JWT is not a JWS');
  let kh, kp;
  try { kh = json(kh64); kp = json(kp64); } catch { return bad('the key-binding JWT is not JSON'); }
  if (kh.typ !== 'kb+jwt' || kh.alg !== 'ES256') return bad('the key-binding JWT is not an ES256 kb+jwt');
  const holder = payload.cnf?.jwk;
  if (!holder) return bad('the credential names no holder key (cnf.jwk)');
  if (!verifyEs256(holder, `${kh64}.${kp64}`, ks64)) return bad('the key-binding JWT is not signed by the holder\'s key');
  if (kp.sd_hash !== sha(`${parts.join('~')}~`)) return bad('the key-binding JWT is over another presentation (sd_hash)');
  if (kp.aud !== aud) return bad('the presentation was made for another verifier (aud)');
  if (kp.nonce !== nonce) return bad('the presentation answers another request (nonce)');
  if (typeof kp.iat !== 'number' || Math.abs(t - kp.iat) > maxAgeSeconds) return bad('the key-binding JWT is not recent');
  return { ok: true, issuer: payload.iss, vct: payload.vct ?? null, claims, disclosed: disclosed.sort(),
    status_ref: payload.status?.status_list ?? null, ...(chain ? { issuer_chain: { subject: chain.subject, anchor: chain.anchor } } : {}) };
}

/** The record to seal: the fact of the check, never a claim's value. */
export function presentationRecord(presentation, result, { verifierRef, purposeRef, verifiedAt = new Date(), recordId }) {
  if (!result.ok) throw new Error('only a verified presentation is sealed as verified');
  return {
    kind: 'identity.presentation', record_id: recordId || `pres-${crypto.randomUUID()}`, verifier_ref: verifierRef, purpose_ref: purposeRef,
    presentation_digest: crypto.createHash('sha256').update(String(presentation), 'utf8').digest('hex'),
    issuer: String(result.issuer), credential_type: result.vct ? String(result.vct) : 'unspecified', disclosed_claims: result.disclosed,
    key_bound: true, verified_at: new Date(verifiedAt).toISOString().replace(/\.\d{3}Z$/, 'Z')
  };
}
