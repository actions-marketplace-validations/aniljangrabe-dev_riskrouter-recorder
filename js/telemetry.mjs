#!/usr/bin/env node
/**
 * telemetry: seal robot, drone and spacecraft telemetry segment by segment (docs/telemetry.md).
 *
 * After an incident (a drone down, a robot cell stopped, a satellite safe-moded) the telemetry is the record everyone
 * argues over, and whoever holds the files can trim or edit them. As with logseal.mjs for security logs, each segment
 * is kept, byte for byte, in your own archive, and a `telemetry.segment` record with its SHA-256 and what it holds (frames
 * per stream, sequence gaps already present when it was sealed) is sealed in the log. Later, the archived file either
 * gives the sealed digest or it does not, and a gap found then can be told apart from one that was there on the day.
 *
 * Readers, no dependencies:
 *   mavlink-tlog   MAVLink v1/v2 frames each preceded by an 8-byte big-endian microsecond time (a ground station's .tlog)
 *   mavlink        raw MAVLink v1/v2 frames, as on the wire
 *   ccsds          CCSDS Space Packets (CCSDS 133.0-B): 6-byte primary header, sequence count per APID
 * Streams are (system, component) for MAVLink and APID for CCSDS; sequences wrap at 256 and 16384. Frame checksums are
 * not checked (MAVLink's needs each message's definition); the digest fixes the bytes either way.
 *
 * Only the record's salted digest reaches the log; the telemetry never leaves your archive.
 * Apache-2.0, like the rest of recorders/.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const KIND = 'telemetry.segment';
export const PROTOCOLS = ['mavlink-tlog', 'mavlink', 'ccsds'];

function mavlinkFrames(buf, tlog) {
  const frames = [];
  let o = 0, junk = 0;
  while (o < buf.length) {
    let time = null;
    if (tlog) { if (o + 8 > buf.length) { junk += buf.length - o; break; } time = buf.readBigUInt64BE(o); o += 8; }
    const stx = buf[o];
    let len, seq, sys, comp, msgid, total;
    if (stx === 0xfd && o + 10 <= buf.length) {
      len = buf[o + 1]; const incompat = buf[o + 2]; seq = buf[o + 4]; sys = buf[o + 5]; comp = buf[o + 6];
      msgid = buf[o + 7] | (buf[o + 8] << 8) | (buf[o + 9] << 16);
      total = 10 + len + 2 + ((incompat & 1) ? 13 : 0);
    } else if (stx === 0xfe && o + 6 <= buf.length) {
      len = buf[o + 1]; seq = buf[o + 2]; sys = buf[o + 3]; comp = buf[o + 4]; msgid = buf[o + 5];
      total = 6 + len + 2;
    } else { if (tlog) throw new Error(`no MAVLink frame at byte ${o}`); o++; junk++; continue; }
    if (o + total > buf.length) { junk += buf.length - o; break; }
    frames.push({ stream: `${sys}:${comp}`, seq, msgid, time: time === null ? null : Number(time) });
    o += total;
  }
  return { frames, junk, wrap: 256 };
}

function ccsdsPackets(buf) {
  const frames = [];
  let o = 0;
  while (o + 6 <= buf.length) {
    const w0 = buf.readUInt16BE(o), w1 = buf.readUInt16BE(o + 2), dlen = buf.readUInt16BE(o + 4);
    if ((w0 >> 13) !== 0) throw new Error(`no CCSDS version-1 packet at byte ${o}`);
    const total = 6 + dlen + 1;
    if (o + total > buf.length) break;
    frames.push({ stream: `apid:${w0 & 0x7ff}`, seq: w1 & 0x3fff, msgid: (w0 >> 12) & 1 ? 'tc' : 'tm', time: null });
    o += total;
  }
  return { frames, junk: buf.length - o, wrap: 16384 };
}

/** What a segment holds: frames per stream, first and last sequence numbers, gaps by sequence number. */
export function inspectSegment(bytes, protocol) {
  if (!PROTOCOLS.includes(protocol)) throw new Error(`protocol is one of ${PROTOCOLS.join(', ')}`);
  const buf = Buffer.from(bytes);
  const { frames, junk, wrap } = protocol === 'ccsds' ? ccsdsPackets(buf) : mavlinkFrames(buf, protocol === 'mavlink-tlog');
  const streams = new Map();
  for (const f of frames) {
    const s = streams.get(f.stream) || { stream: f.stream, frames: 0, first_seq: f.seq, last_seq: f.seq, missing: 0 };
    if (s.frames) s.missing += (f.seq - s.last_seq - 1 + wrap) % wrap;
    s.frames++; s.last_seq = f.seq;
    streams.set(f.stream, s);
  }
  const times = frames.map((f) => f.time).filter((t) => t !== null);
  return {
    frames: frames.length, unreadable_bytes: junk, streams: [...streams.values()].sort((a, b) => (a.stream < b.stream ? -1 : 1)),
    ...(times.length ? { first_time_us: times[0], last_time_us: times[times.length - 1] } : {})
  };
}

/** The record for one archived segment. */
export function segmentRecord(bytes, { protocol, sourceRef, segmentRef, recordId }) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(sourceRef || '') || !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(segmentRef || '')) throw new Error('sourceRef and segmentRef are references, never names');
  const info = inspectSegment(bytes, protocol);
  return {
    kind: KIND, record_id: recordId || `tel-${sourceRef}-${segmentRef}`, source_ref: sourceRef, segment_ref: segmentRef, protocol,
    segment_digest: crypto.createHash('sha256').update(Buffer.from(bytes)).digest('hex'), bytes: Buffer.from(bytes).length,
    frames: info.frames, unreadable_bytes: info.unreadable_bytes,
    streams: info.streams.map((s) => ({ stream: s.stream, frames: s.frames, first_seq: s.first_seq, last_seq: s.last_seq, missing: s.missing })),
    ...(info.first_time_us !== undefined ? { first_time_us: info.first_time_us, last_time_us: info.last_time_us } : {})
  };
}

/** Archive a segment (written once, never over) and seal its record. Returns { file, record, kept }. */
export function sealSegment(recorder, bytes, { archive, ...o }) {
  const record = segmentRecord(bytes, o);
  fs.mkdirSync(archive, { recursive: true });
  const file = path.join(archive, `${o.sourceRef.replace(/[^A-Za-z0-9._-]/g, '_')}-${o.segmentRef.replace(/[^A-Za-z0-9._-]/g, '_')}.${o.protocol === 'ccsds' ? 'ccsds' : 'tlog'}`);
  fs.writeFileSync(file, Buffer.from(bytes), { flag: 'wx', mode: 0o440 });
  return { file, record, kept: recorder.record(record, { kind: KIND }) };
}

/** Check an archived segment against its sealed record. Lines of { ok | failed }. */
export function checkSegment(record, bytes) {
  if (record?.kind !== KIND) return [{ failed: `not a ${KIND} record` }];
  const digest = crypto.createHash('sha256').update(Buffer.from(bytes)).digest('hex');
  if (digest !== record.segment_digest) return [{ failed: 'the segment is not the one sealed: changed, trimmed or extended since' }];
  const again = segmentRecord(bytes, { protocol: record.protocol, sourceRef: record.source_ref, segmentRef: record.segment_ref, recordId: record.record_id });
  if (JSON.stringify(again.streams) !== JSON.stringify(record.streams) || again.frames !== record.frames) return [{ failed: 'the record does not describe this segment' }];
  const gaps = record.streams.filter((s) => s.missing);
  return [{ ok: `the segment is the one sealed, byte for byte: ${record.frames} frame(s) in ${record.streams.length} stream(s)` },
    gaps.length ? { ok: `gaps present when it was sealed: ${gaps.map((s) => `${s.stream} missing ${s.missing}`).join('; ')}` } : { ok: 'no sequence gap when it was sealed' }];
}

if (process.argv[1] && process.argv[1].endsWith('telemetry.mjs')) {
  const [cmd, file, ...rest] = process.argv.slice(2);
  const opt = (n) => { const i = rest.indexOf(n); return i === -1 ? undefined : rest[i + 1]; };
  try {
    if (cmd === 'inspect' && file) console.log(JSON.stringify(inspectSegment(fs.readFileSync(file), opt('--protocol')), null, 2));
    else if (cmd === 'seal' && file) {
      const { createRecorder } = await import('./recorder.mjs');
      const r = createRecorder({ journal: opt('--journal') || 'evidence-journal.jsonl' });
      const s = sealSegment(r, fs.readFileSync(file), { protocol: opt('--protocol'), sourceRef: opt('--source'), segmentRef: opt('--segment') || path.basename(file), archive: opt('--archive') || 'telemetry-archive' });
      const sent = await r.flush(); await r.close();
      console.log(JSON.stringify({ archived: s.file, record_digest: s.kept.record_digest, frames: s.record.frames, streams: s.record.streams, sent }, null, 2));
    } else if (cmd === 'check' && file && opt('--segment')) {
      const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
      const lines = checkSegment(doc.record ?? doc, fs.readFileSync(opt('--segment')));
      for (const l of lines) console.log(l.ok ? `OK    ${l.ok}` : `FAIL  ${l.failed}`);
      process.exit(lines.some((l) => l.failed) ? 1 : 0);
    } else {
      console.error('usage: node telemetry.mjs inspect <file> --protocol P | seal <file> --protocol P --source REF [--segment REF] [--archive dir] | check <record.json|bundle.json> --segment <file>');
      process.exit(2);
    }
  } catch (e) { console.error(`FAIL  ${e.message}`); process.exit(1); }
}
