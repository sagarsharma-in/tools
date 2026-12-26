// Cloudflare prepends its Authentication-Results to the raw message when it is
// the receiving MX. Never use the Headers API's merged fields or later ARC /
// Authentication-Results fields for verdicts. See RFC 8601 and Cloudflare's
// email-handler documentation. This is a deliberately conservative parser for
// the receiving service's results, not an independent SPF/DKIM/ARC verifier.
import { classifyIp } from './ip-providers.js';

const results = new Set(['pass','fail','softfail','neutral','none','temperror','permerror','policy','hardfail','discard','invalid']);

// Split at real semicolons; remove nested comments without treating quoted
// values or comments as result clauses. Reject unbalanced syntax.
function clauses(value) {
  const parts = []; let part = '', depth = 0, quoted = false, escaped = false;
  for (const c of String(value || '')) {
    if (escaped) { if (!depth) part += c; escaped = false; continue; }
    if (c === '\\' && (depth || quoted)) { if (!depth) part += c; escaped = true; continue; }
    if (depth) { if (c === '(') depth++; else if (c === ')') depth--; continue; }
    if (c === '"') { quoted = !quoted; part += c; continue; }
    if (!quoted && c === '(') { depth = 1; part += ' '; continue; }
    if (!quoted && c === ')') return null;
    if (!quoted && c === ';') { parts.push(part.trim()); part = ''; continue; }
    part += c;
  }
  if (depth || quoted || escaped) return null;
  parts.push(part.trim()); return parts;
}

function parseResult(clause) {
  const m = clause.match(/^([a-z][a-z0-9_-]*)(?:\s*\/\s*\d+)?\s*=\s*([a-z][a-z0-9_-]*)(?=\s|$)/i);
  if (!m) return null;
  const properties = Object.create(null);
  let rest = clause.slice(m[0].length).trim();
  while (rest) {
    const p = rest.match(/^([a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)?)\s*=\s*("(?:[^"\\]|\\.)*"|[^\s";]+)(?=\s|$)/i);
    if (!p) return null;
    const key = p[1].toLowerCase();
    const value = p[2].startsWith('"') ? p[2].slice(1,-1).replace(/\\(.)/g,'$1') : p[2];
    if (key in properties && properties[key] !== value) return null;
    properties[key] = value;
    rest = rest.slice(p[0].length).trim();
  }
  const result = m[2].toLowerCase();
  return { method:m[1].toLowerCase(), result:results.has(result) ? result : 'unknown', properties };
}
const has = (row,key) => Object.hasOwn(row.properties,key);
const consensus = rows => rows.length && rows.every(r => r.result === rows[0].result) ? rows[0].result : 'unknown';
const domainOf = value => {
  const s = String(value || '').replace(/^<|>$/g,'').split('@').pop().toLowerCase().replace(/\.$/,'');
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s) ? s : '';
};
const publicIp = value => { const ip = classifyIp(String(value || '').replace(/^IPv6:/i,'')); return ip && !ip.local ? ip.ip : null; };

export function readReceivingAuth(firstRawAuth, envelopeFrom) {
  const empty = { source:null, spf:'unknown', spfScope:null, spfDomain:'', spfHelo:'unknown', dkim:'unknown', dmarc:'unknown', arc:'unknown', connectingIp:null };
  const parts = clauses(firstRawAuth);
  if (!parts || !/^mx\.cloudflare\.net(?:\s+1)?$/i.test(parts.shift() || '')) return empty;
  if (parts.length === 1 && /^none$/i.test(parts[0])) return {...empty,source:'mx.cloudflare.net'};
  if (!parts.length) return empty;
  const rows = parts.map(parseResult);
  if (rows.some(r => !r)) return empty;
  const by = method => rows.filter(r => r.method === method);
  const spfs = by('spf');
  const mail = spfs.filter(r => has(r,'smtp.mailfrom'));
  const helo = spfs.filter(r => has(r,'smtp.helo') && !has(r,'smtp.mailfrom'));
  const unscoped = spfs.filter(r => !has(r,'smtp.mailfrom') && !has(r,'smtp.helo'));
  const nullSender = envelopeFrom === '' || envelopeFrom === '<>';
  const selected = nullSender && helo.length ? helo : mail.length ? mail : unscoped.length === 1 && spfs.length === 1 ? unscoped : [];
  const scope = selected === mail ? 'mailfrom' : selected === helo ? 'helo' : selected === unscoped ? 'unspecified' : null;
  const domains = [...new Set(selected.map(r => domainOf(r.properties[scope === 'helo' ? 'smtp.helo' : 'smtp.mailfrom'])).filter(Boolean))];
  const dkim = by('dkim');
  const ips = [...new Set(rows.map(r => publicIp(r.properties['smtp.remote-ip'])).filter(Boolean))];
  return {source:'mx.cloudflare.net',spf:domains.length > 1 ? 'unknown' : consensus(selected),spfScope:scope,
    spfDomain:domains.length === 1 ? domains[0] : scope === 'helo' ? '' : domainOf(envelopeFrom),spfHelo:consensus(helo),
    dkim:dkim.some(r=>r.result==='pass') ? 'pass' : consensus(dkim),dmarc:consensus(by('dmarc')),arc:consensus(by('arc')),
    connectingIp:ips.length === 1 ? ips[0] : null};
}

// Only the receiving hop can describe transport into Cloudflare. Earlier
// hops may be encrypted without proving the final hop was. Bare ESMTP is
// not enough to conclude that encryption was absent.
export function readReceivingTransport(firstRawReceived) {
  const raw = String(firstRawReceived || '');
  // Mask comments/quoted strings while preserving offsets, so a forged
  // "by ..." inside the sender's comment cannot select the receiving host.
  let trace = '', depth = 0, quoted = false, escaped = false;
  for (const c of raw.split('')) {
    if (escaped) { trace += ' '; escaped = false; continue; }
    if ((depth || quoted) && c === '\\') { trace += ' '; escaped = true; continue; }
    if (!quoted && c === '(') { depth++; trace += ' '; continue; }
    if (depth) { if (c === ')') depth--; trace += ' '; continue; }
    if (c === '"') { quoted = !quoted; trace += ' '; continue; }
    if (!quoted && c === ';') break;
    trace += quoted ? ' ' : c;
  }
  const by = /^from\s+\S+\s+(?:[^;]*?\s)?by\s+(?:mx\.cloudflare\.net|cloudflare-email\.net|[a-z0-9-]+\.mx\.cloudflare\.net)(?=\s|$)/i.exec(trace);
  if (!by || depth || quoted) return {tlsStatus:'unknown',connectingIp:null};
  // Reject a second by-clause rather than attributing an ambiguous trace.
  const prefix = by[0].replace(/\bby\s+[^\s]+$/i,'');
  if (/\bby\s/i.test(prefix)) return {tlsStatus:'unknown',connectingIp:null};
  const after = trace.slice(by[0].length);
  const rawAfter = raw.slice(by[0].length,trace.length);
  const tls = /\bwith\s+(?:ESMTPSA?|SMTPS|LMTPS)\b/i.test(after) || /\b(?:version\s*=\s*TLSv?\d|using\s+TLSv?\d)/i.test(rawAfter);
  const clear = /\(\s*(?:TLS not used|no TLS|unencrypted)\s*\)/i.test(rawAfter);
  const ip = raw.slice(0,by[0].length).match(/\[((?:IPv6:)?[0-9a-f:.]+)\]\s*\)?\s+by\s+(?:mx\.cloudflare\.net|cloudflare-email\.net|[a-z0-9-]+\.mx\.cloudflare\.net)$/i)?.[1];
  return {tlsStatus:tls === clear ? 'unknown' : tls ? 'confirmed' : 'unencrypted',connectingIp:publicIp(ip)};
}
