// BACKEND API ENDPOINT #3: /api/propagation (Tool #3 - Global DNS Propagation)
// Answers /api/propagation (served as /tools/api/propagation).
import { connect } from "cloudflare:sockets";
import { makeHelpers } from "../lib/helpers.js";

const DNS_TYPE_MAP = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  DS: 43,
  DNSKEY: 48,
  CAA: 257,
};

const RCODE_LABELS = {
  1: "FORMERR (Malformed query)",
  2: "SERVFAIL (Server failed to resolve)",
  4: "NOTIMP (Query type not supported)",
  5: "REFUSED (Server declined to answer)",
};

function buildDnsWireQuery(domain, typeStr, cd = false, txId = 0) {
  const qtype = DNS_TYPE_MAP[typeStr] || 16;
  const labels = domain.replace(/\.$/, "").split(".").filter(Boolean);
  const qnameLen = labels.reduce((sum, l) => sum + 1 + l.length, 1);
  const buf = new Uint8Array(12 + qnameLen + 4);
  const view = new DataView(buf.buffer);

  view.setUint16(0, txId & 0xffff); // 0 for DoH (RFC 8484); random for TCP/DoT
  view.setUint16(2, cd ? 0x0110 : 0x0100); // RD=1, optional CD=1
  view.setUint16(4, 1); // QDCOUNT = 1

  let offset = 12;
  for (const label of labels) {
    buf[offset++] = label.length;
    for (let i = 0; i < label.length; i++) buf[offset++] = label.charCodeAt(i);
  }
  buf[offset++] = 0;
  view.setUint16(offset, qtype);
  view.setUint16(offset + 2, 1); // QCLASS = IN
  return buf;
}

function toBase64Url(uint8) {
  let bin = "";
  for (let i = 0; i < uint8.length; i++) bin += String.fromCharCode(uint8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function readDnsName(buf, offset) {
  const labels = [];
  let jumped = false;
  let nextOffset = offset;
  let guard = 0;
  while (offset < buf.length && guard++ < 64) {
    const len = buf[offset];
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (!jumped) nextOffset = offset + 2;
      offset = ((len & 0x3f) << 8) | buf[offset + 1];
      jumped = true;
    } else {
      offset++;
      labels.push(new TextDecoder().decode(buf.subarray(offset, offset + len)));
      offset += len;
      if (!jumped) nextOffset = offset;
    }
  }
  return { name: labels.join("."), nextOffset };
}

function parseDnsWireResponse(arrayBuffer) {
  const buf = new Uint8Array(arrayBuffer);
  if (buf.length < 12) return { Status: 2, Answer: [] };
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const rcode = view.getUint16(2) & 0x000f;
  const qdCount = view.getUint16(4);
  const anCount = view.getUint16(6);
  let offset = 12;

  for (let i = 0; i < qdCount; i++) {
    offset = readDnsName(buf, offset).nextOffset + 4;
  }

  const Answer = [];
  for (let i = 0; i < anCount && offset + 10 <= buf.length; i++) {
    const { nextOffset } = readDnsName(buf, offset);
    offset = nextOffset;
    if (offset + 10 > buf.length) break;

    const type = view.getUint16(offset);
    const ttl = view.getUint32(offset + 4);
    const rdLength = view.getUint16(offset + 8);
    offset += 10;
    const rdataEnd = Math.min(offset + rdLength, buf.length);

    let data = "";
    if (type === 1 && rdLength === 4) {
      data = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
    } else if (type === 28 && rdLength === 16) {
      const parts = [];
      for (let j = 0; j < 16; j += 2) parts.push(view.getUint16(offset + j).toString(16));
      data = parts.join(":");
    } else if (type === 15 && offset + 2 <= rdataEnd) {
      const pref = view.getUint16(offset);
      const exch = readDnsName(buf, offset + 2).name;
      data = `${pref} ${exch}`;
    } else if (type === 16) {
      let p = offset;
      const chunks = [];
      while (p < rdataEnd) {
        const txtLen = buf[p++];
        chunks.push(new TextDecoder().decode(buf.subarray(p, Math.min(p + txtLen, rdataEnd))));
        p += txtLen;
      }
      data = `"${chunks.join("")}"`;
    } else if (type === 2 || type === 5 || type === 12) {
      data = readDnsName(buf, offset).name;
    } else if (type === 6) {
      const m = readDnsName(buf, offset);
      const r = readDnsName(buf, m.nextOffset);
      const s = r.nextOffset;
      if (s + 20 <= rdataEnd) {
        data = `${m.name} ${r.name} ${view.getUint32(s)} ${view.getUint32(s + 4)} ${view.getUint32(s + 8)} ${view.getUint32(s + 12)} ${view.getUint32(s + 16)}`;
      }
    } else if (type === 33 && offset + 6 <= rdataEnd) {
      const prio = view.getUint16(offset);
      const weight = view.getUint16(offset + 2);
      const port = view.getUint16(offset + 4);
      const target = readDnsName(buf, offset + 6).name;
      data = `${prio} ${weight} ${port} ${target}`;
    } else if (type === 43 && offset + 4 <= rdataEnd) {
      const keyTag = view.getUint16(offset);
      const alg = buf[offset + 2];
      const digestType = buf[offset + 3];
      let hex = "";
      for (let j = offset + 4; j < rdataEnd; j++) hex += buf[j].toString(16).padStart(2, "0");
      data = `${keyTag} ${alg} ${digestType} ${hex.toUpperCase()}`;
    } else if (type === 48 && offset + 4 <= rdataEnd) {
      const flags = view.getUint16(offset);
      const proto = buf[offset + 2];
      const alg = buf[offset + 3];
      let bin = "";
      for (let j = offset + 4; j < rdataEnd; j++) bin += String.fromCharCode(buf[j]);
      data = `${flags} ${proto} ${alg} ${btoa(bin)}`;
    } else if (type === 257 && offset + 2 <= rdataEnd) {
      const flags = buf[offset];
      const tagLen = buf[offset + 1];
      const tag = new TextDecoder().decode(buf.subarray(offset + 2, offset + 2 + tagLen));
      const val = new TextDecoder().decode(buf.subarray(offset + 2 + tagLen, rdataEnd));
      data = `${flags} ${tag} "${val}"`;
    }

    if (data) Answer.push({ type, TTL: ttl, data });
    offset = rdataEnd;
  }
  return { Status: rcode, Answer };
}

function isSafePublicHost(hostname) {
  const h = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (!h) return false;
  if (
    h === "localhost" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    /^(10\.|127\.|192\.168\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(h) ||
    /^(::1|fc|fd|fe80)/i.test(h)
  ) {
    return false;
  }
  return true;
}

function parseCustomTarget(rawTarget) {
  const raw = String(rawTarget || "").trim();
  if (!raw) return null;

  // 1. DoH: https://...
  if (/^https:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      if (u.protocol !== "https:" || !isSafePublicHost(u.hostname)) return null;
      return { transport: "doh", url: u.toString(), host: u.hostname, port: 443 };
    } catch {
      return null;
    }
  }

  // 2. DoT: tls://host[:port]
  if (/^tls:\/\//i.test(raw)) {
    try {
      const u = new URL(raw.replace(/^tls:\/\//i, "https://"));
      const port = u.port ? Number(u.port) : 853;
      if (!isSafePublicHost(u.hostname) || port < 1 || port > 65535) return null;
      return { transport: "dot", host: u.hostname, port };
    } catch {
      return null;
    }
  }

  // 3. Explicit TCP: tcp://host[:port]
  if (/^tcp:\/\//i.test(raw)) {
    try {
      const u = new URL(raw.replace(/^tcp:\/\//i, "http://"));
      const port = u.port ? Number(u.port) : 53;
      if (!isSafePublicHost(u.hostname) || port < 1 || port > 65535) return null;
      return { transport: "tcp", host: u.hostname, port };
    } catch {
      return null;
    }
  }

  // 4. Bare IPv4, IPv6, or host:port (auto-select DoT for :853, TCP for :53 or bare IP/host)
  const ipv4Re = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Re = /^[0-9a-fA-F:]+$/;
  if (ipv4Re.test(raw) || (raw.includes(":") && raw.split(":").length > 2 && ipv6Re.test(raw))) {
    if (!isSafePublicHost(raw)) return null;
    return { transport: "tcp", host: raw, port: 53 };
  }

  // host:port or bare hostname
  const m = raw.match(/^([a-zA-Z0-9.-]+)(?::(\d{1,5}))?$/);
  if (m && m[1].includes(".") && isSafePublicHost(m[1])) {
    const port = m[2] ? Number(m[2]) : 53;
    if (port < 1 || port > 65535) return null;
    return { transport: port === 853 ? "dot" : "tcp", host: m[1].toLowerCase(), port };
  }

  return null;
}

function parseCustomResolvers(rawParam) {
  if (!rawParam) return [];
  try {
    const parsed = JSON.parse(rawParam);
    if (!Array.isArray(parsed)) return [];
    const out = [];
    for (const item of parsed.slice(0, 5)) {
      const targetStr = String(item?.target || item?.url || "").trim();
      const spec = parseCustomTarget(targetStr);
      if (!spec) continue;
      const lat = Number(item?.lat);
      const lon = Number(item?.lon);
      const protoLabel = spec.transport === "doh" ? "DoH" : spec.transport === "dot" ? "DoT :853" : `TCP :${spec.port}`;
      out.push({
        id: `custom-${out.length + 1}`,
        name: String(item?.name || spec.host).slice(0, 48),
        ip: `${spec.host} (${protoLabel})`,
        city: String(item?.city || `Custom ${protoLabel}`).slice(0, 48),
        country: "CUSTOM",
        region: "Custom",
        lat: Number.isFinite(lat) && lat >= -90 && lat <= 90 ? lat : 20,
        lon: Number.isFinite(lon) && lon >= -180 && lon <= 180 ? lon : 0,
        transport: spec.transport,
        url: spec.url || null,
        host: spec.host,
        port: spec.port,
        wire: spec.transport === "doh",
        isCustom: true,
      });
    }
    return out;
  } catch {
    return [];
  }
}

async function fetchWithTimeout(targetUrl, opts, ms) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try {
    const res = await fetch(targetUrl, { ...opts, signal: controller.signal });
    clearTimeout(timer);
    return { ok: true, res };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      timedOut: err?.name === "AbortError",
    };
  }
}

async function queryDnsOverSocket({ host, port, useTls, wireBytes, timeoutMs = 5500 }) {
  let socket = null;
  let timer = null;

  const task = (async () => {
    socket = connect(
      { hostname: host, port },
      { secureTransport: useTls ? "on" : "off", allowHalfOpen: false }
    );

    // 2-byte big-endian length prefix required by RFC 1035 (TCP) & RFC 7858 (DoT)
    const framed = new Uint8Array(2 + wireBytes.length);
    new DataView(framed.buffer).setUint16(0, wireBytes.length);
    framed.set(wireBytes, 2);

    const writer = socket.writable.getWriter();
    await writer.write(framed);
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const chunks = [];
    let totalLen = 0;
    let expectedLen = null;

    while (true) {
      const { value, done } = await reader.read();
      if (value && value.byteLength > 0) {
        chunks.push(value);
        totalLen += value.byteLength;

        if (expectedLen === null && totalLen >= 2) {
          const head = new Uint8Array(2);
          let copied = 0;
          for (const c of chunks) {
            for (let i = 0; i < c.byteLength && copied < 2; i++) {
              head[copied++] = c[i];
            }
            if (copied === 2) break;
          }
          expectedLen = new DataView(head.buffer).getUint16(0);
        }

        if (expectedLen !== null && totalLen >= 2 + expectedLen) break;
      }
      if (done) break;
    }
    reader.releaseLock();

    if (expectedLen === null || totalLen < 2 + expectedLen) {
      return { ok: false, declined: true, detail: "Connection closed before a complete DNS response was received" };
    }

    const full = new Uint8Array(totalLen);
    let pos = 0;
    for (const c of chunks) {
      full.set(c, pos);
      pos += c.byteLength;
    }
    const dnsPayload = full.slice(2, 2 + expectedLen);
    return { ok: true, buffer: dnsPayload.buffer };
  })();

  const timeoutPromise = new Promise((resolve) => {
    timer = setTimeout(() => {
      resolve({ ok: false, timedOut: true, detail: "Could not establish connection (timed out)" });
    }, timeoutMs);
  });

  try {
    return await Promise.race([task, timeoutPromise]);
  } catch (err) {
    const msg = String(err?.message || "");
    return {
      ok: false,
      timedOut: false,
      detail: /tls|cert|ssl/i.test(msg)
        ? "TLS handshake failed on port 853"
        : "Could not establish TCP connection to resolver",
    };
  } finally {
    if (timer) clearTimeout(timer);
    if (socket) {
      try {
        await socket.close();
      } catch {}
    }
  }
}

export async function handle({ request, env, url }) {
  const { cleanTxtVal, getPtrArpaName, runWithConcurrency } = makeHelpers(env, request);
  const rawHost = (url.searchParams.get("host") || "").trim().toLowerCase();
  const cleanedInput = rawHost.replace(/^(https?:\/\/)?/, "").split("/")[0];
  const rawType = (url.searchParams.get("type") || "MX").toUpperCase().trim();
  const recordType = DNS_TYPE_MAP[rawType] ? rawType : "MX";
  const cdFlag = url.searchParams.get("cd") === "1";
  const rawScope = (url.searchParams.get("scope") || "WORLD").toUpperCase().trim();

  let queryHost = cleanedInput;
  if (recordType === "PTR" && !cleanedInput.endsWith(".arpa")) {
    const arpa = getPtrArpaName(cleanedInput);
    if (arpa) queryHost = arpa;
  }

  if (!queryHost || !queryHost.includes(".")) {
    return new Response(
      JSON.stringify({ error: "Please enter a valid domain, hostname, or IP address (for PTR)." }),
      { status: 400, headers: { "Content-Type": "application/json" } }
    );
  }

  const cdQuery = cdFlag ? "&cd=1" : "";
  const qName = encodeURIComponent(queryHost);
  const qType = encodeURIComponent(recordType);
  const dohWireBytes = buildDnsWireQuery(queryHost, recordType, cdFlag, 0);
  const wireB64 = toBase64Url(dohWireBytes);
  const socketWireBytes = buildDnsWireQuery(queryHost, recordType, cdFlag, Math.floor(Math.random() * 65535));

  const resolvers = [
    // North America (4)
    { id: "cf", name: "Cloudflare", ip: "1.1.1.1", city: "San Francisco, US", country: "US", region: "North America", lat: 37.77, lon: -122.42, url: `https://cloudflare-dns.com/dns-query?name=${qName}&type=${qType}${cdQuery}` },
    { id: "google", name: "Google Public DNS", ip: "8.8.8.8", city: "Mountain View, US", country: "US", region: "North America", lat: 37.39, lon: -122.08, url: `https://dns.google/resolve?name=${qName}&type=${qType}${cdQuery}` },
    { id: "opendns", name: "Cisco OpenDNS", ip: "208.67.222.222", city: "San Jose, US", country: "US", region: "North America", lat: 37.33, lon: -121.89, url: "https://doh.opendns.com/dns-query", wire: true },
    { id: "nextdns", name: "NextDNS (Anycast)", ip: "45.90.28.0", city: "Global Anycast", country: "US", region: "North America", lat: 40.71, lon: -74.01, transport: "dot", host: "dns.nextdns.io", port: 853 },
    { id: "controld", name: "Control D (Unfiltered)", ip: "76.76.2.0", city: "Toronto, Canada", country: "CA", region: "North America", lat: 43.65, lon: -79.38, url: "https://freedns.controld.com/p0", wire: true },
    { id: "cira", name: "CIRA Canadian Shield", ip: "149.112.121.10", city: "Montreal, Canada", country: "CA", region: "North America", lat: 45.50, lon: -73.57, transport: "dot", host: "private.canadianshield.cira.ca", port: 853 },

    // South America (1)
    { id: "claro-br", name: "Claro S.A", ip: "200.248.178.54", city: "São Paulo, Brazil", country: "BR", region: "South America", lat: -23.55, lon: -46.63, transport: "tcp", host: "200.248.178.54", port: 53 },

    // Europe (6)
    { id: "dns4eu", name: "DNS4EU (Unfiltered)", ip: "86.54.11.100", city: "Prague, EU", country: "EU", region: "Europe", lat: 50.08, lon: 14.44, transport: "dot", host: "unfiltered.joindns4.eu", port: 853 },
    { id: "ffmuc", name: "Freifunk Munich", ip: "5.1.66.255", city: "Munich, Germany", country: "DE", region: "Europe", lat: 48.14, lon: 11.58, url: "https://doh.ffmuc.net/dns-query", wire: true },
    { id: "quad9", name: "Quad9 (Unfiltered)", ip: "9.9.9.10", city: "Zurich, Switzerland", country: "CH", region: "Europe", lat: 47.37, lon: 8.54, transport: "dot", host: "dns10.quad9.net", port: 853 },
    { id: "digiges", name: "Digitale Gesellschaft", ip: "185.95.218.42", city: "Basel, Switzerland", country: "CH", region: "Europe", lat: 47.56, lon: 7.59, transport: "dot", host: "dns.digitale-gesellschaft.ch", port: 853 },
    { id: "mullvad", name: "Mullvad DNS", ip: "194.242.2.2", city: "Stockholm, Sweden", country: "SE", region: "Europe", lat: 59.33, lon: 18.07, transport: "dot", host: "dns.mullvad.net", port: 853 },
    { id: "uncensored", name: "UncensoredDNS", ip: "91.239.100.100", city: "Copenhagen, Denmark", country: "DK", region: "Europe", lat: 55.68, lon: 12.57, transport: "dot", host: "anycast.uncensoreddns.org", port: 853 },
    { id: "dnssb-lon", name: "DNS.SB (xTom)", ip: "185.222.222.222", city: "London, UK", country: "GB", region: "Europe", lat: 51.51, lon: -0.13, url: "https://uk-lon.doh.sb/dns-query", wire: true },
    { id: "fdn-fr", name: "FDN (French Data Network)", ip: "80.67.169.12", city: "Paris, France", country: "FR", region: "Europe", lat: 48.86, lon: 2.35, transport: "dot", host: "ns0.fdn.fr", port: 853 },
    { id: "servihosting-es", name: "ServiHosting Networks", ip: "84.236.142.130", city: "Madrid, Spain", country: "ES", region: "Europe", lat: 40.42, lon: -3.70, transport: "tcp", host: "84.236.142.130", port: 53 },
    { id: "yandex-ru", name: "Yandex DNS (Basic)", ip: "77.88.8.8", city: "Moscow, Russia", country: "RU", region: "Europe", lat: 55.75, lon: 37.62, transport: "dot", host: "common.dot.dns.yandex.net", port: 853 },
    { id: "adguard-cy", name: "AdGuard (Unfiltered)", ip: "94.140.14.140", city: "Limassol, Cyprus", country: "CY", region: "West Asia & Africa", lat: 34.68, lon: 33.04, url: "https://unfiltered.adguard-dns.com/dns-query", wire: true },

    // West Asia & Africa (5)
    { id: "liquid-za", name: "Liquid Telecom", ip: "5.11.11.11", city: "Johannesburg, South Africa", country: "ZA", region: "West Asia & Africa", lat: -26.20, lon: 28.05, transport: "tcp", host: "5.11.11.11", port: 53 },

    // Asia-Pacific & India (7)
    { id: "bharat-in", name: "Bharat Public DNS", ip: "1.10.10.10", city: "New Delhi, India", country: "IN", region: "Asia", lat: 28.61, lon: 77.21, transport: "tcp", host: "1.10.10.10", port: 53 },
    { id: "dnssb-blr", name: "DNS.SB (Bengaluru)", ip: "185.222.222.222", city: "Bengaluru, India", country: "IN", region: "Asia", lat: 12.97, lon: 77.59, url: "https://in-blr.doh.sb/dns-query", wire: true },
    { id: "vi-mum", name: "Vodafone Idea (Mumbai)", ip: "182.19.95.34", city: "Mumbai, India", country: "IN", region: "Asia", lat: 19.08, lon: 72.88, transport: "tcp", host: "182.19.95.34", port: 53 },
    { id: "dnssb-sel", name: "DNS.SB (Seoul)", ip: "185.222.222.222", city: "Seoul, South Korea", country: "KR", region: "Asia", lat: 37.57, lon: 126.98, url: "https://kr-sel.doh.sb/dns-query", wire: true },
    { id: "dnssb-sin", name: "DNS.SB (Singapore)", ip: "185.222.222.222", city: "Singapore", country: "SG", region: "Asia", lat: 1.35, lon: 103.82, url: "https://sg-sin.doh.sb/dns-query", wire: true },
    { id: "dnssb-kix", name: "DNS.SB (Osaka)", ip: "185.222.222.222", city: "Osaka, Japan", country: "JP", region: "Asia", lat: 34.69, lon: 135.50, url: "https://jp-kix.doh.sb/dns-query", wire: true },
    { id: "twnic", name: "TWNIC Quad101", ip: "101.101.101.101", city: "Taipei, Taiwan", country: "TW", region: "Asia", lat: 25.03, lon: 121.57, url: "https://dns.twnic.tw/dns-query", wire: true },
    { id: "alidns", name: "Alibaba Public DNS", ip: "223.5.5.5", city: "Hangzhou, China", country: "CN", region: "Asia", lat: 30.27, lon: 120.15, url: `https://dns.alidns.com/resolve?name=${qName}&type=${qType}${cdQuery}` },
    { id: "dnspod", name: "Tencent DNSPod", ip: "119.29.29.29", city: "Shenzhen, China", country: "CN", region: "Asia", lat: 22.54, lon: 114.06, url: "https://doh.pub/dns-query", wire: true },
    { id: "dnssb-hkg", name: "DNS.SB (Hong Kong)", ip: "185.222.222.222", city: "Hong Kong", country: "HK", region: "Asia", lat: 22.32, lon: 114.17, url: "https://hk-hkg.doh.sb/dns-query", wire: true },

    // Oceania (2)
    { id: "dnssb-syd", name: "DNS.SB (Sydney)", ip: "185.222.222.222", city: "Sydney, Australia", country: "AU", region: "Oceania", lat: -33.87, lon: 151.21, url: "https://au-syd.doh.sb/dns-query", wire: true },
  ];

  const COUNTRY_SCOPES = {
    IN: {
      label: "India",
      resolvers: [
        { id: "in-bharat", name: "Bharat Public DNS", ip: "1.10.10.10", city: "New Delhi, India", country: "IN", region: "India", lat: 28.61, lon: 77.21, transport: "tcp", host: "1.10.10.10", port: 53 },
        { id: "in-jio-ggn", name: "Reliance Jio", ip: "115.243.102.142", city: "Gurugram, India", country: "IN", region: "India", lat: 28.46, lon: 77.03, transport: "tcp", host: "115.243.102.142", port: 53 },
        { id: "in-vi-mum", name: "Vodafone Idea", ip: "182.19.95.34", city: "Mumbai, India", country: "IN", region: "India", lat: 19.08, lon: 72.88, transport: "tcp", host: "182.19.95.34", port: 53 },
        { id: "in-leap-mum", name: "LeapSwitch Networks", ip: "103.13.112.251", city: "Navi Mumbai, India", country: "IN", region: "India", lat: 19.03, lon: 73.03, transport: "tcp", host: "103.13.112.251", port: 53 },
        { id: "in-dnssb-blr", name: "DNS.SB (Bengaluru)", ip: "in-blr.doh.sb", city: "Bengaluru, India", country: "IN", region: "India", lat: 12.97, lon: 77.59, url: "https://in-blr.doh.sb/dns-query", wire: true },
        { id: "in-ctrls-hyd", name: "CtrlS Datacenters", ip: "103.161.31.137", city: "Hyderabad, India", country: "IN", region: "India", lat: 17.39, lon: 78.49, transport: "tcp", host: "103.161.31.137", port: 53 },
        { id: "in-megh-ccu", name: "Meghbela Broadband", ip: "203.147.91.2", city: "Kolkata, India", country: "IN", region: "India", lat: 22.57, lon: 88.36, transport: "tcp", host: "203.147.91.2", port: 53 },
      ],
    },
    US: {
      label: "United States",
      resolvers: [
        { id: "us-cf", name: "Cloudflare", ip: "1.1.1.1", city: "San Francisco, US", country: "US", region: "United States", lat: 37.77, lon: -122.42, url: `https://cloudflare-dns.com/dns-query?name=${qName}&type=${qType}${cdQuery}` },
        { id: "us-google", name: "Google Public DNS", ip: "8.8.8.8", city: "Mountain View, US", country: "US", region: "United States", lat: 37.39, lon: -122.08, url: `https://dns.google/resolve?name=${qName}&type=${qType}${cdQuery}` },
        { id: "us-opendns", name: "Cisco OpenDNS", ip: "208.67.222.222", city: "San Jose, US", country: "US", region: "United States", lat: 37.33, lon: -121.89, url: "https://doh.opendns.com/dns-query", wire: true },
        { id: "us-dnssb-nyc", name: "DNS.SB (New York)", ip: "us-nyc.doh.sb", city: "New York, US", country: "US", region: "United States", lat: 40.71, lon: -74.01, url: "https://us-nyc.doh.sb/dns-query", wire: true },
        { id: "us-cleanbrowsing", name: "CleanBrowsing", ip: "185.228.168.9", city: "Ashburn, US", country: "US", region: "United States", lat: 39.04, lon: -77.49, transport: "dot", host: "security-filter-dns.cleanbrowsing.org", port: 853 },
        { id: "us-level3", name: "Lumen / Level 3", ip: "4.2.2.1", city: "Broomfield, US", country: "US", region: "United States", lat: 39.92, lon: -105.09, transport: "tcp", host: "4.2.2.1", port: 53 },
      ],
    },
    CN: {
      label: "China",
      resolvers: [
        { id: "cn-alidns", name: "Alibaba Public DNS", ip: "223.5.5.5", city: "Hangzhou, China", country: "CN", region: "China", lat: 30.27, lon: 120.15, url: `https://dns.alidns.com/resolve?name=${qName}&type=${qType}${cdQuery}` },
        { id: "cn-dnspod", name: "Tencent DNSPod", ip: "119.29.29.29", city: "Shenzhen, China", country: "CN", region: "China", lat: 22.54, lon: 114.06, url: "https://doh.pub/dns-query", wire: true },
        { id: "cn-360", name: "360 Secure DNS", ip: "101.226.4.6", city: "Beijing, China", country: "CN", region: "China", lat: 39.90, lon: 116.41, transport: "dot", host: "dot.360.cn", port: 853 },
        { id: "cn-114", name: "114DNS", ip: "114.114.114.114", city: "Nanjing, China", country: "CN", region: "China", lat: 32.06, lon: 118.80, transport: "tcp", host: "114.114.114.114", port: 53 },
      ],
    },
    DE: {
      label: "Germany",
      resolvers: [
        { id: "de-ffmuc", name: "Freifunk Munich", ip: "5.1.66.255", city: "Munich, Germany", country: "DE", region: "Germany", lat: 48.14, lon: 11.58, url: "https://doh.ffmuc.net/dns-query", wire: true },
        { id: "de-dnssb-fra", name: "DNS.SB (Frankfurt)", ip: "de-fra.doh.sb", city: "Frankfurt, Germany", country: "DE", region: "Germany", lat: 50.11, lon: 8.68, url: "https://de-fra.doh.sb/dns-query", wire: true },
        { id: "de-dt", name: "Deutsche Telekom", ip: "62.159.231.11", city: "Böblingen, Germany", country: "DE", region: "Germany", lat: 48.68, lon: 9.01, transport: "tcp", host: "62.159.231.11", port: 53 },
      ],
    },
    GB: {
      label: "United Kingdom",
      resolvers: [
        { id: "gb-dnssb-lon", name: "DNS.SB (London)", ip: "uk-lon.doh.sb", city: "London, UK", country: "GB", region: "United Kingdom", lat: 51.51, lon: -0.13, url: "https://uk-lon.doh.sb/dns-query", wire: true },
        { id: "gb-bt", name: "British Telecom", ip: "194.72.35.194", city: "London, UK", country: "GB", region: "United Kingdom", lat: 51.51, lon: -0.13, transport: "tcp", host: "194.72.35.194", port: 53 },
      ],
    },
    FR: {
      label: "France",
      resolvers: [
        { id: "fr-fdn", name: "FDN (French Data Network)", ip: "80.67.169.12", city: "Paris, France", country: "FR", region: "France", lat: 48.86, lon: 2.35, transport: "dot", host: "ns0.fdn.fr", port: 853 },
        { id: "fr-arn", name: "Alsace Réseau Neutre", ip: "89.234.141.66", city: "Strasbourg, France", country: "FR", region: "France", lat: 48.57, lon: 7.75, transport: "tcp", host: "89.234.141.66", port: 53 },
      ],
    },
    CH: {
      label: "Switzerland",
      resolvers: [
        { id: "ch-quad9", name: "Quad9 (Unfiltered)", ip: "9.9.9.10", city: "Zurich, Switzerland", country: "CH", region: "Switzerland", lat: 47.37, lon: 8.54, transport: "dot", host: "dns10.quad9.net", port: 853 },
        { id: "ch-digiges", name: "Digitale Gesellschaft", ip: "185.95.218.42", city: "Basel, Switzerland", country: "CH", region: "Switzerland", lat: 47.56, lon: 7.59, transport: "dot", host: "dns.digitale-gesellschaft.ch", port: 853 },
        { id: "ch-swisscom", name: "Swisscom", ip: "195.186.4.110", city: "Bern, Switzerland", country: "CH", region: "Switzerland", lat: 46.95, lon: 7.45, transport: "tcp", host: "195.186.4.110", port: 53 },
      ],
    },
    NL: {
      label: "Netherlands",
      resolvers: [
        { id: "nl-dnssb-ams", name: "DNS.SB (Amsterdam)", ip: "nl-ams.doh.sb", city: "Amsterdam, Netherlands", country: "NL", region: "Netherlands", lat: 52.37, lon: 4.90, url: "https://nl-ams.doh.sb/dns-query", wire: true },
        { id: "nl-opentld", name: "OpenTLD BV", ip: "80.80.80.80", city: "Amsterdam, Netherlands", country: "NL", region: "Netherlands", lat: 52.37, lon: 4.90, transport: "tcp", host: "80.80.80.80", port: 53 },
      ],
    },
    ES: {
      label: "Spain",
      resolvers: [
        { id: "es-servihosting", name: "ServiHosting Networks", ip: "84.236.142.130", city: "Madrid, Spain", country: "ES", region: "Spain", lat: 40.42, lon: -3.70, transport: "tcp", host: "84.236.142.130", port: 53 },
      ],
    },
    RU: {
      label: "Russia",
      resolvers: [
        { id: "ru-yandex", name: "Yandex DNS (Basic)", ip: "77.88.8.8", city: "Moscow, Russia", country: "RU", region: "Russia", lat: 55.75, lon: 37.62, transport: "dot", host: "common.dot.dns.yandex.net", port: 853 },
        { id: "ru-skydns", name: "SkyDNS", ip: "195.46.39.39", city: "Yekaterinburg, Russia", country: "RU", region: "Russia", lat: 56.84, lon: 60.61, transport: "tcp", host: "195.46.39.39", port: 53 },
      ],
    },
    CA: {
      label: "Canada",
      resolvers: [
        { id: "ca-controld", name: "Control D (Unfiltered)", ip: "76.76.2.0", city: "Toronto, Canada", country: "CA", region: "Canada", lat: 43.65, lon: -79.38, url: "https://freedns.controld.com/p0", wire: true },
        { id: "ca-cira", name: "CIRA Canadian Shield", ip: "149.112.121.10", city: "Montreal, Canada", country: "CA", region: "Canada", lat: 45.50, lon: -73.57, transport: "dot", host: "private.canadianshield.cira.ca", port: 853 },
      ],
    },
    BR: {
      label: "Brazil",
      resolvers: [
        { id: "br-claro", name: "Claro S.A", ip: "200.248.178.54", city: "São Paulo, Brazil", country: "BR", region: "Brazil", lat: -23.55, lon: -46.63, transport: "tcp", host: "200.248.178.54", port: 53 },
      ],
    },
    MX: {
      label: "Mexico",
      resolvers: [
        { id: "mx-totalplay", name: "Totalplay", ip: "186.96.11.240", city: "Mexico City, Mexico", country: "MX", region: "Mexico", lat: 19.43, lon: -99.13, transport: "tcp", host: "186.96.11.240", port: 53 },
      ],
    },
    JP: {
      label: "Japan",
      resolvers: [
        { id: "jp-dnssb-kix", name: "DNS.SB (Osaka)", ip: "jp-kix.doh.sb", city: "Osaka, Japan", country: "JP", region: "Japan", lat: 34.69, lon: 135.50, url: "https://jp-kix.doh.sb/dns-query", wire: true },
      ],
    },
    KR: {
      label: "South Korea",
      resolvers: [
        { id: "kr-dnssb-sel", name: "DNS.SB (Seoul)", ip: "kr-sel.doh.sb", city: "Seoul, South Korea", country: "KR", region: "South Korea", lat: 37.57, lon: 126.98, url: "https://kr-sel.doh.sb/dns-query", wire: true },
        { id: "kr-sk", name: "SK Broadband", ip: "168.154.224.50", city: "Seoul, South Korea", country: "KR", region: "South Korea", lat: 37.57, lon: 126.98, transport: "tcp", host: "168.154.224.50", port: 53 },
      ],
    },
    SG: {
      label: "Singapore",
      resolvers: [
        { id: "sg-dnssb-sin", name: "DNS.SB (Singapore)", ip: "sg-sin.doh.sb", city: "Singapore", country: "SG", region: "Singapore", lat: 1.35, lon: 103.82, url: "https://sg-sin.doh.sb/dns-query", wire: true },
        { id: "sg-tefincom", name: "Tefincom S.A.", ip: "103.86.99.100", city: "Singapore", country: "SG", region: "Singapore", lat: 1.35, lon: 103.82, transport: "tcp", host: "103.86.99.100", port: 53 },
      ],
    },
    TW: {
      label: "Taiwan",
      resolvers: [
        { id: "tw-twnic", name: "TWNIC Quad101", ip: "101.101.101.101", city: "Taipei, Taiwan", country: "TW", region: "Taiwan", lat: 25.03, lon: 121.57, url: "https://dns.twnic.tw/dns-query", wire: true },
      ],
    },
    HK: {
      label: "Hong Kong",
      resolvers: [
        { id: "hk-dnssb-hkg", name: "DNS.SB (Hong Kong)", ip: "hk-hkg.doh.sb", city: "Hong Kong", country: "HK", region: "Hong Kong", lat: 22.32, lon: 114.17, url: "https://hk-hkg.doh.sb/dns-query", wire: true },
      ],
    },
    AU: {
      label: "Australia",
      resolvers: [
        { id: "au-dnssb-syd", name: "DNS.SB (Sydney)", ip: "au-syd.doh.sb", city: "Sydney, Australia", country: "AU", region: "Australia", lat: -33.87, lon: 151.21, url: "https://au-syd.doh.sb/dns-query", wire: true },
        { id: "au-pacific", name: "Pacific Internet", ip: "61.8.0.113", city: "Melbourne, Australia", country: "AU", region: "Australia", lat: -37.81, lon: 144.96, transport: "tcp", host: "61.8.0.113", port: 53 },
      ],
    },
    NZ: {
      label: "New Zealand",
      resolvers: [
        { id: "nz-voyager", name: "Voyager Internet", ip: "49.50.244.107", city: "Auckland, New Zealand", country: "NZ", region: "New Zealand", lat: -36.85, lon: 174.76, transport: "tcp", host: "49.50.244.107", port: 53 },
      ],
    },
    ZA: {
      label: "South Africa",
      resolvers: [
        { id: "za-liquid", name: "Liquid Telecom", ip: "5.11.11.11", city: "Johannesburg, South Africa", country: "ZA", region: "South Africa", lat: -26.20, lon: 28.05, transport: "tcp", host: "5.11.11.11", port: 53 },
      ],
    },
    ID: {
      label: "Indonesia",
      resolvers: [
        { id: "id-telkom", name: "Telkom Indonesia", ip: "202.134.1.10", city: "Jakarta, Indonesia", country: "ID", region: "Indonesia", lat: -6.21, lon: 106.85, transport: "tcp", host: "202.134.1.10", port: 53 },
      ],
    },
    PH: {
      label: "Philippines",
      resolvers: [
        { id: "ph-pldt", name: "PLDT", ip: "210.5.104.28", city: "Makati, Philippines", country: "PH", region: "Philippines", lat: 14.55, lon: 121.02, transport: "tcp", host: "210.5.104.28", port: 53 },
      ],
    },
    AE: {
      label: "UAE",
      resolvers: [
        { id: "ae-du", name: "du DNS", ip: "94.200.200.200", city: "Dubai, UAE", country: "AE", region: "UAE", lat: 25.20, lon: 55.27, transport: "tcp", host: "94.200.200.200", port: 53 },
      ],
    },
    SA: {
      label: "Saudi Arabia",
      resolvers: [
        { id: "sa-stc", name: "STC DNS", ip: "212.118.56.60", city: "Riyadh, Saudi Arabia", country: "SA", region: "Saudi Arabia", lat: 24.71, lon: 46.68, transport: "tcp", host: "212.118.56.60", port: 53 },
      ],
    },
  };

  const activeScopeObj = COUNTRY_SCOPES[rawScope] || null;
  const scope = activeScopeObj ? rawScope : "WORLD";
  const scopeLabel = activeScopeObj ? activeScopeObj.label : "Worldwide";
  const baseResolvers = activeScopeObj ? activeScopeObj.resolvers : resolvers;
  const customResolvers = parseCustomResolvers(url.searchParams.get("custom"));
  const allResolvers = [...baseResolvers, ...customResolvers];

  const baseHeaders = { "User-Agent": "sagarsharma-tools/1.0 (+https://sagarsharma.in/tools)" };

  const resolverResults = await runWithConcurrency(allResolvers, 6, async (r) => {
    const start = Date.now();
    const transport = r.transport || "doh";
    const meta = {
      id: r.id,
      name: r.name,
      ip: r.ip,
      city: r.city,
      country: r.country,
      region: r.region,
      lat: r.lat,
      lon: r.lon,
      transport,
      isCustom: Boolean(r.isCustom),
    };

    let data = null;

    if (transport === "dot" || transport === "tcp") {
      const sockRes = await queryDnsOverSocket({
        host: r.host,
        port: r.port || (transport === "dot" ? 853 : 53),
        useTls: transport === "dot",
        wireBytes: socketWireBytes,
        timeoutMs: 5500,
      });
      const latencyMs = Date.now() - start;

      if (!sockRes.ok) {
        return {
          ...meta,
          status: sockRes.declined ? "declined" : "unreachable",
          errorDetail: sockRes.detail || "Could not establish connection to resolver",
          latencyMs,
          ttl: null,
          records: [],
        };
      }

      try {
        data = parseDnsWireResponse(sockRes.buffer);
      } catch {
        return {
          ...meta,
          status: "declined",
          errorDetail: "Server returned an unreadable DNS response",
          latencyMs,
          ttl: null,
          records: [],
        };
      }
    } else {
      let attempt = null;

      if (r.wire) {
        // Attempt 1: RFC 8484 GET ?dns=<base64url>
        const sep = r.url.includes("?") ? "&" : "?";
        const getUrl = `${r.url}${sep}dns=${wireB64}`;
        attempt = await fetchWithTimeout(
          getUrl,
          {
            method: "GET",
            headers: { ...baseHeaders, Accept: "application/dns-message" },
          },
          5500
        );

        // Attempt 2: Fallback to RFC 8484 POST if GET failed or returned non-200
        if (!attempt.ok || !attempt.res.ok) {
          const postAttempt = await fetchWithTimeout(
            r.url,
            {
              method: "POST",
              headers: {
                ...baseHeaders,
                "Content-Type": "application/dns-message",
                Accept: "application/dns-message",
              },
              body: dohWireBytes,
            },
            5500
          );
          if (postAttempt.ok && (postAttempt.res.ok || !attempt.ok)) {
            attempt = postAttempt;
          }
        }
      } else {
        attempt = await fetchWithTimeout(
          r.url,
          {
            method: "GET",
            headers: { ...baseHeaders, Accept: "application/dns-json" },
          },
          5500
        );
      }

      const latencyMs = Date.now() - start;

      if (!attempt.ok) {
        return {
          ...meta,
          status: "unreachable",
          errorDetail: attempt.timedOut
            ? "Could not establish connection (timed out)"
            : "Could not establish connection to resolver",
          latencyMs,
          ttl: null,
          records: [],
        };
      }

      const res = attempt.res;
      if (!res.ok) {
        const httpHint =
          res.status === 429
            ? "Server rate-limited our query (HTTP 429)"
            : `Server declined to answer (HTTP ${res.status})`;
        return {
          ...meta,
          status: "declined",
          httpStatus: res.status,
          errorDetail: httpHint,
          latencyMs,
          ttl: null,
          records: [],
        };
      }

      try {
        data = r.wire
          ? parseDnsWireResponse(await res.arrayBuffer())
          : await res.json();
      } catch {
        return {
          ...meta,
          status: "declined",
          errorDetail: "Server returned an unreadable DNS response",
          latencyMs,
          ttl: null,
          records: [],
        };
      }
    }

    const latencyMs = Date.now() - start;
    const rcode = typeof data.Status === "number" ? data.Status : 0;
    if (rcode !== 0 && rcode !== 3) {
      return {
        ...meta,
        status: "declined",
        rcode,
        errorDetail: RCODE_LABELS[rcode] || `Server declined to answer (DNS RCODE ${rcode})`,
        latencyMs,
        ttl: null,
        records: [],
      };
    }

    const answers = Array.isArray(data.Answer) ? data.Answer : [];
    const records = answers.map((a) => cleanTxtVal(a).replace(/\.$/, "")).sort();
    const minTtl = answers.length > 0 ? Math.min(...answers.map((a) => a.TTL || 0)) : null;

    return {
      ...meta,
      status: records.length > 0 ? "resolved" : "nxdomain",
      rcode,
      errorDetail: null,
      latencyMs,
      ttl: minTtl,
      records,
    };
  });

  // Compute majority consensus answer across resolved servers
  const counts = new Map();
  for (const r of resolverResults) {
    if (r.records.length === 0) continue;
    const key = r.records.join(" | ");
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  let consensusKey = null;
  let consensusCount = 0;
  for (const [k, c] of counts.entries()) {
    if (c > consensusCount) {
      consensusKey = k;
      consensusCount = c;
    }
  }

  const enriched = resolverResults.map((r) => ({
    ...r,
    matchesConsensus: Boolean(consensusKey && r.records.join(" | ") === consensusKey),
  }));

  const resolvedCount = enriched.filter((r) => r.status === "resolved").length;
  const isConsistent = counts.size === 1 && resolvedCount === enriched.length;

  return new Response(
    JSON.stringify({
      host: queryHost,
      recordType,
      cdFlag,
      scope,
      scopeLabel,
      isConsistent,
      consensusRecords: consensusKey ? consensusKey.split(" | ") : [],
      consensusCount,
      resolvedCount,
      totalResolvers: enriched.length,
      resolverResults: enriched,
    }),
    { headers: { "Content-Type": "application/json" } }
  );
}