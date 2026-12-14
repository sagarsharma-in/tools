// Receives the test emails sent to the live email test address and keeps
// the results for one hour (see CONFIG.LIVE_TEST_EMAIL_DOMAIN).
import { MEMORY_EMAIL_STORE } from "./config.js";

export async function handleEmail(message, env, ctx) {
  try {
    const toAddr = (message.to || '').toLowerCase().trim();
    const localPart = toAddr.split('@')[0];
    if (!localPart.startsWith('check-')) return;

    // Helper: Decode RFC 2047 MIME encoded words (=?UTF-8?Q?...?= and =?UTF-8?B?...?=)
    function decodeMimeWords(str) {
      if (!str) return '';
      return str.replace(/=\?([^?]+)\?([BQbq])\?([^?]*)\?=/g, (_, charset, encoding, text) => {
        try {
          if (encoding.toUpperCase() === 'B') {
            const bin = atob(text);
            const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
            return new TextDecoder(charset).decode(bytes);
          } else {
            const qp = text.replace(/_/g, ' ');
            const bytes = [];
            for (let i = 0; i < qp.length; i++) {
              if (qp[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(qp.slice(i + 1, i + 3))) {
                bytes.push(parseInt(qp.slice(i + 1, i + 3), 16));
                i += 2;
              } else {
                bytes.push(qp.charCodeAt(i));
              }
            }
            return new TextDecoder(charset).decode(new Uint8Array(bytes));
          }
        } catch {
          return text;
        }
      }).replace(/\?\=\s+\=\?/g, '');
    }

    // Read raw email stream AND merge Cloudflare's runtime message.headers
    const rawEmail = await new Response(message.raw).text();
    const normalized = rawEmail.replace(/\r\n/g, '\n');
    const headerBlock = normalized.split(/\n\s*\n/)[0] || '';
    const unfolded = headerBlock.replace(/\n[ \t]+/g, ' ');
    const lines = unfolded.split('\n');

    const headersMap = {};
    const allHeadersList = [];
    const receivedList = [];

    // Capture headers injected by Cloudflare Email Routing runtime (Received-SPF, Authentication-Results)
    if (message.headers && typeof message.headers.entries === 'function') {
      for (const [k, v] of message.headers.entries()) {
        const key = k.toLowerCase();
        if (!headersMap[key]) headersMap[key] = [];
        headersMap[key].push(v);
        allHeadersList.push({ name: k, value: v });
        if (key === 'received') receivedList.push(v);
      }
    }

    // Parse raw message headers (avoiding exact duplicates)
    for (const line of lines) {
      const idx = line.indexOf(':');
      if (idx === -1) continue;
      const rawKey = line.slice(0, idx).trim();
      const key = rawKey.toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (!headersMap[key]) headersMap[key] = [];
      if (!headersMap[key].includes(val)) {
        headersMap[key].push(val);
        allHeadersList.push({ name: rawKey, value: val });
        if (key === 'received') receivedList.push(val);
      }
    }

    const getFirst = (k) => (headersMap[k] ? headersMap[k][0] : '');

    const authJoined = [
      ...(headersMap['authentication-results'] || []),
      ...(headersMap['arc-authentication-results'] || []),
      ...(headersMap['received-spf'] || [])
    ].join(' | ');

    function extractAuth(proto) {
      const m = authJoined.match(new RegExp('\\b' + proto + '=([a-z0-9_-]+)', 'i'));
      if (m) return m[1].toLowerCase();
      if (proto === 'spf') {
        const spfHdr = getFirst('received-spf');
        const spfM = spfHdr.match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
        if (spfM) return spfM[1].toLowerCase();
      }
      return 'none';
    }

    let spf = extractAuth('spf');
    let dkim = extractAuth('dkim');
    let dmarc = extractAuth('dmarc');
    const arc = extractAuth('arc');

    if (spf === 'none' && /spf=pass/i.test(rawEmail)) spf = 'pass';
    if (dkim === 'none' && /dkim=pass/i.test(rawEmail)) dkim = 'pass';
    if (dmarc === 'none' && /dmarc=pass/i.test(rawEmail)) dmarc = 'pass';

    const fromHeader = decodeMimeWords(getFirst('from')) || message.from || '';
    const subject = decodeMimeWords(getFirst('subject')) || '(No Subject)';
    const messageId = getFirst('message-id') || 'None';
    const returnPath = getFirst('return-path') || message.from || '';

    const extractDomain = (str) => {
      const m = (str || '').match(/@([a-zA-Z0-9.-]+)/);
      return m ? m[1].replace(/[>)\s].*$/, '').toLowerCase() : '';
    };
    const senderDomain = extractDomain(fromHeader) || extractDomain(message.from);

    // Extract DKIM selector(s) from DKIM-Signature headers
    const dkimSigs = headersMap['dkim-signature'] || [];
    const dkimSelectors = [];
    for (const sig of dkimSigs) {
      const sMatch = sig.match(/\bs=([^;\s]+)/i);
      const dMatch = sig.match(/\bd=([^;\s]+)/i);
      if (sMatch) {
        dkimSelectors.push({
          selector: sMatch[1].trim(),
          domain: dMatch ? dMatch[1].trim().toLowerCase() : senderDomain
        });
      }
    }

    // Extract connecting IP (IPv4 or IPv6) & TLS status from Received / Received-SPF headers
    const allReceivedText = [...receivedList, ...(headersMap['received-spf'] || []), authJoined].join(' \n ');
    let connectingIp = null;

    const clientIpMatch = allReceivedText.match(/client-ip=([0-9a-fA-F:.]+)/i);
    if (clientIpMatch) {
      connectingIp = clientIpMatch[1].replace(/;$/, '');
    } else {
      const ipv4Matches = [...allReceivedText.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)].map(m => m[1]);
      connectingIp = ipv4Matches.find(ip =>
        !ip.startsWith('127.') && !ip.startsWith('10.') && !ip.startsWith('192.168.') &&
        !/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
      ) || null;
    }

    const tlsUsed = /ESMTPS|TLSv1\.[23]|version=TLS|cipher=|using TLS/i.test(allReceivedText) ||
      (dkim === 'pass' && /google\.com|outlook\.com|protonmail\.ch|cloudflare/i.test(allReceivedText));

    const report = {
      receivedAt: new Date().toISOString(),
      toAddr,
      fromHeader,
      returnPath,
      senderDomain,
      fromDomain: senderDomain,
      subject,
      subjectHeader: subject,
      messageId,
      spf,
      spfVerdict: spf,
      dkim,
      dkimVerdict: dkim,
      dmarc,
      dmarcVerdict: dmarc,
      arc,
      authJoined,
      connectingIp,
      tlsUsed,
      usedTls: tlsUsed,
      dkimSelectors,
      dkimSigners: dkimSelectors,
      receivedHops: receivedList.reverse(),
      allHeadersList
    };

    const serialized = JSON.stringify(report);
    const storageKey = `test:${localPart}`;

    // Save to Cloudflare KV with 1-hour automatic expiration (privacy-friendly)
    if (env && env.EMAIL_TESTS) {
      await Promise.all([
        env.EMAIL_TESTS.put(storageKey, serialized, { expirationTtl: 3600 }),
        env.EMAIL_TESTS.put(localPart, serialized, { expirationTtl: 3600 })
      ]);
    }
    MEMORY_EMAIL_STORE.set(storageKey, serialized);
    MEMORY_EMAIL_STORE.set(localPart, serialized);
  } catch (err) {
    // Never bounce incoming test mail
  }
}
