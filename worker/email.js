// Receives the test emails sent to the live email test address and keeps
// the results for one hour (see CONFIG.LIVE_TEST_EMAIL_DOMAIN).
import { CONFIG } from "./config.js";
import { EMAIL_REPORT_TTL, isTestId } from "./lib/email-report.js";
import { readReceivingAuth, readReceivingTransport } from "./lib/received-auth.js";

export async function handleEmail(message, env, ctx) {
  try {
    const toAddr = (message.to || '').toLowerCase().trim();
    const [localPart, domain, extra] = toAddr.split('@');
    if (extra !== undefined || domain !== CONFIG.LIVE_TEST_EMAIL_DOMAIN || !isTestId(localPart) || !env?.EMAIL_TESTS) return;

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

    const headersMap = Object.create(null);
    const allHeadersList = [];
    const receivedList = [];
    const rawHeaders = Object.create(null);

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
      (rawHeaders[key] ??= []).push(val);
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

    const auth = readReceivingAuth(rawHeaders['authentication-results']?.[0], message.from);
    const transport = readReceivingTransport(rawHeaders.received?.[0]);
    const { spf, dkim, dmarc, arc } = auth;

    // Do not infer authentication from arbitrary message body text.

    const fromHeader = decodeMimeWords(getFirst('from')) || message.from || '';
    const subject = decodeMimeWords(getFirst('subject')) || '(No Subject)';
    const messageId = getFirst('message-id') || 'None';
    const returnPath = typeof message.from === 'string' ? (message.from || '<>') : getFirst('return-path');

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

    const connectingIp = auth.connectingIp || transport.connectingIp;
    const tlsUsed = transport.tlsStatus === 'confirmed' ? true : transport.tlsStatus === 'unencrypted' ? false : null;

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
      diagnosticVersion: 3,
      authSource: auth.source,
      spfScope: auth.spfScope,
      spfDomain: auth.spfDomain,
      spfHelo: auth.spfHelo,
      tlsStatus: transport.tlsStatus,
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

    // One KV copy only. No in-memory fallback or duplicate key.
    await env.EMAIL_TESTS.put(storageKey, serialized, { expirationTtl: EMAIL_REPORT_TTL });
  } catch (err) {
    // Never bounce incoming test mail
  }
}
