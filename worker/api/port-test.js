// BACKEND API ENDPOINT #6: /api/port-test (Used by Tool #6 - SSL/TLS Port Tester)
// Answers /api/port-test (served as /tools/api/port-test).
import { connect } from "cloudflare:sockets";
import { parseMxRecords } from "../lib/mail-providers.js";
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal } = makeHelpers(env, request);
  const rawInput = (url.searchParams.get('host') || '').trim().toLowerCase();
  const cleanInput = rawInput.replace(/^(https?:\/\/)?/, '').split('/')[0];

  if (!cleanInput || !cleanInput.includes('.')) {
    return new Response(JSON.stringify({ error: 'Please enter a valid domain or mail server hostname (e.g. example.com or imap.gmail.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // Determine whether the user entered a root domain (e.g. example.com) or a direct mail host (e.g. imap.gmail.com)
  const [mxRecs, mtaStsTxt, tlsRptTxt] = await Promise.all([
    queryDNS(cleanInput, 'MX'),
    queryDNS(`_mta-sts.${cleanInput}`, 'TXT'),
    queryDNS(`_smtp._tls.${cleanInput}`, 'TXT')
  ]);

  const mxList = [...new Set(parseMxRecords(mxRecs.filter(r => r.type === 15).map(r => r.data)).filter(r=>r.host!=='.').map(r=>r.host))];
  const primaryTargetHost = mxList[0] || cleanInput;

  // Also check DANE TLSA (_25._tcp.<mxHost>) and MTA-STS policy file
  const [daneTlsaRecs, mtaStsPolicyText] = await Promise.all([
    queryDNS(`_25._tcp.${primaryTargetHost}`, 'TLSA'),
    (async () => {
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 2500);
        const r = await fetch(`https://mta-sts.${cleanInput}/.well-known/mta-sts.txt`, { signal: controller.signal });
        clearTimeout(timer);
        if (r.ok) return await r.text();
      } catch {}
      return null;
    })()
  ]);

  /**
   * [CLOUDFLARE NATIVE TCP/TLS SOCKET API]: connect() from 'cloudflare:sockets'
   * Tests real TCP/TLS connectivity to standard mail client ports:
   *  - 993 (IMAPS - Implicit TLS)
   *  - 995 (POP3S - Implicit TLS)
   *  - 465 (SMTPS - Implicit TLS)
   *  - 587 (SMTP Submission - TCP / STARTTLS)
   */
  const portsToTest = [
    { port: 993, protocol: 'IMAPS (Incoming Mail)', tlsMode: 'Implicit SSL/TLS', secureTransport: 'on' },
    { port: 465, protocol: 'SMTPS (Outgoing Submission)', tlsMode: 'Implicit SSL/TLS', secureTransport: 'on' },
    { port: 587, protocol: 'SMTP (Outgoing Submission)', tlsMode: 'TCP only — STARTTLS not tested', secureTransport: 'off' },
    { port: 995, protocol: 'POP3S (Incoming Legacy)', tlsMode: 'Implicit SSL/TLS', secureTransport: 'on' }
  ];

  async function probePort(targetHost, portSpec) {
    const start = Date.now();
    try {
      const socket = connect(
        { hostname: targetHost, port: portSpec.port },
        { secureTransport: portSpec.secureTransport, allowHalfOpen: false }
      );

      const timeoutPromise = new Promise((_, reject) =>
        setTimeout(() => reject(new Error('Connection timed out (2.5s)')), 2500)
      );

      await Promise.race([socket.opened, timeoutPromise]);
      const latencyMs = Date.now() - start;

      // Attempt to read initial server greeting banner (up to 600ms)
      let banner = '';
      try {
        const reader = socket.readable.getReader();
        const readPromise = reader.read();
        const bannerRace = await Promise.race([
          readPromise,
          new Promise((resolve) => setTimeout(() => resolve({ value: null }), 600))
        ]);
        if (bannerRace && bannerRace.value) {
          banner = new TextDecoder().decode(bannerRace.value).trim().split('\n')[0].slice(0, 140);
        }
        reader.releaseLock();
      } catch {}

      try { await socket.close(); } catch {}

      return {
        port: portSpec.port,
        protocol: portSpec.protocol,
        tlsMode: portSpec.tlsMode,
        open: true,
        latencyMs,
        banner: banner || (portSpec.secureTransport === 'on' ? 'TLS connection opened; no greeting received' : 'TCP connection opened; STARTTLS not tested')
      };
    } catch (err) {
      return {
        port: portSpec.port,
        protocol: portSpec.protocol,
        tlsMode: portSpec.tlsMode,
        open: false,
        latencyMs: Date.now() - start,
        banner: (err && err.message) ? err.message : 'Closed / Filtered or Refused by Host'
      };
    }
  }

  // If user typed a root domain (e.g. gmail.com), map client ports to the detected mail host or cleanInput
  const portResults = await Promise.all(
    portsToTest.map(p => probePort(cleanInput, p))
  );

  return new Response(JSON.stringify({
    inputHost: cleanInput,
    primaryMxHost: primaryTargetHost,
    mxList,
    portResults,
    transportSecurity: {
      mtaStsRecord: mtaStsTxt.filter(r => r.type === 16).map(cleanTxtVal),
      mtaStsPolicy: mtaStsPolicyText ? mtaStsPolicyText.trim() : null,
      tlsRptRecord: tlsRptTxt.filter(r => r.type === 16).map(cleanTxtVal),
      daneTlsaRecord: daneTlsaRecs.map(r => r.data)
    }
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
