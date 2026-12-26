// BACKEND API ENDPOINT #8: /api/email-test (Used by Tool #9 - Live Email Health Tester)
// Answers /api/email-test (served as /tools/api/email-test).
import { isTestId, isFreshReport, reportJson } from "../lib/email-report.js";
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal, getPtrArpaName, lookupIpOrg, runRblChecks } = makeHelpers(env, request);
  if (request.method !== "POST") return reportJson({ error: "Use POST to check a new test address." }, 405, { Allow: "POST" });
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type") || "")) return reportJson({ error: "Expected JSON." }, 415);
  // Read at most 256 bytes, even if Content-Length is absent.
  const reader = request.body?.getReader();
  let text = "", length = 0;
  const decoder = new TextDecoder();
  try {
    if (reader) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.byteLength;
        if (length > 256) { await reader.cancel(); return reportJson({ error: "Request too large." }, 413); }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
    }
  } catch { return reportJson({ error: "Invalid request." }, 400); }
  let testId;
  try { testId = JSON.parse(text)?.id; } catch { return reportJson({ error: "Invalid request." }, 400); }
  if (!isTestId(testId)) return reportJson({ error: "Invalid or old test address. Generate a new address." }, 400);
  if (!env?.EMAIL_TESTS) return reportJson({ status: "waiting", kvConfigured: false });
  const storageKey = `test:${testId}`;
  const rawStored = await env.EMAIL_TESTS.get(storageKey);
  let rawData;
  try { rawData = rawStored ? JSON.parse(rawStored) : null; } catch { rawData = null; }
  // KV expiry is not the only access control: reject stale or malformed reports.
  if (!isFreshReport(rawData)) return reportJson({ status: "waiting", kvConfigured: true });

  // Older reports used merged headers and cannot be safely reinterpreted.
  const current = rawData.diagnosticVersion === 3;
  const emailData = {
    receivedAt: rawData.receivedAt || new Date().toISOString(),
    toAddr: rawData.toAddr || '',
    fromHeader: rawData.fromHeader || '',
    returnPath: rawData.returnPath || '',
    fromDomain: rawData.fromDomain || rawData.senderDomain || '',
    subjectHeader: rawData.subjectHeader || rawData.subject || '(No Subject)',
    messageId: rawData.messageId || 'None',
    spfVerdict: current ? rawData.spfVerdict : 'unknown',
    dkimVerdict: current ? rawData.dkimVerdict : 'unknown',
    dmarcVerdict: current ? rawData.dmarcVerdict : 'unknown',
    arc: current ? rawData.arc : 'unknown',
    authJoined: rawData.authJoined || '',
    authSource: current ? rawData.authSource : null,
    spfScope: current ? rawData.spfScope : null,
    spfDomain: current ? rawData.spfDomain : '',
    spfHelo: current ? rawData.spfHelo : 'unknown',
    connectingIp: current ? rawData.connectingIp || null : null,
    tlsStatus: current ? rawData.tlsStatus || 'unknown' : 'unknown',
    usedTls: current ? rawData.usedTls ?? null : null,
    dkimSigners: rawData.dkimSigners || rawData.dkimSelectors || [],
    receivedHops: rawData.receivedHops || [],
    allHeadersList: rawData.allHeadersList || []
  };

  const ptrArpa = getPtrArpaName(emailData.connectingIp);

  const [
    ptrRecords,
    ipOrg,
    ipRblReport,
    domTxtRecords,
    domDmarcRecords,
    liveDkimChecks
  ] = await Promise.all([
    ptrArpa ? queryDNS(ptrArpa, 'PTR') : Promise.resolve([]),
    emailData.connectingIp ? lookupIpOrg(emailData.connectingIp) : Promise.resolve(null),
    emailData.connectingIp
      ? runRblChecks(emailData.connectingIp)
      : (emailData.fromDomain ? runRblChecks(emailData.fromDomain) : Promise.resolve(null)),
    emailData.spfDomain ? queryDNS(emailData.spfDomain, 'TXT') : Promise.resolve([]),
    emailData.fromDomain ? queryDNS(`_dmarc.${emailData.fromDomain}`, 'TXT') : Promise.resolve([]),
    Promise.all(
      (emailData.dkimSigners || []).slice(0, 3).map(async (sig) => {
        const fqdn = `${sig.selector}._domainkey.${sig.domain}`;
        const recs = await queryDNS(fqdn, 'TXT');
        const cnames = recs.filter(r => r.type === 5).map(r => r.data.replace(/\.$/, ''));
        const txts = recs.filter(r => r.type === 16).map(cleanTxtVal);
        let cnameOnly = [];
        if (cnames.length === 0 && txts.length === 0) {
          const cRes = await queryDNS(fqdn, 'CNAME');
          cnameOnly = cRes.filter(r => r.type === 5).map(r => r.data.replace(/\.$/, ''));
        }
        const allCnames = [...cnames, ...cnameOnly];
        return {
          selector: sig.selector,
          domain: sig.domain,
          fqdn,
          foundInDns: allCnames.length > 0 || txts.length > 0 || Boolean(sig.publicKeyFound),
          cname: allCnames.join(' -> ') || null,
          keyPreview: txts.join(' ').slice(0, 100) || null
        };
      })
    )
  ]);

  const ptrHost = ptrRecords.filter(r => r.type === 12).map(r => r.data.replace(/\.$/, '')).join(', ') || null;
  const publishedSpf = domTxtRecords.filter(r => r.type === 16).map(cleanTxtVal).filter(t => t.toLowerCase().startsWith('v=spf1'));
  const publishedDmarc = domDmarcRecords.filter(r => r.type === 16).map(cleanTxtVal).filter(t => t.toLowerCase().startsWith('v=dmarc1'));

  let score = 100;
  const fixes = [], limitations = [];
  if (!current) limitations.push('This report predates the updated parser. Generate a new address and send a fresh test message.');
  if (!emailData.authSource) limitations.push('Receiving-server authentication results are unavailable; other message headers are not used as proof.');
  const authChecks = [
    ['SPF', emailData.spfVerdict, 25, `Review the ${emailData.spfScope === 'helo' ? 'HELO hostname' : 'envelope sender'} SPF policy and authorized sending service${emailData.spfDomain ? ` (${emailData.spfDomain})` : ''}. Do not change the visible From domain's SPF unless it is the identity being checked.`],
    ['DKIM', emailData.dkimVerdict, 25, 'Review signing and the selector with your sending provider. A published key alone does not prove message signing.'],
    ['DMARC', emailData.dmarcVerdict, 15, 'Review alignment between the visible From domain and the authenticated SPF or DKIM identity, and confirm the DMARC policy.']
  ];
  for (const [label, verdict, penalty, advice] of authChecks) {
    if (!verdict || verdict === 'unknown' || verdict === 'temperror') {
      limitations.push(`${label}: ${verdict === 'temperror' ? 'temporary authentication error; retry' : 'not verified'}.`);
    } else if (verdict !== 'pass') {
      score -= penalty;
      fixes.push(`${label}: ${verdict.toUpperCase()}. ${advice}`);
    }
  }
  if (emailData.spfScope === 'unspecified') limitations.push('The receiver reported SPF without identifying whether MAIL FROM or HELO was evaluated.');
  if (emailData.tlsStatus === 'unencrypted') {
    score -= 10;
    fixes.push('The receiving hop explicitly reported unencrypted transport. Review STARTTLS with the sending provider.');
  } else if (emailData.tlsStatus !== 'confirmed') {
    limitations.push('TLS could not be verified for the receiving hop. This does not establish that the message was unencrypted.');
  }
  if (!ptrHost) limitations.push('Reverse DNS could not be verified; no PTR penalty applied.');
  if (ipRblReport?.listedCount > 0) {
    const listed = ipRblReport.checks.filter(c => c.status === 'listed');
    const broadOnly = listed.length > 0 && listed.every(c => /dnsbl-[23]\.uceprotect\.net/i.test(c.zone));
    if (!broadOnly) score -= 30;
    else limitations.push('Network-level listing requires context; no direct IP penalty applied.');
    fixes.push(broadOnly ? 'A broader network or ASN is listed. This does not establish that the individual sending IP sent spam; review the list policy.' : `Target (${ipRblReport.target}) is listed on ${ipRblReport.listedCount} blocklist(s). Review the listing scope and provider guidance.`);
  }
  if (!ipRblReport || !ipRblReport.totalChecked || ipRblReport.cleanCount + ipRblReport.listedCount !== ipRblReport.totalChecked) limitations.push('Blacklist coverage is incomplete or unavailable.');
  if (!emailData.connectingIp) limitations.push('Sending IP was not verified; any domain reputation check is not an IP reputation check.');
  score = authChecks.every(([,v]) => !v || v === 'unknown' || v === 'temperror') ? null : Math.max(0, score);

  if (!isFreshReport(rawData)) return reportJson({ status: "waiting", kvConfigured: true });
  return reportJson({
    status: 'received',
    score,
    fixes,
    limitations,
    emailData,
    serverHealth: {
      connectingIp: emailData.connectingIp,
      ipOrg: ipOrg || rawData.ipOrg || 'Unknown Network',
      ptrHost,
      usedTls: emailData.usedTls,
      tlsStatus: emailData.tlsStatus,
      spfDomain: emailData.spfDomain,
      publishedSpf,
      publishedDmarc,
      liveDkimChecks,
      ipRblReport
    }
  });
}
