// BACKEND API ENDPOINT #8: /api/email-test (Used by Tool #9 - Live Email Health Tester)
// Answers /api/email-test (served as /tools/api/email-test).
import { MEMORY_EMAIL_STORE } from "../config.js";
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal, getPtrArpaName, lookupIpOrg, runRblChecks } = makeHelpers(env, request);
  const testId = (url.searchParams.get('id') || '').toLowerCase().trim().split('@')[0];
  if (!testId || !testId.startsWith('check-')) {
    return new Response(JSON.stringify({ error: 'Invalid test ID.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const storageKey = `test:${testId}`;
  let rawStored = null;

  if (env && env.EMAIL_TESTS) {
    rawStored = await env.EMAIL_TESTS.get(storageKey);
    if (!rawStored) {
      rawStored = await env.EMAIL_TESTS.get(testId);
    }
  }
  if (!rawStored) {
    rawStored = MEMORY_EMAIL_STORE.get(storageKey) || MEMORY_EMAIL_STORE.get(testId) || null;
  }

  if (!rawStored) {
    return new Response(JSON.stringify({
      status: 'waiting',
      kvConfigured: Boolean(env && env.EMAIL_TESTS)
    }), {
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const rawData = JSON.parse(rawStored);

  const emailData = {
    receivedAt: rawData.receivedAt || new Date().toISOString(),
    toAddr: rawData.toAddr || '',
    fromHeader: rawData.fromHeader || '',
    returnPath: rawData.returnPath || '',
    fromDomain: rawData.fromDomain || rawData.senderDomain || '',
    subjectHeader: rawData.subjectHeader || rawData.subject || '(No Subject)',
    messageId: rawData.messageId || 'None',
    spfVerdict: (rawData.spfVerdict || rawData.spf || 'none').toLowerCase(),
    dkimVerdict: (rawData.dkimVerdict || rawData.dkim || 'none').toLowerCase(),
    dmarcVerdict: (rawData.dmarcVerdict || rawData.dmarc || 'none').toLowerCase(),
    arc: (rawData.arc || 'none').toLowerCase(),
    authJoined: rawData.authJoined || '',
    connectingIp: rawData.connectingIp || null,
    usedTls: Boolean(rawData.usedTls ?? rawData.tlsUsed),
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
    emailData.connectingIp && emailData.connectingIp.includes('.')
      ? runRblChecks(emailData.connectingIp)
      : (emailData.fromDomain ? runRblChecks(emailData.fromDomain) : Promise.resolve(null)),
    emailData.fromDomain ? queryDNS(emailData.fromDomain, 'TXT') : Promise.resolve([]),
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

  const ptrHost = ptrRecords.filter(r => r.type === 12).map(r => r.data.replace(/\.$/, '')).join(', ') || rawData.ptrRecord || null;
  const publishedSpf = domTxtRecords.filter(r => r.type === 16).map(cleanTxtVal).filter(t => t.toLowerCase().startsWith('v=spf1'));
  const publishedDmarc = domDmarcRecords.filter(r => r.type === 16).map(cleanTxtVal).filter(t => t.toLowerCase().startsWith('v=dmarc1'));

  let score = 100;
  const fixes = [];

  if (emailData.spfVerdict !== 'pass') {
    score -= 25;
    fixes.push(`SPF Failed or Missing (${emailData.spfVerdict.toUpperCase()}): Add your sending server IP (${emailData.connectingIp || 'your mail host'}) or provider include to the SPF TXT record on ${emailData.fromDomain || 'your domain'}.`);
  }
  if (emailData.dkimVerdict !== 'pass') {
    score -= 25;
    fixes.push(`DKIM Signature Failed or Missing (${emailData.dkimVerdict.toUpperCase()}): Enable DKIM signing inside your email provider portal so outgoing messages carry a cryptographic signature.`);
  }
  if (emailData.dmarcVerdict !== 'pass' && publishedDmarc.length === 0) {
    score -= 15;
    fixes.push(`No DMARC Record Published: Add a TXT record at _dmarc.${emailData.fromDomain || 'example.com'} (e.g. "v=DMARC1; p=none;") to meet modern Gmail, Yahoo, and Outlook sender requirements.`);
  } else if (emailData.dmarcVerdict !== 'pass') {
    score -= 15;
    fixes.push(`DMARC Alignment Did Not Pass (${emailData.dmarcVerdict.toUpperCase()}): Ensure your From domain (${emailData.fromDomain}) aligns with either your SPF domain or DKIM d= domain.`);
  }
  if (!ptrHost) {
    score -= 10;
    fixes.push(`Missing Reverse DNS (PTR) on Sending IP (${emailData.connectingIp || 'Unknown'}): Receiving servers flag IPs without a valid PTR hostname as potential spam.`);
  }
  if (!emailData.usedTls) {
    score -= 10;
    fixes.push(`Unencrypted Transit (No TLS): Enable STARTTLS / TLS encryption on your outgoing mail server.`);
  }
  if (ipRblReport && ipRblReport.listedCount > 0) {
    score -= 30;
    fixes.push(`Target (${ipRblReport.target}) is Blacklisted on ${ipRblReport.listedCount} RBL(s): Expand Table 9B below and click the Delist buttons.`);
  }

  score = Math.max(0, score);

  return new Response(JSON.stringify({
    status: 'received',
    score,
    fixes,
    emailData,
    serverHealth: {
      connectingIp: emailData.connectingIp,
      ipOrg: ipOrg || rawData.ipOrg || 'Unknown Network',
      ptrHost,
      usedTls: emailData.usedTls,
      publishedSpf: publishedSpf.length ? publishedSpf : (rawData.liveSpf || []),
      publishedDmarc: publishedDmarc.length ? publishedDmarc : (rawData.liveDmarc || []),
      liveDkimChecks,
      ipRblReport
    }
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
