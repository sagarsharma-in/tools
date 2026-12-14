// BACKEND API ENDPOINT #4: /api/spf (Used by Tool #4 - SPF Synthesizer & Validator)
// Answers /api/spf (served as /tools/api/spf).
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal } = makeHelpers(env, request);
  const rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  const domain = rawDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0];
  const customSpf = (url.searchParams.get('record') || '').trim();

  if (!domain && !customSpf) {
    return new Response(JSON.stringify({ error: 'Please enter a domain name or paste an SPF record.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // Fetch published TXT records on the domain if domain is given
  let publishedSpfList = [];
  if (domain && domain.includes('.')) {
    const txts = await queryDNS(domain, 'TXT');
    publishedSpfList = txts
      .filter(r => r.type === 16)
      .map(cleanTxtVal)
      .filter(t => t.toLowerCase().startsWith('v=spf1'));
  }

  const targetSpf = customSpf || (publishedSpfList[0] || '');

  /**
   * Recursive SPF Lookup Counter (Enforces RFC 7208 Section 4.6.4 10-DNS-Lookup Limit)
   * Mechanisms that cost 1 DNS lookup each: include, a, mx, ptr, exists, redirect
   * Mechanisms that cost 0 DNS lookups: ip4, ip6, all, v=spf1
   */
  const lookupTree = [];
  const visitedDomains = new Set();
  let totalDnsLookups = 0;

  async function evaluateSpfString(spfStr, currentDom, depth = 0) {
    if (!spfStr || depth > 5) return;
    const tokens = spfStr.trim().split(/\s+/);
    for (const rawTok of tokens) {
      const tok = rawTok.replace(/^[+?~-]/, '');
      const lower = tok.toLowerCase();

      if (lower.startsWith('include:')) {
        const incDom = tok.slice(8).trim();
        totalDnsLookups++;
        if (visitedDomains.has(incDom.toLowerCase())) {
          lookupTree.push({ depth, mechanism: rawTok, domain: incDom, status: 'Loop / Duplicate Include', record: null });
          continue;
        }
        visitedDomains.add(incDom.toLowerCase());
        const incTxts = await queryDNS(incDom, 'TXT');
        const incSpf = incTxts.filter(r => r.type === 16).map(cleanTxtVal).find(t => t.toLowerCase().startsWith('v=spf1'));
        lookupTree.push({
          depth,
          mechanism: rawTok,
          domain: incDom,
          status: incSpf ? 'Resolved (1 Lookup)' : 'Missing SPF on Include!',
          record: incSpf || null
        });
        if (incSpf && totalDnsLookups <= 15) {
          await evaluateSpfString(incSpf, incDom, depth + 1);
        }
      } else if (lower.startsWith('redirect=')) {
        const redDom = tok.slice(9).trim();
        totalDnsLookups++;
        const redTxts = await queryDNS(redDom, 'TXT');
        const redSpf = redTxts.filter(r => r.type === 16).map(cleanTxtVal).find(t => t.toLowerCase().startsWith('v=spf1'));
        lookupTree.push({
          depth,
          mechanism: rawTok,
          domain: redDom,
          status: redSpf ? 'Redirected (1 Lookup)' : 'Missing Redirect SPF!',
          record: redSpf || null
        });
        if (redSpf && totalDnsLookups <= 15) {
          await evaluateSpfString(redSpf, redDom, depth + 1);
        }
      } else if (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) {
        totalDnsLookups++;
        lookupTree.push({ depth, mechanism: rawTok, domain: currentDom, status: 'A Record Check (1 Lookup)', record: null });
      } else if (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) {
        totalDnsLookups++;
        lookupTree.push({ depth, mechanism: rawTok, domain: currentDom, status: 'MX Record Check (1 Lookup)', record: null });
      } else if (lower === 'ptr' || lower.startsWith('ptr:')) {
        totalDnsLookups++;
        lookupTree.push({ depth, mechanism: rawTok, domain: currentDom, status: 'Deprecated PTR Check (1 Lookup — Avoid!)', record: null });
      } else if (lower.startsWith('exists:')) {
        totalDnsLookups++;
        lookupTree.push({ depth, mechanism: rawTok, domain: currentDom, status: 'Exists Check (1 Lookup)', record: null });
      }
    }
  }

  if (targetSpf) {
    await evaluateSpfString(targetSpf, domain || 'example.com', 0);
  }

  // Syntax & RFC 7208 Validation Checks
  const warnings = [];
  if (publishedSpfList.length > 1) {
    warnings.push(`Multiple SPF Records Detected (${publishedSpfList.length} records found): RFC 7208 strictly forbids more than one v=spf1 record. Receiving servers will return SPF PermError until merged into a single record.`);
  }
  if (!targetSpf) {
    warnings.push('No SPF record found on this domain. Use the SPF Synthesizer checkboxes to build one.');
  } else {
    if (totalDnsLookups > 10) {
      warnings.push(`Exceeds 10-DNS-Lookup Limit (${totalDnsLookups}/10 lookups): Receiving servers will fail SPF with "PermError: Too many DNS lookups". Remove unused includes or replace static includes with ip4/ip6 ranges.`);
    }
    if (/\bptr\b/i.test(targetSpf)) {
      warnings.push('Contains deprecated "ptr" mechanism: RFC 7208 recommends removing "ptr" due to slow reverse DNS queries.');
    }
    if (/\+all\b/i.test(targetSpf)) {
      warnings.push('CRITICAL DANGER: Record ends with "+all", which allows ANY server on the internet to spoof your domain! Change "+all" to "~all" or "-all" immediately.');
    } else if (!/[~?-]all\b/i.test(targetSpf) && !/redirect=/i.test(targetSpf)) {
      warnings.push('Missing terminal "-all" or "~all" qualifier at the end of the SPF record.');
    }
  }

  return new Response(JSON.stringify({
    domain: domain || 'Custom SPF Record',
    publishedSpfList,
    evaluatedRecord: targetSpf,
    totalDnsLookups,
    maxLookupsAllowed: 10,
    lookupTree,
    warnings
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
