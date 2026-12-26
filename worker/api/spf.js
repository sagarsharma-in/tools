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
  const lookupWarnings = [];
  const records = new Map();
  let totalDnsLookups = 0;
  let truncated = false;
  const canonical = d => d.toLowerCase().replace(/\.$/, '');
  const lookup = async d => {
    const key = canonical(d);
    if (!records.has(key)) records.set(key, queryDNS(key, 'TXT').then(rows => rows.filter(r => r.type === 16).map(cleanTxtVal).filter(t => /^v=spf1(?:\s|$)/i.test(t))));
    return records.get(key);
  };
  async function evaluateSpfString(spfStr, currentDom, depth = 0, path = new Set([canonical(currentDom)])) {
    const tokens = spfStr.trim().split(/\s+/).slice(1);
    const redirects = tokens.filter(t => /^redirect=/i.test(t));
    if (redirects.length > 1) lookupWarnings.push('Multiple redirect modifiers: invalid SPF.');
    const hasAll = tokens.some(t => /^[+?~-]?all$/i.test(t));
    if (hasAll && redirects.length) lookupWarnings.push('The redirect modifier is ignored because an all mechanism is present.');
    const terms = tokens.filter(t => !/^redirect=/i.test(t));
    if (!hasAll && redirects.length) terms.push(redirects[0]);
    for (const rawTok of terms) {
      const tok = rawTok.replace(/^[+?~-]/, '');
      const lower = tok.toLowerCase();
      if (lower === 'all') break;
      const match = tok.match(/^(include:|redirect=)(.+)$/i);
      const simple = /^(a|mx|ptr)(?:$|[:/])|^exists:/i.test(tok);
      if (!match && !simple) continue;
      if (totalDnsLookups >= 16) { truncated = true; return; }
      totalDnsLookups++;
      if (match) {
        const target = canonical(match[2]);
        if (!/^(?:[a-z0-9_-]+\.)+[a-z0-9_-]+$/i.test(target)) {
          lookupTree.push({depth, mechanism:rawTok, domain:target, status:'Unverified dynamic or invalid target', record:null});
          lookupWarnings.push('A dynamic or invalid include/redirect target cannot be evaluated statically.');
          continue;
        }
        if (path.has(target)) {
          lookupTree.push({depth, mechanism:rawTok, domain:target, status:'Loop in SPF dependency', record:null});
          lookupWarnings.push('SPF dependency loop detected.');
          continue;
        }
        const found = await lookup(target);
        const child = found.length === 1 ? found[0] : null;
        lookupTree.push({depth, mechanism:rawTok, domain:target, status:child ? (lower.startsWith('redirect=') ? 'Redirected (1 Lookup)' : 'Resolved (1 Lookup)') : found.length > 1 ? 'Multiple SPF records' : 'Missing or unavailable SPF', record:child});
        if (!child) lookupWarnings.push(`Could not verify a single SPF record at ${target}.`);
        else await evaluateSpfString(child, target, depth + 1, new Set([...path,target]));
      } else {
        lookupTree.push({depth, mechanism:rawTok, domain:currentDom, status:lower.startsWith('ptr') ? 'Deprecated PTR Check (1 Lookup — Avoid!)' : 'DNS mechanism (1 Lookup)', record:null});
      }
    }
  }
  if (targetSpf) await evaluateSpfString(targetSpf, domain || 'example.com');
  if (truncated) lookupWarnings.push('Static traversal stopped after 16 lookup terms; the actual potential count may be higher.');

  // Syntax & RFC 7208 Validation Checks
  const warnings = [...new Set(lookupWarnings)];
  if (publishedSpfList.length > 1) {
    warnings.push(`Multiple SPF Records Detected (${publishedSpfList.length} records found): RFC 7208 strictly forbids more than one v=spf1 record. Receiving servers will return SPF PermError until merged into a single record.`);
  }
  if (!targetSpf) {
    warnings.push('No SPF record found on this domain. Use the SPF Synthesizer checkboxes to build one.');
  } else {
    if (totalDnsLookups > 10) {
      warnings.push(`Exceeds 10-DNS-Lookup Limit (${totalDnsLookups}/10 lookups): SPF evaluation returns PermError if it reaches more than 10 DNS-querying terms. Review unused sending services before changing the record.`);
    }
    if (/\bptr\b/i.test(targetSpf)) {
      warnings.push('Contains deprecated "ptr" mechanism: RFC 7208 recommends removing "ptr" due to slow reverse DNS queries.');
    }
    if (/(?:^|\s)\+?all(?:\s|$)/i.test(targetSpf)) {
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
