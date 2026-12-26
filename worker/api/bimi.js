// BACKEND API ENDPOINT #9: /api/bimi (Used by Tool #10 - BIMI & VMC Inspector)
// Answers /api/bimi (served as /tools/api/bimi).
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryRblDns, cleanTxtVal } = makeHelpers(env, request);
  const rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  const domain = rawDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0];
  const selector = (url.searchParams.get('selector') || 'default').trim().toLowerCase();

  if (!domain || !domain.includes('.')) {
    return new Response(JSON.stringify({ error: 'Please enter a valid domain name (e.g. example.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const bimiFqdn = `${selector}._bimi.${domain}`;
  const [bimiDns, dmarcDns] = await Promise.all([
    queryRblDns(bimiFqdn, 'TXT'),
    queryRblDns(`_dmarc.${domain}`, 'TXT')
  ]);
  const bimiRecs = bimiDns.answers || [];
  const dmarcRecs = dmarcDns.answers || [];

  const bimiTxts = bimiRecs.filter(r => r.type === 16).map(cleanTxtVal).filter(t => /v=BIMI1/i.test(t));
  const dmarcTxts = dmarcRecs.filter(r => r.type === 16).map(cleanTxtVal).filter(t => /v=DMARC1/i.test(t));

  const bimiRaw = bimiTxts[0] || null;
  const dmarcRaw = dmarcTxts[0] || null;

  // Parse BIMI l= (SVG Logo URL) and a= (VMC Certificate URL)
  let logoUrl = null;
  let vmcUrl = null;
  if (bimiRaw) {
    const lMatch = bimiRaw.match(/\bl=([^;\s]+)/i);
    const aMatch = bimiRaw.match(/\ba=([^;\s]+)/i);
    if (lMatch) logoUrl = lMatch[1].trim();
    if (aMatch) vmcUrl = aMatch[1].trim();
  }

  // Check DMARC enforcement (BIMI strictly requires p=quarantine with pct=100 or p=reject)
  let dmarcPolicy = 'Missing';
  let dmarcPct = 100;
  let dmarcBimiCompliant = false;
  if (dmarcRaw) {
    const pMatch = dmarcRaw.match(/\bp=([a-z]+)/i);
    const pctMatch = dmarcRaw.match(/\bpct=(\d+)/i);
    if (pMatch) dmarcPolicy = pMatch[1].toLowerCase();
    if (pctMatch) dmarcPct = parseInt(pctMatch[1], 10);
    if ((dmarcPolicy === 'reject' || dmarcPolicy === 'quarantine') && dmarcPct === 100 && dmarcTxts.length === 1) {
      dmarcBimiCompliant = true;
    }
  }

  // Inspect SVG file if logoUrl is present
  let svgCheck = { reachable: false, isSvgTinyPs: false, sizeBytes: 0, issues: [] };
  if (logoUrl && logoUrl.startsWith('https://')) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      const svgRes = await fetch(logoUrl, { signal: controller.signal });
      clearTimeout(timer);
      if (svgRes.ok) {
        const svgText = await svgRes.text();
        svgCheck.reachable = true;
        svgCheck.sizeBytes = svgText.length;
        svgCheck.isSvgTinyPs = /baseProfile=["']tiny-ps["']/i.test(svgText);
        if (!svgCheck.isSvgTinyPs) {
          svgCheck.issues.push('SVG is missing baseProfile="tiny-ps" attribute required by the BIMI SVG Tiny 1.2 specification.');
        }
        if (!/<title>/i.test(svgText)) {
          svgCheck.issues.push('SVG is missing a <title>Company Name</title> element required by BIMI.');
        }
        if (/<script/i.test(svgText)) {
          svgCheck.issues.push('SVG contains forbidden <script> tags.');
        }
        if (svgText.length > 32768) {
          svgCheck.issues.push('SVG exceeds the recommended 32 KB maximum file size.');
        }
      } else {
        svgCheck.issues.push(`Logo URL returned HTTP ${svgRes.status}.`);
      }
    } catch {
      svgCheck.issues.push('Could not fetch SVG logo over HTTPS.');
    }
  }

  // Inspect VMC / CMC Certificate URL if present
  let vmcReachable = false;
  if (vmcUrl && vmcUrl.startsWith('https://')) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      const vmcRes = await fetch(vmcUrl, { method: 'HEAD', signal: controller.signal });
      clearTimeout(timer);
      vmcReachable = vmcRes.ok;
    } catch {}
  }

  return new Response(JSON.stringify({
    domain,
    selector,
    bimiFqdn,
    bimiFound: Boolean(bimiRaw),
    bimiDnsAvailable: bimiDns.ok && [0, 3].includes(bimiDns.rcode),
    dmarcDnsAvailable: dmarcDns.ok && [0, 3].includes(dmarcDns.rcode),
    bimiRaw,
    logoUrl,
    vmcUrl,
    vmcReachable,
    dmarcRaw,
    dmarcPolicy,
    dmarcPct,
    dmarcBimiCompliant,
    svgCheck
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
