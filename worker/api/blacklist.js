// BACKEND API ENDPOINT #10: /api/blacklist (Batched 66-List Scanner for Tool #11)
// Answers /api/blacklist (served as /tools/api/blacklist).
import { makeHelpers } from "../lib/helpers.js";

function isValidIpv6(val) {
  const s = String(val || "").trim();
  return s.includes(":") && !s.includes("://") && /^[0-9a-fA-F:]+$/.test(s);
}

export async function handle({ request, env, ctx, url }) {
  const { getPtrArpaName, lookupIpOrg, runWithConcurrency, queryRblDns, IP_RBL_CATALOG, DOMAIN_RBL_CATALOG, evaluateRblZone } = makeHelpers(env, request);
  const rawTarget = (url.searchParams.get('target') || '').trim().toLowerCase();
  const forcedIp = (url.searchParams.get('ip') || '').trim().toLowerCase();
  const phase = (url.searchParams.get('phase') || 'meta').trim();
  const batchIndex = parseInt(url.searchParams.get('batch') || '0', 10);
  const dqsKey = (env && env.SPAMHAUS_DQS_KEY) ? String(env.SPAMHAUS_DQS_KEY).trim() : '';

  let cleanTarget = rawTarget.includes('@') ? rawTarget.split('@').pop() : rawTarget;
  cleanTarget = cleanTarget.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];

  const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const isIpv4 = ipv4Regex.test(cleanTarget) && cleanTarget.split('.').every(n => Number(n) <= 255);
  const isIpv6 = isValidIpv6(rawTarget);

  if (!cleanTarget || (!isIpv4 && !isIpv6 && !cleanTarget.includes('.'))) {
    return new Response(JSON.stringify({ error: 'Please enter a valid IPv4/IPv6 address (e.g. 198.51.100.1 or 2001:db8::1) or domain name (e.g. example.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const BATCH_SIZE = 22;
  const IPV6_RBL_CATALOG = IP_RBL_CATALOG.filter(r => r.ipv6 === true);

  // PHASE 1: Resolve metadata (MX/A IPs, PTR, ASN/Org, Batch Plan)
  if (phase === 'meta') {
    let resolvedIps = [];
    let scannedIp = null;

    if (isIpv4) {
      scannedIp = cleanTarget;
      resolvedIps = [{ ip: cleanTarget, role: 'Direct IP Input' }];
    } else if (isIpv6) {
      scannedIp = rawTarget;
      resolvedIps = [{ ip: rawTarget, role: 'IPv6 Input' }];
    } else {
      const [aRes, mxRes] = await Promise.all([
        queryRblDns(cleanTarget, 'A'),
        queryRblDns(cleanTarget, 'MX')
      ]);
      const aIps = aRes.ok ? aRes.answers.filter(r => r.type === 1).map(r => r.data) : [];
      const mxHosts = mxRes.ok
        ? mxRes.answers
            .filter(r => r.type === 15)
            .map(r => {
              const parts = r.data.trim().split(/\s+/);
              return { pref: parseInt(parts[0], 10) || 10, host: (parts[1] || '').replace(/\.$/, '') };
            })
            .filter(m => m.host)
            .sort((a, b) => a.pref - b.pref)
        : [];

      const uniqueMxHosts = [...new Set(mxHosts.map(m => m.host))].slice(0, 2);
      const mxIpResults = await Promise.all(
        uniqueMxHosts.map(async (host) => {
          const r = await queryRblDns(host, 'A');
          const ips = r.ok ? r.answers.filter(a => a.type === 1).map(a => a.data) : [];
          return { host, ips };
        })
      );

      const seenIps = new Set();
      for (const m of mxIpResults) {
        for (const ip of m.ips) {
          if (!seenIps.has(ip)) {
            seenIps.add(ip);
            resolvedIps.push({ ip, role: `MX (${m.host})` });
          }
        }
      }
      for (const ip of aIps) {
        if (!seenIps.has(ip)) {
          seenIps.add(ip);
          resolvedIps.push({ ip, role: 'Web / A Record' });
        }
      }
      scannedIp = (forcedIp && (ipv4Regex.test(forcedIp) || isValidIpv6(forcedIp)))
        ? forcedIp
        : (resolvedIps[0]?.ip || null);
    }

    const ptrArpa = getPtrArpaName(scannedIp);
    const [ptrRes, ipOrg] = await Promise.all([
      ptrArpa ? queryRblDns(ptrArpa, 'PTR') : Promise.resolve({ ok: false, answers: [] }),
      scannedIp ? lookupIpOrg(scannedIp) : Promise.resolve(null)
    ]);
    const ptrHost = ptrRes.ok
      ? ptrRes.answers.filter(r => r.type === 12).map(r => r.data.replace(/\.$/, '')).join(', ') || null
      : null;

    const scanningIpv6 = Boolean(scannedIp && isValidIpv6(scannedIp));
    const activeIpCatalog = scanningIpv6 ? IPV6_RBL_CATALOG : IP_RBL_CATALOG;
    const ipBatches = (scannedIp && (ipv4Regex.test(scannedIp) || scanningIpv6))
      ? Math.ceil(activeIpCatalog.length / BATCH_SIZE)
      : 0;
    const domainBatches = (!isIpv4 && !isIpv6) ? Math.ceil(DOMAIN_RBL_CATALOG.length / BATCH_SIZE) : 0;
    const totalLists = (ipBatches > 0 ? activeIpCatalog.length : 0) + (domainBatches > 0 ? DOMAIN_RBL_CATALOG.length : 0);

    return new Response(JSON.stringify({
      input: isIpv6 ? rawTarget : cleanTarget,
      inputType: isIpv4 ? 'IPv4 Address' : isIpv6 ? 'IPv6 Address' : 'Domain Name',
      scannedIp,
      resolvedIps,
      ptrHost,
      ipOrg: ipOrg || (scannedIp ? 'Unknown Network' : 'No IP Resolved'),
      spamhausDqsActive: Boolean(dqsKey),
      ipBatches,
      domainBatches,
      totalLists
    }), {
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // PHASE 2: Execute a single IP or Domain batch (max 22 zones per Worker call)
  if (phase === 'domain_batch') {
    const slice = DOMAIN_RBL_CATALOG.slice(batchIndex * BATCH_SIZE, (batchIndex + 1) * BATCH_SIZE);
    const checks = await runWithConcurrency(slice, 6, (rbl) => evaluateRblZone(cleanTarget, false, rbl, dqsKey));
    return new Response(JSON.stringify({ checks }), {
      headers: { 'Content-Type': 'application/json' }
    });
  }

  if (phase === 'ip_batch') {
    const ipTarget = (ipv4Regex.test(forcedIp) || isValidIpv6(forcedIp))
      ? forcedIp
      : (isIpv4 ? cleanTarget : isIpv6 ? rawTarget : '');
    if (!ipTarget) {
      return new Response(JSON.stringify({ checks: [] }), { headers: { 'Content-Type': 'application/json' } });
    }
    const activeIpCatalog = isValidIpv6(ipTarget) ? IPV6_RBL_CATALOG : IP_RBL_CATALOG;
    const slice = activeIpCatalog.slice(batchIndex * BATCH_SIZE, (batchIndex + 1) * BATCH_SIZE);
    const checks = await runWithConcurrency(slice, 6, (rbl) => evaluateRblZone(ipTarget, true, rbl, dqsKey));
    return new Response(JSON.stringify({ checks }), {
      headers: { 'Content-Type': 'application/json' }
    });
  }

  return new Response(JSON.stringify({ error: 'Invalid blacklist scan phase.' }), {
    status: 400,
    headers: { 'Content-Type': 'application/json' }
  });
}