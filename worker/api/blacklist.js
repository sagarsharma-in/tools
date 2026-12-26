import { classifyIp } from "../lib/ip-providers.js";
// BACKEND API ENDPOINT #10: /api/blacklist (Batched 66-List Scanner for Tool #11)
// Answers /api/blacklist (served as /tools/api/blacklist).
import { classifyMailProvider } from "../lib/mail-providers.js";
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
  const isIpv4 = classifyIp(cleanTarget)?.version === 4;
  const parsedTarget = classifyIp(rawTarget);
  const isIpv6 = parsedTarget?.version === 6;
  const validForced = forcedIp ? classifyIp(forcedIp) : null;
  if ((parsedTarget && parsedTarget.local) || (forcedIp && (!validForced || validForced.local))) {
    return Response.json({error: 'Only public IP addresses can be checked against external blocklists.'}, {status:400});
  }

  if ((rawTarget.includes(':') && !isIpv6) || (!isIpv6 && !cleanTarget) || (!isIpv4 && !isIpv6 && !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(cleanTarget))) {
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
    let mxCoverage = null;

    if (isIpv4) {
      scannedIp = cleanTarget;
      resolvedIps = [{ ip: cleanTarget, role: 'Direct IP Input' }];
    } else if (isIpv6) {
      scannedIp = rawTarget;
      resolvedIps = [{ ip: rawTarget, role: 'IPv6 Input' }];
    } else {
      const [aRes, aaaaRes, mxRes] = await Promise.all([
        queryRblDns(cleanTarget, 'A'),
        queryRblDns(cleanTarget, 'AAAA'),
        queryRblDns(cleanTarget, 'MX')
      ]);
      const aIps = [aRes, aaaaRes].flatMap(r => r.ok ? r.answers.filter(a => a.type === 1 || a.type === 28).map(a => a.data) : []);
      const routing = classifyMailProvider(mxRes.ok ? mxRes.answers.filter(r=>r.type===15).map(r=>r.data) : [], cleanTarget).routing;
      const allHosts = [...new Set(routing.records.filter(r=>r.host!=='.').map(r=>r.host))];
      // First cover distinct service groups, then fill remaining slots in MX priority order.
      // Six hosts = at most twelve A/AAAA queries, bounded for the free Worker.
      const representatives = routing.providers.map(p=>p.records[0].host);
      const uniqueMxHosts = [...new Set([...representatives,...allHosts])].slice(0,6);
      mxCoverage = { total:allHosts.length, attempted:uniqueMxHosts.length, omitted:allHosts.filter(h=>!uniqueMxHosts.includes(h)), dnsAvailable:mxRes.ok && (mxRes.rcode===0 || mxRes.rcode===3), nullMx:routing.nullMx };
      const mxIpResults = await runWithConcurrency(uniqueMxHosts, 3, async (host) => {
          const responses = await Promise.all([queryRblDns(host, 'A'), queryRblDns(host, 'AAAA')]);
          const ips = responses.flatMap(r => r.ok ? r.answers.filter(a => a.type === 1 || a.type === 28).map(a => a.data) : []);
          return { host, ips };
        });

      const seenIps = new Set();
      for (const m of mxIpResults) {
        for (const ip of m.ips) {
          if (classifyIp(ip) && !classifyIp(ip).local && !seenIps.has(ip)) {
            seenIps.add(ip);
            resolvedIps.push({ ip, role: `MX (${m.host})` });
          }
        }
      }
      for (const ip of aIps) {
        if (classifyIp(ip) && !classifyIp(ip).local && !seenIps.has(ip)) {
          seenIps.add(ip);
          resolvedIps.push({ ip, role: 'Web / A or AAAA record' });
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
      mxCoverage,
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