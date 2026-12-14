// DNS, IP and blacklist helpers shared by the API endpoints.
// makeHelpers(env, request) gives each request its own copy, so helpers can read secrets from env.
export function makeHelpers(env, request) {

  // --------------------------------------------------------------------------
  // SHARED BACKEND HELPER FUNCTIONS & EXTERNAL API INTEGRATIONS
  // --------------------------------------------------------------------------

  /**
   * [EXTERNAL API #1]: Cloudflare DNS-over-HTTPS (DoH) JSON API
   * Endpoint: https://cloudflare-dns.com/dns-query
   * Purpose: Performs fast, privacy-preserving DNS lookups for A, AAAA, MX, TXT, NS, CNAME, PTR, CAA, TLSA, SRV
   */
  async function queryDNS(name, type) {
    const fetchDoH = async (endpoint) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2200);
      try {
        const res = await fetch(endpoint, {
          headers: { Accept: 'application/dns-json' },
          signal: controller.signal
        });
        clearTimeout(timer);
        if (!res.ok) return null;
        const data = await res.json();
        return Array.isArray(data.Answer) ? data.Answer : [];
      } catch {
        clearTimeout(timer);
        return null;
      }
    };

    // 1. Try Cloudflare DoH first
    const cfAns = await fetchDoH(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
    );
    if (cfAns && cfAns.length > 0) return cfAns;

    // 2. Instant fallback to Google Public DoH if Cloudflare timed out or missed a cold record
    const gAns = await fetchDoH(
      `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
    );
    return gAns || cfAns || [];
  }

  // Helper: Clean quotes from DNS TXT record strings
  const cleanTxtVal = (r) => (r.data || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '');

  // Helper: Build IPv4 or IPv6 Reverse DNS (.in-addr.arpa / .ip6.arpa) query string
  function getPtrArpaName(ip) {
    if (!ip) return null;
    if (ip.includes('.')) {
      return ip.split('.').reverse().join('.') + '.in-addr.arpa';
    }
    if (ip.includes(':')) {
      const parts = ip.split('::');
      const left = parts[0] ? parts[0].split(':') : [];
      const right = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
      const missing = 8 - (left.length + right.length);
      const full = [...left, ...Array(Math.max(0, missing)).fill('0000'), ...right]
        .map(h => h.padStart(4, '0'))
        .join('');
      if (full.length === 32) {
        return full.split('').reverse().join('.') + '.ip6.arpa';
      }
    }
    return null;
  }

  /**
   * [EXTERNAL API #2]: ipwho.is IP Geolocation & ASN Lookup API
   * Endpoint: https://ipwho.is/{ip}
   * Purpose: Identifies the network owner/ISP/ASN of mail servers and web hosts
   */
  async function lookupIpOrg(ip) {
    if (!ip) return null;
    const ipapiKey = (env && env.IPAPI_IS_KEY) ? String(env.IPAPI_IS_KEY).trim() : '';

    // 1. Primary: ipapi.is (uses your Runtime secret to avoid shared ipwho.is rate limits)
    if (ipapiKey) {
      const c1 = new AbortController();
      const t1 = setTimeout(() => c1.abort(), 2200);
      try {
        const r1 = await fetch(
          `https://api.ipapi.is/?q=${encodeURIComponent(ip)}&key=${encodeURIComponent(ipapiKey)}`,
          { signal: c1.signal }
        );
        clearTimeout(t1);
        if (r1.ok) {
          const d1 = await r1.json();
          const org1 = d1.company?.name || d1.asn?.org || d1.datacenter?.datacenter;
          if (org1) return org1;
        }
      } catch {
        clearTimeout(t1);
      }
    }

    // 2. Fallback: ipwho.is
    const c2 = new AbortController();
    const t2 = setTimeout(() => c2.abort(), 2000);
    try {
      const ipRes = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, { signal: c2.signal });
      clearTimeout(t2);
      if (ipRes.ok) {
        const ipData = await ipRes.json();
        const org = ipData.connection?.org || ipData.connection?.isp;
        if (org) return org;
      }
    } catch {
      clearTimeout(t2);
    }
    return null;
  }

  /**
   * Concurrency Pool Helper:
   * Cloudflare Workers allows 6 simultaneous outgoing connections per invocation.
   * Running tasks through a 6-slot pool ensures per-query timeouts only count
   * actual network wait time instead of queue wait time.
   */
  async function runWithConcurrency(items, limit, workerFn) {
    const results = new Array(items.length);
    let nextIdx = 0;
    async function slot() {
      while (nextIdx < items.length) {
        const i = nextIdx++;
        results[i] = await workerFn(items[i], i);
      }
    }
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => slot()));
    return results;
  }

  /**
   * Single-shot DoH helper for DNSBL/RBL queries (3.5s active network timeout).
   */
  async function queryRblDns(name, type = 'A') {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
        {
          headers: { Accept: 'application/dns-json' },
          signal: controller.signal
        }
      );
      clearTimeout(timer);
      if (!res.ok) return { ok: false, answers: [] };
      const data = await res.json();
      return {
        ok: true,
        rcode: data.Status,
        answers: Array.isArray(data.Answer) ? data.Answer : []
      };
    } catch {
      clearTimeout(timer);
      return { ok: false, answers: [] };
    }
  }

  // Active DNSBL Catalog (55 IPv4 + 11 Domain = 66 Active Lists, dead zones like SORBS/NixSPAM excluded)
  const IP_RBL_CATALOG = [
    // --- Batch 0: Core High-Impact Lists (Also used by Tools #8 & #9) ---
    { zone: 'zen.spamhaus.org', dqsZone: 'zen.dq.spamhaus.net', name: 'Spamhaus ZEN (SBL/CSS/XBL/PBL)', delistPrefix: 'https://check.spamhaus.org/listed/?searchterm=', core: true, ipv6: true },
    { zone: 'b.barracudacentral.org', name: 'Barracuda Reputation (BRBL)', delist: 'https://www.barracudacentral.org/rbl/removal-request', core: true, ipv6: true },
    { zone: 'bl.spamcop.net', name: 'SpamCop (SCBL)', delist: 'https://www.spamcop.net/bl.shtml', core: true },
    { zone: 'psbl.surriel.com', name: 'PSBL (Passive Spam Block List)', delist: 'https://psbl.org/remove', core: true },
    { zone: 'bl.0spam.org', name: '0spam Main DNSBL', delist: 'https://0spam.org/check', core: true, ipv6: true },
    { zone: 'rbl.0spam.org', name: '0spam Realtime (RBL)', delist: 'https://0spam.org/check', core: true, ipv6: true },
    { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT Level 1 (IP)', delist: 'https://www.uceprotect.net/en/rblcheck.php', core: true },
    { zone: 'dnsbl-2.uceprotect.net', name: 'UCEPROTECT Level 2 (Network)', delist: 'https://www.uceprotect.net/en/rblcheck.php', core: true },
    { zone: 'dnsbl-3.uceprotect.net', name: 'UCEPROTECT Level 3 (ASN)', delist: 'https://www.uceprotect.net/en/rblcheck.php', core: true },
    { zone: 'bl.mailspike.net', name: 'Mailspike Blacklist (BL)', delist: 'https://mailspike.org/iplookup.html', core: true },
    { zone: 'z.mailspike.net', name: 'Mailspike Zero-Hour (Z)', delist: 'https://mailspike.org/iplookup.html', core: true },
    { zone: 'ips.backscatterer.org', name: 'Backscatterer', delist: 'https://www.backscatterer.org/?target=test', core: true },
    { zone: 'bl.blocklist.de', name: 'Blocklist.de', delist: 'https://www.blocklist.de/en/search.html', core: true, ipv6: true },
    { zone: 'dnsbl.dronebl.org', name: 'DroneBL', delist: 'https://dronebl.org/lookup', core: true, ipv6: true },
    { zone: 'dnsbl.spfbl.net', name: 'SPFBL DNSBL', delist: 'https://spfbl.net/en/dnsbl/', core: true, ipv6: true },

    // --- Extended Active Lists (Batched in Tool #11) ---
    { zone: 'bl.spameatingmonkey.net', name: 'Spam Eating Monkey (SEM-BLACK)', delist: 'https://spameatingmonkey.com/lookup' },
    { zone: 'backscatter.spameatingmonkey.net', name: 'SEM Backscatter', delist: 'https://spameatingmonkey.com/lookup' },
    { zone: 'netbl.spameatingmonkey.net', name: 'SEM Network Blocklist', delist: 'https://spameatingmonkey.com/lookup' },
    { zone: 'bl.nordspam.com', name: 'NordSpam IP Blocklist', delist: 'https://www.nordspam.com/tools/ip-lookup/', ipv6: true },
    { zone: 'truncate.gbudb.net', name: 'GBUdb Truncate', delist: 'https://www.gbudb.com/truncate/' },
    { zone: 'all.s5h.net', name: 's5h.net DNSBL', delist: 'https://www.usenix.org.uk/content/rbl.html', ipv6: true },
    { zone: 'bl.suomispam.net', name: 'Suomispam RBL', delist: 'https://suomispam.net/' },
    { zone: 'db.wpbl.info', name: 'WPBL (Weighted Private Block List)', delist: 'https://wpbl.info/' },
    { zone: 'rbl.interserver.net', name: 'InterServer RBL', delist: 'https://rbl.interserver.net/' },
    { zone: 'dnsbl.justspam.org', name: 'JustSpam.org', delist: 'https://www.justspam.org/' },
    { zone: 'dnsbl.kempt.net', name: 'Kempt.net DNSBL', delist: 'https://www.kempt.net/' },
    { zone: 'nbl.0spam.org', name: '0spam Network (NBL)', delist: 'https://0spam.org/check' },
    { zone: 'bl.nosolicitado.org', name: 'NoSolicitado.org', delist: 'https://www.nosolicitado.org/' },
    { zone: 'bl.worst.nosolicitado.org', name: 'NoSolicitado Worst', delist: 'https://www.nosolicitado.org/' },
    { zone: 'spam.dnsbl.anonmails.de', name: 'Anonmails.de DNSBL', delist: 'https://www.anonmails.de/dnsbl.php' },
    { zone: 'bl.mail-abuse.org', name: 'Mail-Abuse.org', delist: 'https://www.mail-abuse.org/' },
    { zone: 'hostkarma.junkemailfilter.com', name: 'JunkEmailFilter HostKarma', delist: 'https://wiki.junkemailfilter.com/index.php/Spam_DNS_Lists' },
    { zone: 'rbl.efnetrbl.org', name: 'EFnet RBL', delist: 'https://rbl.efnetrbl.org/' },
    { zone: 'ubl.unsubscore.com', name: 'LashBack UBL', delist: 'https://blacklist.lashback.com/' },
    { zone: 'mail-abuse.blacklist.jippg.org', name: 'JIPPG Mail-Abuse', delist: 'https://blacklist.jippg.org/' },
    { zone: 'rbl.blockedservers.com', name: 'BlockedServers RBL', delist: 'https://www.blockedservers.com/' },
    { zone: 'spam.rbl.blockedservers.com', name: 'BlockedServers Spam', delist: 'https://www.blockedservers.com/' },
    { zone: 'netscan.rbl.blockedservers.com', name: 'BlockedServers Netscan', delist: 'https://www.blockedservers.com/' },
    { zone: 'bl.fmb.la', name: 'FMB.la IP Blocklist', delist: 'https://www.fmb.la/' },
    { zone: 'rbl.realtimeblacklist.com', name: 'RealtimeBlacklist.com', delist: 'https://www.realtimeblacklist.com/' },
    { zone: 'dnsbl.calivent.com.pe', name: 'Calivent DNSBL', delist: 'https://www.calivent.com.pe/' },
    { zone: 'cbl.anti-spam.org.cn', name: 'Anti-Spam.org.cn (CBL)', delist: 'https://www.anti-spam.org.cn/' },
    { zone: 'cdl.anti-spam.org.cn', name: 'Anti-Spam.org.cn (CDL)', delist: 'https://www.anti-spam.org.cn/' },
    { zone: 'bl.konstant.no', name: 'Konstant.no DNSBL', delist: 'https://www.konstant.no/' },
    { zone: 'bl.scientificspam.net', name: 'ScientificSpam IP', delist: 'https://www.scientificspam.net/' },
    { zone: 'rbl.schulte.org', name: 'Schulte.org RBL', delist: 'https://rbl.schulte.org/' },
    { zone: 'bl.ipv6.spameatingmonkey.net', name: 'SEM IPv4/Mixed Relay', delist: 'https://spameatingmonkey.com/lookup', ipv6: true },
    { zone: 'korea.services.net', name: 'Korea Services RBL', delist: 'http://korea.services.net/' },
    { zone: 'singular.ttk.pte.hu', name: 'Singular TTK PTE', delist: 'https://singular.ttk.pte.hu/' },
    { zone: 'dnsbl.zapbl.net', name: 'ZapBL DNSBL', delist: 'https://zapbl.net/' },
    { zone: 'b.barracudacentral.org', name: 'Barracuda (Secondary Check)', delist: 'https://www.barracudacentral.org/rbl/removal-request', skipDup: true }
  ].filter(x => !x.skipDup);

  const DOMAIN_RBL_CATALOG = [
    { zone: 'dbl.spamhaus.org', dqsZone: 'dbl.dq.spamhaus.net', name: 'Spamhaus Domain Block List (DBL)', delistPrefix: 'https://check.spamhaus.org/listed/?searchterm=', core: true },
    { zone: 'zrd.dq.spamhaus.net', dqsZone: 'zrd.dq.spamhaus.net', dqsOnly: true, name: 'Spamhaus Zero Reputation Domains (ZRD)', delistPrefix: 'https://check.spamhaus.org/listed/?searchterm=', core: true },
    { zone: 'multi.surbl.org', name: 'SURBL Multi URI Blocklist', delist: 'https://www.surbl.org/surbl-analysis', core: true },
    { zone: 'multi.uribl.com', name: 'URIBL Domain Blacklist', delistPrefix: 'https://lookup.uribl.com/?domain=', core: true },
    { zone: 'dbl.nordspam.com', name: 'NordSpam Domain Blocklist', delist: 'https://www.nordspam.com/tools/domain-lookup/', core: true },
    { zone: 'urired.spameatingmonkey.net', name: 'Spam Eating Monkey (SEM-URIRED)', delist: 'https://spameatingmonkey.com/lookup', core: true },
    { zone: 'fresh.spameatingmonkey.net', name: 'SEM Fresh Domains (<5 days)', delist: 'https://spameatingmonkey.com/lookup' },
    { zone: 'fresh15.spameatingmonkey.net', name: 'SEM Fresh15 Domains (<15 days)', delist: 'https://spameatingmonkey.com/lookup' },
    { zone: 'dbl.0spam.org', name: '0spam Domain Blocklist (DBL)', delist: 'https://0spam.org/check' },
    { zone: 'dbl.suomispam.net', name: 'Suomispam Domain Blocklist', delist: 'https://suomispam.net/' },
    { zone: 'public.sarbl.org', name: 'SARBL Domain Blocklist', delist: 'https://sarbl.org/' }
  ];

  function decodeSpamhausCodes(codes, isDomain) {
    const ipMap = {
      '127.0.0.2': 'SBL (Direct Spam Source)',
      '127.0.0.3': 'CSS (Snowshoe / Hijacked IP)',
      '127.0.0.4': 'XBL / CBL (Malware / Botnet)',
      '127.0.0.9': 'SBL DROP/EDROP',
      '127.0.0.10': 'PBL (ISP Policy — End-User Dynamic IP)',
      '127.0.0.11': 'PBL (Spamhaus Policy — Unauthenticated IP)'
    };
    const dblMap = {
      '127.0.1.2': 'DBL Spam Domain',
      '127.0.1.4': 'DBL Phishing Domain',
      '127.0.1.5': 'DBL Malware Domain',
      '127.0.1.6': 'DBL Botnet C&C Domain',
      '127.0.1.102': 'DBL Abused Legit Spam',
      '127.0.1.103': 'DBL Abused Spammed Redirector',
      '127.0.1.104': 'DBL Abused Legit Phish',
      '127.0.1.105': 'DBL Abused Legit Malware'
    };
    const map = isDomain ? dblMap : ipMap;
    const labels = codes.map(c => map[c] ? `${c} (${map[c]})` : c);
    return labels.join(', ');
  }

  async function evaluateRblZone(target, isIp, rbl, dqsKey) {
    const displayTarget = target;
    const category = isIp ? 'IP Blacklist' : 'Domain Blacklist';
    const delistUrl = rbl.delistPrefix
      ? rbl.delistPrefix + encodeURIComponent(displayTarget)
      : rbl.delist;

    // Handle DQS-only zones (e.g. Spamhaus ZRD) when no DQS key is configured
    if (rbl.dqsOnly && !dqsKey) {
      return {
        name: rbl.name,
        zone: rbl.zone,
        category,
        status: 'manual_check',
        listed: false,
        returnCodes: [],
        latencyMs: 0,
        reason: 'Requires free Spamhaus DQS key (SPAMHAUS_DQS_KEY secret)',
        delistUrl
      };
    }

    const usingDqs = Boolean(dqsKey && rbl.dqsZone);
    const activeZone = usingDqs ? `${dqsKey}.${rbl.dqsZone}` : rbl.zone;
    
    let prefix = target;
    if (isIp) {
      if (target.includes(':')) {
        const arpa = getPtrArpaName(target);
        if (!arpa) {
          return {
            name: rbl.name,
            zone: usingDqs ? `${rbl.zone} (via DQS)` : rbl.zone,
            category,
            status: 'timeout',
            listed: false,
            returnCodes: [],
            latencyMs: 0,
            reason: 'Invalid IPv6 address format',
            delistUrl
          };
        }
        prefix = arpa.replace(/\.ip6\.arpa$/i, '');
      } else {
        prefix = target.split('.').reverse().join('.');
      }
    }

    const queryHost = `${prefix}.${activeZone}`;

    const start = Date.now();
    const dnsRes = await queryRblDns(queryHost, 'A');
    const latencyMs = Date.now() - start;

    if (!dnsRes.ok) {
      return {
        name: rbl.name,
        zone: usingDqs ? `${rbl.zone} (via DQS)` : rbl.zone,
        category,
        status: 'timeout',
        listed: false,
        returnCodes: [],
        latencyMs,
        reason: 'DNSBL query timed out (>3.5s)',
        delistUrl
      };
    }

    const aValues = dnsRes.answers.filter(r => r.type === 1).map(r => r.data);

    // Ignore JunkEmailFilter HostKarma whitelist/neutral codes (only 127.0.0.2 is blacklisted)
    const filteredValues = rbl.zone === 'hostkarma.junkemailfilter.com'
      ? aValues.filter(ip => ip === '127.0.0.2')
      : aValues;

    // Detect public-resolver / rate-limit refusal codes
    const resolverBlockedCodes = filteredValues.filter(ip =>
      ip === '127.255.255.252' ||
      ip === '127.255.255.254' ||
      ip === '127.255.255.255' ||
      ((rbl.zone === 'multi.uribl.com' || rbl.zone === 'multi.surbl.org') && ip === '127.0.0.1')
    );

    const validListings = filteredValues.filter(ip =>
      /^127\.\d+\.\d+\.\d+$/.test(ip) && !resolverBlockedCodes.includes(ip)
    );

    if (validListings.length > 0) {
      let reason = `Listed (${validListings.join(', ')})`;
      if (rbl.dqsZone) {
        reason = `Spamhaus Hit: ${decodeSpamhausCodes(validListings, !isIp)}`;
      } else {
        const txtRes = await queryRblDns(queryHost, 'TXT');
        const txtReason = txtRes.ok
          ? txtRes.answers.filter(r => r.type === 16).map(cleanTxtVal).join(' ')
          : '';
        if (txtReason) reason = txtReason;
      }
      return {
        name: rbl.name,
        zone: usingDqs ? `${rbl.zone} (via DQS)` : rbl.zone,
        category,
        status: 'listed',
        listed: true,
        returnCodes: validListings,
        latencyMs,
        reason,
        delistUrl
      };
    }

    if (resolverBlockedCodes.length > 0) {
      return {
        name: rbl.name,
        zone: usingDqs ? `${rbl.zone} (via DQS)` : rbl.zone,
        category,
        status: 'manual_check',
        listed: false,
        returnCodes: resolverBlockedCodes,
        latencyMs,
        reason: rbl.dqsZone
          ? `Public DoH restricted (${resolverBlockedCodes.join(', ')}) — add free SPAMHAUS_DQS_KEY secret or verify directly`
          : `Public DoH resolver restricted (${resolverBlockedCodes.join(', ')}) — verify directly`,
        delistUrl
      };
    }

    return {
      name: rbl.name,
      zone: usingDqs ? `${rbl.zone} (via DQS)` : rbl.zone,
      category,
      status: 'clean',
      listed: false,
      returnCodes: [],
      latencyMs,
      reason: null,
      delistUrl
    };
  }

  /**
   * Shared Helper: Used by Tools #8 & #9 (runs the high-impact core tier in 1 fast call)
   */
  async function runRblChecks(cleanTarget) {
    if (!cleanTarget) return null;
    const dqsKey = (env && env.SPAMHAUS_DQS_KEY) ? String(env.SPAMHAUS_DQS_KEY).trim() : '';
    const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    const isIpv4 = ipv4Regex.test(cleanTarget);
    const isIpv6 = !isIpv4 && cleanTarget.includes(':') && !cleanTarget.includes('://') && /^[0-9a-fA-F:]+$/.test(cleanTarget);
    const isIp = isIpv4 || isIpv6;

    const list = isIpv6
      ? IP_RBL_CATALOG.filter(r => r.ipv6 === true)
      : (isIpv4 ? IP_RBL_CATALOG : DOMAIN_RBL_CATALOG).filter(r => r.core);

    const checks = await runWithConcurrency(list, 6, (rbl) => evaluateRblZone(cleanTarget, isIp, rbl, dqsKey));

    return {
      target: cleanTarget,
      type: isIpv4 ? 'IPv4 Address' : isIpv6 ? 'IPv6 Address' : 'Domain Name',
      listedCount: checks.filter(c => c.status === 'listed').length,
      cleanCount: checks.filter(c => c.status === 'clean').length,
      manualCount: checks.filter(c => c.status === 'manual_check').length,
      timeoutCount: checks.filter(c => c.status === 'timeout').length,
      totalChecked: checks.length,
      checks
    };
  }

  // Shared Helper: Identify Email Service Provider from MX Records (Vendor-Neutral, 35+ Global Providers)
  function identifyEmailProvider(mxList, domainName) {
    if (!mxList || mxList.length === 0) return 'None — No Email Server Configured (Cannot Receive Emails)';
    const mxJoined = mxList.join(' ').toLowerCase();

    const emailProviders = [
      { match: 'google.com', name: 'Google Workspace (Gmail for Business)' },
      { match: 'googlemail.com', name: 'Google Workspace (Gmail for Business)' },
      { match: 'mail.protection.outlook.com', name: 'Microsoft 365 (Exchange Online)' },
      { match: 'zoho.com', name: 'Zoho Mail (Global)' },
      { match: 'zoho.in', name: 'Zoho Mail (India)' },
      { match: 'zoho.eu', name: 'Zoho Mail (Europe)' },
      { match: 'zoho.com.au', name: 'Zoho Mail (Australia)' },
      { match: 'protonmail.ch', name: 'Proton Mail' },
      { match: 'proton.me', name: 'Proton Mail' },
      { match: 'messagingengine.com', name: 'Fastmail' },
      { match: 'tutanota.de', name: 'Tuta Mail' },
      { match: 'titan.email', name: 'Titan Email' },
      { match: 'flockmail.com', name: 'Titan / FlockMail' },
      { match: 'emailsrvr.com', name: 'Rackspace Email / Hosted Exchange' },
      { match: 'secureserver.net', name: 'GoDaddy Workspace Email' },
      { match: 'mimecast.com', name: 'Mimecast Email Security Gateway' },
      { match: 'pphosted.com', name: 'Proofpoint Email Security' },
      { match: 'ppe-hosted.com', name: 'Proofpoint Essentials' },
      { match: 'barracudanetworks.com', name: 'Barracuda Email Security Gateway' },
      { match: 'iphmx.com', name: 'Cisco Secure Email (IronPort)' },
      { match: 'icloud.com', name: 'Apple iCloud+ Custom Domain Mail' },
      { match: 'yahoodns.net', name: 'Yahoo Business Mail' },
      { match: 'privateemail.com', name: 'Namecheap Private Email' },
      { match: 'registrar-servers.com', name: 'Namecheap Basic Email / Forwarding' },
      { match: 'forwardemail.net', name: 'ForwardEmail.net' },
      { match: 'improvmx.com', name: 'ImprovMX Email Forwarding' },
      { match: 'cloudflare.net', name: 'Cloudflare Email Routing' },
      { match: 'amazonses.com', name: 'Amazon SES / WorkMail' },
      { match: 'awsapps.com', name: 'Amazon WorkMail' },
      { match: 'mailgun.org', name: 'Mailgun' },
      { match: 'sendgrid.net', name: 'SendGrid' },
      { match: 'ovh.net', name: 'OVHcloud Mail' },
      { match: 'ionos.com', name: 'IONOS Mail' },
      { match: '1and1.com', name: 'IONOS (1&1) Mail' },
      { match: 'hostinger.com', name: 'Hostinger Business Email' },
      { match: 'hostedemail.com', name: 'Tucows / Hover / OpenSRS Hosted Email' },
      { match: 'rediffmailpro.com', name: 'Rediffmail Pro' },
      { match: 'yandex.net', name: 'Yandex 360 Mail' }
    ];

    for (const ep of emailProviders) {
      if (mxJoined.includes(ep.match)) return ep.name;
    }

    if (mxJoined.includes(`mail.${domainName}`) || mxJoined.includes(` ${domainName}`)) {
      return 'Self-Hosted / Web Hosting (cPanel / Plesk / Postfix) Mail Server';
    }

    return `Custom Mail Server (${mxList[0].split(' ').pop().replace(/\.$/, '')})`;
  }

  return { queryDNS, cleanTxtVal, getPtrArpaName, lookupIpOrg, runWithConcurrency, queryRblDns, IP_RBL_CATALOG, DOMAIN_RBL_CATALOG, decodeSpamhausCodes, evaluateRblZone, runRblChecks, identifyEmailProvider };
}
