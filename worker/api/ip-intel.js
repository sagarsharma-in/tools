// BACKEND API ENDPOINT #11: /api/ip-intel (Used by Tool #12 - Sign-In Log & IP Check)
// Unified, uncached, quota-free IP intelligence with multi-provider fallback + BYOK AbuseIPDB (60-day).
import { makeHelpers } from "../lib/helpers.js";

const USER_AGENT = "SagarSharmaTools/2.0 (+https://sagarsharma.in/tools)";

function jsonResp(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      ...extraHeaders,
    },
  });
}

export async function handle({ request, env, url }) {
  const { queryDNS, getPtrArpaName } = makeHelpers(env, request);

  const ip = (url.searchParams.get("ip") || "").trim();
  const ipv4Regex = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const isIpv4 = ipv4Regex.test(ip) && ip.split(".").every((n) => Number(n) <= 255);
  const isIpv6 = ip.includes(":") && /^[0-9a-fA-F:]+$/.test(ip);

  if (!isIpv4 && !isIpv6) {
    return jsonResp({ error: "Invalid IPv4 or IPv6 address." }, 400);
  }

  // Catch private / internal / loopback / CGNAT IPs immediately
  const isPrivateIp = isIpv4
    ? /^(10\.|127\.|192\.168\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip)
    : /^(::1$|fc|fd|fe80)/i.test(ip);

  // BYOK AbuseIPDB key passed via header only (never stored or logged)
  const byokAbuseKey = (request.headers.get("X-AbuseIPDB-Key") || "").trim();

  if (isPrivateIp) {
    return jsonResp({
      ip,
      isPrivate: true,
      verdict: "Private / Internal IP",
      verdictLevel: "ok",
      verdictReason: "Internal network address (RFC 1918 / Loopback / CGNAT) — not routable on the public internet.",
      executiveAction: "No external threat. Confirm this address belongs to your internal corporate LAN or VPN pool.",
      geo: { city: "Internal Network", region: "", country: "", countryCode: "", lat: null, lon: null, timezone: "" },
      network: { org: "Private / Local Network", asn: null, type: "Private", domain: null },
      ptrHost: null,
      flags: { tor: false, vpn: false, proxy: false, datacenter: false, abuser: false, mobile: false, vpnService: null },
      threatFlags: [],
      benignFlags: ["Internal / Private IP"],
      abuse: { provided: Boolean(byokAbuseKey), available: false, score: null, totalReports: 0, lastReportedAt: null, usageType: null, error: null },
      rdap: null,
      engines: { geoSource: "local", threatVerified: true, abuseipdb: false },
    });
  }

  const fetchJsonTimeout = async (targetUrl, ms = 7000, opts = {}) => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), ms);
    try {
      const r = await fetch(targetUrl, { ...opts, signal: c.signal });
      clearTimeout(t);
      const text = await r.text();
      let data = null;
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
      return { ok: r.ok, status: r.status, data };
    } catch {
      clearTimeout(t);
      return { ok: false, status: 0, data: null };
    }
  };

  async function lookupRdapAndPtr() {
    const ptrArpa = getPtrArpaName(ip);
    const ptrTask = ptrArpa ? queryDNS(ptrArpa, "PTR") : Promise.resolve([]);

    const rdapTask = (async () => {
      const rdapHeaders = { Accept: "application/rdap+json, application/json", "User-Agent": USER_AGENT };
      let rdapUrl = `https://rdap.arin.net/registry/ip/${encodeURIComponent(ip)}`;

      if (isIpv4) {
        const firstOctet = ip.split(".")[0];
        const prefix8 = `${firstOctet}.0.0.0/8`;
        const bootRes = await fetchJsonTimeout("https://data.iana.org/rdap/ipv4.json", 5000, {
          cf: { cacheTtl: 86400, cacheEverything: true },
        });
        if (bootRes.ok && Array.isArray(bootRes.data?.services)) {
          for (const [prefixes, urls] of bootRes.data.services) {
            if (prefixes.includes(prefix8)) {
              const base = urls.find((u) => u.startsWith("https://")) || urls[0];
              if (base) rdapUrl = `${base.endsWith("/") ? base : base + "/"}ip/${encodeURIComponent(ip)}`;
              break;
            }
          }
        }
      }

      const res = await fetchJsonTimeout(rdapUrl, 5500, { headers: rdapHeaders, redirect: "follow" });
      if (!res.ok || !res.data) return null;
      const r = res.data;

      let orgName = null;
      let abuseEmail = null;
      const scanEnt = (ents) => {
        if (!Array.isArray(ents)) return;
        for (const e of ents) {
          const roles = (e.roles || []).map((x) => x.toLowerCase());
          const v = e.vcardArray?.[1] || [];
          const fn = v.find((x) => x[0] === "fn")?.[3];
          const email = v.find((x) => x[0] === "email")?.[3];
          if (!orgName && fn && (roles.includes("registrant") || roles.includes("administrative") || roles.includes("technical"))) {
            orgName = String(fn);
          }
          if (!abuseEmail && email && (roles.includes("abuse") || /abuse/i.test(String(email)))) {
            abuseEmail = String(email);
          }
          if (Array.isArray(e.entities)) scanEnt(e.entities);
        }
      };
      scanEnt(r.entities);

      const cidrObj = Array.isArray(r.cidr0_cidrs) && r.cidr0_cidrs[0];
      const cidr = cidrObj
        ? `${cidrObj.v4prefix || cidrObj.v6prefix}/${cidrObj.length}`
        : r.startAddress && r.endAddress
        ? `${r.startAddress} - ${r.endAddress}`
        : null;

      return {
        netName: r.name || null,
        handle: r.handle || null,
        cidr,
        country: r.country || null,
        orgName: orgName || r.name || null,
        abuseEmail,
        rir: rdapUrl.includes("ripe")
          ? "RIPE NCC"
          : rdapUrl.includes("apnic")
          ? "APNIC"
          : rdapUrl.includes("lacnic")
          ? "LACNIC"
          : rdapUrl.includes("afrinic")
          ? "AFRINIC"
          : "ARIN",
      };
    })();

    const [ptrRecs, rdap] = await Promise.all([ptrTask, rdapTask]);
    const ptrHost = ptrRecs.filter((r) => r.type === 12).map((r) => r.data.replace(/\.$/, "")).join(", ") || null;
    return { ptrHost, rdap };
  }

  // Multi-provider fallback chain: ip-api.com -> ipapi.is -> ipwho.is
  const geoTask = (async () => {
    const headers = { Accept: "application/json", "User-Agent": USER_AGENT };

    // 1. Primary: ip-api.com (free, ~45 req/min, includes proxy/hosting/mobile/asname)
    const ipApiRes = await fetchJsonTimeout(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,mobile,proxy,hosting`,
      6000,
      { headers }
    );
    if (ipApiRes.ok && ipApiRes.data?.status === "success") {
      const d = ipApiRes.data;
      const asnMatch = typeof d.as === "string" ? d.as.match(/^(AS\d+)/i) : null;
      return {
        source: "ip-api.com",
        threatVerified: true,
        geo: {
          city: d.city || "",
          region: d.regionName || "",
          country: d.country || "",
          countryCode: d.countryCode || "",
          lat: typeof d.lat === "number" ? d.lat : null,
          lon: typeof d.lon === "number" ? d.lon : null,
          timezone: d.timezone || "",
        },
        network: {
          org: d.isp || d.org || "",
          asn: asnMatch ? asnMatch[1].toUpperCase() : null,
          asname: d.asname || "",
          type: d.hosting ? "hosting" : d.mobile ? "mobile" : "isp",
          domain: null,
        },
        flags: {
          tor: false,
          vpn: false,
          proxy: Boolean(d.proxy),
          datacenter: Boolean(d.hosting),
          abuser: false,
          mobile: Boolean(d.mobile),
          vpnService: null,
        },
      };
    }

    // 2. Fallback 1: ipapi.is (includes Tor, VPN, proxy, datacenter, abuser)
    const ipapiKey = env && env.IPAPI_IS_KEY ? String(env.IPAPI_IS_KEY).trim() : "";
    const ipapiUrl = ipapiKey
      ? `https://api.ipapi.is/?q=${encodeURIComponent(ip)}&key=${encodeURIComponent(ipapiKey)}`
      : `https://api.ipapi.is/?q=${encodeURIComponent(ip)}`;
    const ipapiRes = await fetchJsonTimeout(ipapiUrl, 6500, { headers });
    if (ipapiRes.ok && ipapiRes.data && !ipapiRes.data.error && (ipapiRes.data.location || ipapiRes.data.asn || ipapiRes.data.company)) {
      const d = ipapiRes.data;
      return {
        source: "ipapi.is",
        threatVerified: true,
        geo: {
          city: d.location?.city || "",
          region: d.location?.state || "",
          country: d.location?.country || "",
          countryCode: d.location?.country_code || "",
          lat: typeof d.location?.latitude === "number" ? d.location.latitude : null,
          lon: typeof d.location?.longitude === "number" ? d.location.longitude : null,
          timezone: d.location?.timezone || "",
        },
        network: {
          org: d.company?.name || d.asn?.org || d.datacenter?.datacenter || "",
          asn: d.asn?.asn ? `AS${d.asn.asn}` : null,
          asname: d.asn?.org || "",
          type: d.company?.type || d.asn?.type || (d.is_datacenter ? "hosting" : "isp"),
          domain: d.company?.domain || d.asn?.domain || null,
        },
        flags: {
          tor: Boolean(d.is_tor),
          vpn: Boolean(d.is_vpn),
          proxy: Boolean(d.is_proxy),
          datacenter: Boolean(d.is_datacenter),
          abuser: Boolean(d.is_abuser),
          mobile: Boolean(d.is_mobile),
          vpnService: d.vpn?.service || null,
        },
      };
    }

    // 3. Fallback 2: ipwho.is (geo + ISP only; free tier does not include threat flags)
    const whoisRes = await fetchJsonTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, 6000, { headers });
    if (whoisRes.ok && whoisRes.data && whoisRes.data.success !== false) {
      const d = whoisRes.data;
      return {
        source: "ipwho.is",
        threatVerified: false,
        geo: {
          city: d.city || "",
          region: d.region || "",
          country: d.country || "",
          countryCode: d.country_code || "",
          lat: typeof d.latitude === "number" ? d.latitude : null,
          lon: typeof d.longitude === "number" ? d.longitude : null,
          timezone: d.timezone?.id || "",
        },
        network: {
          org: d.connection?.org || d.connection?.isp || "",
          asn: d.connection?.asn ? `AS${d.connection.asn}` : null,
          asname: "",
          type: d.connection?.type || "Unknown",
          domain: d.connection?.domain || null,
        },
        flags: {
          tor: false,
          vpn: false,
          proxy: false,
          datacenter: false,
          abuser: false,
          mobile: Boolean(d.connection?.type && /mobile|cellular/i.test(d.connection.type)),
          vpnService: null,
        },
      };
    }

    return { source: "none", threatVerified: false, geo: null, network: null, flags: null };
  })();

  // Optional BYOK AbuseIPDB check (60-day window)
  const abuseTask = (async () => {
    if (!byokAbuseKey) {
      return { provided: false, available: false, score: null, totalReports: 0, isTor: false, lastReportedAt: null, usageType: null, error: null };
    }
    const res = await fetchJsonTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=60`,
      7500,
      { headers: { Key: byokAbuseKey, Accept: "application/json" } }
    );
    if (res.ok && res.data?.data) {
      const a = res.data.data;
      return {
        provided: true,
        available: true,
        score: Number(a.abuseConfidenceScore || 0),
        totalReports: Number(a.totalReports || 0),
        isTor: Boolean(a.isTor),
        lastReportedAt: a.lastReportedAt || null,
        usageType: a.usageType || null,
        error: null,
      };
    }
    const errMsg =
      res.status === 401
        ? "Invalid AbuseIPDB API key"
        : res.status === 429
        ? "AbuseIPDB daily quota reached"
        : "AbuseIPDB did not respond";
    return { provided: true, available: false, score: null, totalReports: 0, isTor: false, lastReportedAt: null, usageType: null, error: errMsg };
  })();

  const [geoRes, abuse, rdapPtr] = await Promise.all([geoTask, abuseTask, lookupRdapAndPtr()]);
  const { ptrHost, rdap } = rdapPtr;

  const geo = {
    city: geoRes.geo?.city || "",
    region: geoRes.geo?.region || "",
    country: geoRes.geo?.country || "",
    countryCode: geoRes.geo?.countryCode || rdap?.country || "",
    lat: geoRes.geo?.lat ?? null,
    lon: geoRes.geo?.lon ?? null,
    timezone: geoRes.geo?.timezone || "",
  };

  const network = {
    org: geoRes.network?.org || rdap?.orgName || rdap?.netName || "Unknown",
    asn: geoRes.network?.asn || null,
    type: geoRes.network?.type || (rdap ? "RDAP" : "Unknown"),
    domain: geoRes.network?.domain || null,
  };

  const flags = {
    tor: Boolean(geoRes.flags?.tor || abuse.isTor),
    vpn: Boolean(geoRes.flags?.vpn),
    proxy: Boolean(geoRes.flags?.proxy),
    datacenter: Boolean(geoRes.flags?.datacenter),
    abuser: Boolean(geoRes.flags?.abuser),
    mobile: Boolean(geoRes.flags?.mobile),
    vpnService: geoRes.flags?.vpnService || null,
  };

  const fingerprint = [
    network.org,
    network.domain,
    geoRes.network?.asname,
    ptrHost,
    rdap?.orgName,
    rdap?.netName,
    flags.vpnService,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  // Free local Tor detection from PTR / RDAP / ASName
  if (/tor-exit|torservers|for-privacy\.net|\btor\s*exit\b/i.test(fingerprint)) {
    flags.tor = true;
  }

  const benignFlags = [];
  if (/icloud|mask\.icloud|apple.*relay/i.test(fingerprint) || ((network.org || "").toLowerCase().includes("apple") && (flags.proxy || flags.vpn))) {
    benignFlags.push("Apple iCloud Private Relay");
  }
  if (/microsoft|outlook|office365|msnbot|azure/i.test(fingerprint) || network.asn === "AS8075") {
    benignFlags.push("Microsoft / Outlook Cloud Sync");
  }
  if (/zscaler|netskope|palo alto|cloudflare warp|cisco umbrella|fortinet/i.test(fingerprint)) {
    benignFlags.push("Corporate VPN / SASE Gateway");
  }
  if (flags.mobile || /t-mobile|verizon wireless|at&t mobility|vodafone|airtel|reliance jio|rogers wireless|bell mobility/i.test(fingerprint)) {
    benignFlags.push("Mobile Carrier");
  }

  const threatFlags = [];
  if (flags.tor) threatFlags.push("Tor Exit Node");
  if (flags.abuser) threatFlags.push("Known Abuser");
  if (flags.proxy) threatFlags.push("Proxy");
  if (flags.vpn) threatFlags.push(flags.vpnService ? `VPN (${flags.vpnService})` : "Commercial VPN");
  if (flags.datacenter) threatFlags.push("Datacenter / VPS Hosting");

  const threatVerified = geoRes.threatVerified || abuse.available;

  let verdict = "Likely Legitimate ISP";
  let verdictLevel = "ok";
  let verdictReason = "Standard residential or business internet provider with no active threat signals.";
  let executiveAction = "Low risk. Confirm with the employee only if the city or country is unexpected.";

  if (flags.tor || (abuse.available && abuse.score >= 50) || flags.abuser) {
    verdict = "High Risk — Likely Malicious";
    verdictLevel = "err";
    verdictReason = "Identified as a Tor anonymizer node, known abuser, or high-confidence AbuseIPDB threat.";
    executiveAction = "Treat as unauthorized access. Reset password, revoke active sessions, and audit MFA & mailbox rules.";
  } else if (benignFlags.some((b) => b.includes("Private Relay") || b.includes("Microsoft / Outlook") || b.includes("Corporate VPN"))) {
    verdict = "Likely Benign Cloud / Relay";
    verdictLevel = "info";
    verdictReason = "Matches a known Apple Private Relay, Microsoft cloud sync service, or enterprise VPN gateway.";
    executiveAction = "Common false alarm in sign-in logs. No incident response needed unless paired with suspicious account changes.";
  } else if (flags.datacenter || flags.proxy || (abuse.available && abuse.score >= 15)) {
    verdict = "Suspicious — Cloud VPS / Proxy";
    verdictLevel = "warn";
    verdictReason = "Originates from a cloud hosting datacenter, proxy server, or recently reported IP address.";
    executiveAction = "Verify whether the user was connected to a VPN or remote desktop; otherwise treat as suspicious.";
  } else if (flags.vpn) {
    verdict = "Verify — Commercial VPN";
    verdictLevel = "warn";
    verdictReason = "Commercial VPN exit node detected.";
    executiveAction = "Confirm with the user whether a personal or approved VPN was active at this time.";
  } else if (benignFlags.some((b) => b.includes("Mobile Carrier"))) {
    verdict = "Mobile Carrier Network";
    verdictLevel = "ok";
    verdictReason = "Cellular carrier IP. Mobile networks frequently geolocate to a regional tower far from the user's physical city.";
    executiveAction = "Normal mobile traffic. Regional city mismatches on cellular networks are expected.";
  } else if (!threatVerified) {
    verdict = "Unverified — Manual Check Recommended";
    verdictLevel = "info";
    verdictReason = "Location and provider were resolved, but automated threat signals were unavailable from the fallback provider.";
    executiveAction = "Use the manual verification links below (AbuseIPDB / VirusTotal) before drawing a final conclusion.";
  }

  return jsonResp({
    ip,
    isPrivate: false,
    verdict,
    verdictLevel,
    verdictReason,
    executiveAction,
    geo,
    network,
    ptrHost,
    flags,
    threatFlags,
    benignFlags,
    abuse,
    rdap,
    engines: {
      geoSource: geoRes.source,
      threatVerified,
      abuseipdb: abuse.available,
    },
  });
}