// BACKEND API ENDPOINT #11: /api/ip-intel (Used by Tool #12 - Sign-In Log & IP Check)
// Unified, uncached, quota-aware IP intelligence with multi-provider fallback + BYOK AbuseIPDB (60-day).
import { makeHelpers } from "../lib/helpers.js";
import { lookupIpProviders, classifyIp } from "../lib/ip-providers.js";

import { lookupIpRegistry } from "../lib/ip-registry.js";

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

  // POST keeps lookup targets out of the incoming request URL. GET is retained
  // temporarily for older frontend deployments.
  let ip = "";
  let allowProxycheck = false;
  if (request.method === "POST") {
    if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type") || "")) {
      return jsonResp({ error: "Expected JSON request." }, 415);
    }
    try {
      const reader = request.body?.getReader();
      if (!reader) return jsonResp({ error: "Missing request body." }, 400);
      let size = 0;
      const decoder = new TextDecoder();
      let text = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > 1024) {
          await reader.cancel();
          return jsonResp({ error: "Request too large." }, 413);
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
      const body = JSON.parse(text);
      ip = typeof body?.ip === "string" ? body.ip.trim() : "";
      allowProxycheck = body?.allowProxycheck === true;
    } catch {
      return jsonResp({ error: "Invalid JSON request." }, 400);
    }
  } else if (request.method === "GET") {
    ip = (url.searchParams.get("ip") || "").trim();
  } else {
    return jsonResp({ error: "Method not allowed." }, 405, { Allow: "GET, POST" });
  }
  const target = classifyIp(ip);
  if (!target) return jsonResp({error:"Invalid IPv4 or IPv6 address."},400);
  ip=target.ip;
  const isPrivateIp=target.local;

  // BYOK AbuseIPDB key passed via header only (never stored or logged)
  const byokAbuseKey = (request.headers.get("X-AbuseIPDB-Key") || "").trim();
  if (byokAbuseKey.length > 512 || /[^\x21-\x7e]/.test(byokAbuseKey)) {
    return jsonResp({ error: "Invalid API key format." }, 400);
  }

  if (isPrivateIp) {
    return jsonResp({
      ip,
      isPrivate: true,
      verdict: "Private / Special-purpose IP",
      verdictLevel: "info",
      verdictReason: "Private, reserved or special-purpose address — public reputation checks are not applicable.",
      executiveAction: "Public threat checks do not apply. Confirm the address type and expected internal network context.",
      geo: { city: "Internal Network", region: "", country: "", countryCode: "", lat: null, lon: null, timezone: "" },
      network: { org: "Private / Local Network", asn: null, type: "Private", domain: null },
      ptrHost: null,
      flags: { tor: null, vpn: null, proxy: null, datacenter: null, abuser: null, mobile: null, compromised: null, vpnService: null },
      threatFlags: [],
      benignFlags: ["Internal / Private IP"],
      abuse: { provided: Boolean(byokAbuseKey), available: false, score: null, totalReports: 0, lastReportedAt: null, usageType: null, error: null },
      rdap: null,
      rdapStatus: { status: "not_applicable", attempts: [] },
      engines: { geoSource: "local", threatVerified: false, abuseipdb: false },
    });
  }

  const fetchJsonTimeout = async (targetUrl, ms = 7000, opts = {}) => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), ms);
    try {
      // Never send lookup data over HTTP or follow redirects carrying credentials.
      const { allowHttpsRedirects = false, ...fetchOptions } = opts;
      let next = new URL(targetUrl);
      let r;
      for (let hop = 0; hop <= 4; hop++) {
        if (next.protocol !== "https:" || next.username || next.password) throw new Error("Unsafe lookup URL");
        r = await fetch(next.href, { ...fetchOptions, redirect: allowHttpsRedirects ? "manual" : "error", signal: c.signal });
        if (!allowHttpsRedirects || ![301, 302, 303, 307, 308].includes(r.status)) break;
        const location = r.headers.get("Location");
        if (!location || hop === 4) throw new Error("Invalid lookup redirect");
        if (r.body) await r.body.cancel();
        next = new URL(location, next);
      }
      const text = await r.text();
      clearTimeout(t);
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

    const [ptrRecs, registration] = await Promise.all([ptrTask, lookupIpRegistry(ip)]);
    const ptrHost = ptrRecs.filter((r) => r.type === 12).map((r) => r.data.replace(/\.$/, "")).join(", ") || null;
    return { ptrHost, ...registration };
  }

  const geoTask = lookupIpProviders(ip, env, {allowProxycheck});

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
    if (res.ok && typeof res.data?.data?.abuseConfidenceScore === "number" && Number.isFinite(res.data.data.abuseConfidenceScore)) {
      const a = res.data.data;
      return {
        provided: true,
        available: true,
        score: Number(a.abuseConfidenceScore || 0),
        totalReports: Number(a.totalReports || 0),
        isTor: typeof a.isTor === "boolean" ? a.isTor : null,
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
  const { ptrHost, rdap, rdapStatus } = rdapPtr;

  const geo = {
    city: geoRes.geo?.city || "",
    region: geoRes.geo?.region || "",
    country: geoRes.geo?.country || "",
    countryCode: geoRes.geo?.countryCode || "",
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
    tor: geoRes.flags?.tor === true || abuse.isTor === true ? true : geoRes.flags?.tor ?? null,
    vpn: geoRes.flags?.vpn ?? null,
    proxy: geoRes.flags?.proxy ?? null,
    datacenter: geoRes.flags?.datacenter ?? null,
    abuser: geoRes.flags?.abuser ?? null,
    mobile: geoRes.flags?.mobile ?? null,
    compromised: geoRes.flags?.compromised ?? null,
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
  const torHint = /tor-exit|torservers|for-privacy\.net|\btor\s*exit\b/i.test(fingerprint);

  const benignFlags = [];
  if (/icloud|mask\.icloud|apple.*relay/i.test(fingerprint) || ((network.org || "").toLowerCase().includes("apple") && (flags.proxy || flags.vpn))) {
    benignFlags.push("Possible Apple Private Relay");
  }
  if (/microsoft|outlook|office365|msnbot|azure/i.test(fingerprint) || network.asn === "AS8075") {
    benignFlags.push("Microsoft network (service unverified)");
  }
  if (/zscaler|netskope|palo alto|cloudflare warp|cisco umbrella|fortinet/i.test(fingerprint)) {
    benignFlags.push("Possible corporate VPN / SASE gateway");
  }
  if (flags.mobile || /t-mobile|verizon wireless|at&t mobility|vodafone|airtel|reliance jio|rogers wireless|bell mobility/i.test(fingerprint)) {
    benignFlags.push("Possible mobile carrier");
  }

  const threatFlags = [];
  if (flags.tor) threatFlags.push("Tor Exit Node");
  else if (torHint) threatFlags.push("Possible Tor network (hostname / ownership hint)");
  if (flags.abuser) threatFlags.push("Known Abuser");
  if (flags.compromised) threatFlags.push("Possibly compromised host (proxycheck.io)");
  if (flags.proxy) threatFlags.push("Proxy");
  if (flags.vpn) threatFlags.push(flags.vpnService ? `VPN (${flags.vpnService})` : "Commercial VPN");
  if (flags.datacenter) benignFlags.push("Datacenter / Hosting (network characteristic)");

  const threatVerified = geoRes.threatVerified;

  let verdict = "No threat signals detected";
  let verdictLevel = "ok";
  let verdictReason = "Available IP intelligence did not identify a threat signal. This does not establish that a sign-in was authorized.";
  let executiveAction = "Compare the sign-in with the user’s activity, device, MFA and account changes.";

  if (flags.tor || (abuse.available && abuse.score >= 50) || flags.abuser) {
    verdict = "High-risk IP signal — investigate";
    verdictLevel = "err";
    verdictReason = "Identified as a Tor anonymizer node, known abuser, or high-confidence AbuseIPDB threat.";
    executiveAction = "Investigate sign-in context promptly. If compromise is suspected, follow your incident response process.";
  } else if (flags.compromised) {
    verdict = "Possible compromised host — investigate";
    verdictLevel = "warn";
    verdictReason = "Secondary provider flagged the IP as a potentially compromised host; this does not establish account compromise.";
    executiveAction = "Review sign-in context and corroborate with other evidence.";
  } else if (torHint) {
    verdict = "Possible Tor network — verify";
    verdictLevel = "warn";
    verdictReason = "Network metadata resembles a Tor exit service; this is not a confirmed detection.";
    executiveAction = "Verify with a threat intelligence provider and review the sign-in context.";
  } else if (flags.vpn) {
    verdict = "VPN detected — verify activity";
    verdictLevel = "warn";
    verdictReason = "A provider reports a VPN exit address; this alone does not establish malicious activity.";
    executiveAction = "Confirm whether the user was using an approved or personal VPN and review the sign-in context.";
  } else if (flags.proxy) {
    verdict = "Proxy detected — verify activity";
    verdictLevel = "warn";
    verdictReason = "A provider reports a proxy address. Proxy use is not proof of account compromise.";
    executiveAction = "Compare with expected network, device and authentication activity.";
  } else if (abuse.available && abuse.score >= 15) {
    verdict = "Abuse reports — review context";
    verdictLevel = "warn";
    verdictReason = "AbuseIPDB returned an elevated community confidence score; reports may be unrelated to this sign-in.";
    executiveAction = "Review the reports and corroborate with sign-in evidence.";
  } else if (geoRes.conflicts?.length) {
    verdict = "Provider disagreement — verify";
    verdictLevel = "info";
    verdictReason = "Providers disagree on one or more signals or location fields.";
    executiveAction = "Review the source evidence and corroborate with sign-in context.";
  } else if (!threatVerified) {
    verdict = "Unverified — Manual Check Recommended";
    verdictLevel = "info";
    verdictReason = "One or more automated threat checks were unavailable. Network ownership and reputation alone do not verify a sign-in.";
    executiveAction = "Use manual verification links and review the sign-in context before drawing a conclusion.";
  } else if (flags.datacenter) {
    verdict = "Hosting network — verify context";
    verdictLevel = "info";
    verdictReason = "The IP is identified as a hosting or datacenter network. Hosting alone is not a threat signal.";
    executiveAction = "Check whether the network is expected for the user or service.";
  } else if (benignFlags.length) {
    verdict = "Known network type — verify context";
    verdictLevel = "info";
    verdictReason = "Network name or type matches a familiar service. This is not proof of legitimate activity.";
    executiveAction = "Confirm expected network, device and user activity.";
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
    rdapStatus,
    engines: {
      geoSource: geoRes.source,
      threatVerified,
      providerAttempts: geoRes.attempts,
      evidence: geoRes.evidence,
      conflicts: geoRes.conflicts,
      proxycheck: geoRes.proxycheck || null,
      abuseipdb: abuse.available,
    },
  });
}
