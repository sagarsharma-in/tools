import {
  API_BASE,
  esc,
  getQueryParam,
  setQueryParam,
} from "../client.js";

const form = document.getElementById("ip-intel-form");
const unifiedInput = document.getElementById("ip-unified-input");
const runBtn = document.getElementById("ip-run-btn");
const logFilesInput = document.getElementById("ip-log-files");
const fileListLabel = document.getElementById("ip-file-list-label");
const clearBtn = document.getElementById("ip-clear-btn");
const mapperPanel = document.getElementById("ip-mapper-panel");
const output = document.getElementById("ip-intel-output");

const abuseKeyInput = document.getElementById("ip-abuse-key-input");
const abuseKeySaveBtn = document.getElementById("ip-abuse-key-save");
const abuseKeyClearBtn = document.getElementById("ip-abuse-key-clear");
const byokBadge = document.getElementById("ip-byok-badge");

const IPV4_EXACT_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV4_FIND_RE = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const IPV6_FULL_RE = /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b/g;
const IPV6_COMP_RE = /(?:^|[^0-9a-fA-F:])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?=$|[^0-9a-fA-F:])/g;

const LOOKUP_CONCURRENCY = 3;
const STORAGE_STATE_KEY = "sagar_tools_ip_intel_v2";
const STORAGE_ABUSE_KEY = "sagar_tools_abuseipdb_key";
const STATE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours (survives browser tab discarding)

const TIMEZONES = [
  { id: "UTC", label: "UTC (Coordinated Universal Time)" },
  { id: "Asia/Kolkata", label: "IST — Asia/Kolkata (UTC+05:30)" },
  { id: "America/New_York", label: "US Eastern — America/New_York" },
  { id: "America/Chicago", label: "US Central — America/Chicago" },
  { id: "America/Denver", label: "US Mountain — America/Denver" },
  { id: "America/Los_Angeles", label: "US Pacific — America/Los_Angeles" },
  { id: "Europe/London", label: "UK — Europe/London" },
  { id: "Europe/Berlin", label: "Central Europe — Europe/Berlin" },
  { id: "Asia/Dubai", label: "Gulf — Asia/Dubai (UTC+04:00)" },
  { id: "Asia/Singapore", label: "Singapore — Asia/Singapore (UTC+08:00)" },
  { id: "Asia/Tokyo", label: "Japan — Asia/Tokyo (UTC+09:00)" },
  { id: "Australia/Sydney", label: "Australia — Australia/Sydney" },
];

let uploadedFiles = []; // [{ name, text }]
let pendingFiles = []; // [{ name, headers, rows, map: { ip, user, time, status }, passValues: Set, sourceTz }]
let viewState = null; // { sourceType, fileNames, rows, userEvents, expandedIps: Set, displayTz, filters }
let runId = 0;
let currentAbort = null;
let maskUsernames = false;

// ---------------- BYOK AbuseIPDB Key ----------------

function getAbuseKey() {
  try {
    return (localStorage.getItem(STORAGE_ABUSE_KEY) || "").trim();
  } catch {
    return "";
  }
}

function updateByokUi() {
  const key = getAbuseKey();
  if (abuseKeyInput) abuseKeyInput.value = key;
  if (byokBadge) {
    if (key) {
      byokBadge.className = "badge badge--ok";
      byokBadge.textContent = "Key saved locally";
    } else {
      byokBadge.className = "badge badge--muted";
      byokBadge.textContent = "Not set";
    }
  }
}

abuseKeySaveBtn?.addEventListener("click", () => {
  const val = String(abuseKeyInput?.value || "").trim();
  try {
    if (val) localStorage.setItem(STORAGE_ABUSE_KEY, val);
    else localStorage.removeItem(STORAGE_ABUSE_KEY);
  } catch {}
  updateByokUi();
});

abuseKeyClearBtn?.addEventListener("click", () => {
  try {
    localStorage.removeItem(STORAGE_ABUSE_KEY);
  } catch {}
  updateByokUi();
});

// ---------------- Loading Overlay ----------------

let loaderActive = false;

function toggleIpLoading(show, subtitle = "Fetching IP Intelligence...") {
  if (!window.SiteLoader) return;
  if (show) {
    if (!loaderActive) {
      loaderActive = true;
      window.SiteLoader.show(subtitle);
    } else {
      window.SiteLoader.update(subtitle);
    }
  } else if (loaderActive) {
    loaderActive = false;
    window.SiteLoader.hide();
  }
}

// ---------------- Persistent State (Survives Tab Discard) ----------------

function savePersistentState() {
  if (!viewState) return;
  try {
    const payload = {
      savedAt: Date.now(),
      maskUsernames,
      sourceType: viewState.sourceType,
      fileNames: viewState.fileNames || [],
      displayTz: viewState.displayTz || "UTC",
      userEvents: viewState.userEvents || [],
      rows: viewState.rows.map((r) => ({ ...r, loading: false })),
    };
    localStorage.setItem(STORAGE_STATE_KEY, JSON.stringify(payload));
  } catch {
    // Ignore storage quota errors on huge logs
  }
}

function loadPersistentState() {
  try {
    const raw = localStorage.getItem(STORAGE_STATE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.rows)) return null;
    if (Date.now() - (parsed.savedAt || 0) > STATE_TTL_MS) {
      localStorage.removeItem(STORAGE_STATE_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function clearPersistentState() {
  try {
    localStorage.removeItem(STORAGE_STATE_KEY);
  } catch {}
}

// ---------------- IP, Username & Timezone Helpers ----------------

function cleanIp(raw) {
  return String(raw || "")
    .trim()
    .replace(/^\[|\]$/g, "");
}

function isValidIpv4(ip) {
  return IPV4_EXACT_RE.test(ip) && ip.split(".").every((n) => Number(n) <= 255);
}

function isValidIpv6(ip) {
  if (!ip.includes(":") || !/^[0-9a-fA-F:]+$/.test(ip)) return false;
  if (ip.split("::").length > 2) return false;
  const parts = ip.split(":");
  return ip.includes("::") ? parts.length <= 8 : parts.length === 8;
}

function isValidIp(raw) {
  const ip = cleanIp(raw);
  return isValidIpv4(ip) || isValidIpv6(ip);
}

function extractIpsFromText(text) {
  const found = [];
  const seen = new Set();
  const add = (candidate) => {
    const cleaned = cleanIp(candidate);
    if (!cleaned || cleaned === "0.0.0.0") return;
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      found.push(cleaned);
    }
  };

  for (const m of text.matchAll(IPV4_FIND_RE)) {
    if (isValidIpv4(m[0])) add(m[0]);
  }
  for (const m of text.matchAll(IPV6_FULL_RE)) {
    if (isValidIpv6(m[0])) add(m[0]);
  }
  for (const m of text.matchAll(IPV6_COMP_RE)) {
    const candidate = m[1];
    if (candidate && candidate.includes("::") && /[0-9a-fA-F]/.test(candidate) && isValidIpv6(candidate)) {
      add(candidate);
    }
  }
  return found;
}

function formatUsername(raw) {
  const val = String(raw || "").trim();
  if (!val) return "";
  if (!maskUsernames) return val;

  const atIdx = val.indexOf("@");
  if (atIdx > 0) {
    const local = val.slice(0, atIdx);
    const domain = val.slice(atIdx + 1);
    if (local.length <= 2) return `${local[0]}***@${domain}`;
    return `${local.slice(0, 2)}${"*".repeat(Math.max(3, local.length - 2))}@${domain}`;
  }
  if (val.length <= 2) return `${val[0]}***`;
  return `${val.slice(0, 2)}${"*".repeat(Math.max(3, val.length - 2))}`;
}

function getTzOffsetMs(timeZone, utcMs) {
  try {
    const d = new Date(utcMs);
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).formatToParts(d);
    const get = (type) => Number(parts.find((p) => p.type === type)?.value || 0);
    const asUtc = Date.UTC(get("year"), get("month") - 1, get("day"), get("hour") === 24 ? 0 : get("hour"), get("minute"), get("second"));
    return asUtc - utcMs;
  } catch {
    return 0;
  }
}

function parseTimestampWithTz(raw, sourceTz = "UTC") {
  const s = String(raw || "").trim();
  if (!s) return null;

  // If string already has explicit timezone (Z or ±HH:MM / ±HHMM / GMT / UTC), parse directly
  if (/(?:Z|[+-]\d{2}:?\d{2}|\bUTC\b|\bGMT\b)$/i.test(s)) {
    const ts = Date.parse(s);
    return Number.isNaN(ts) ? null : ts;
  }

  // Parse naive date/time as UTC first, then shift by sourceTz offset
  const normalized = s.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}(?::\d{2})?)$/, "$1T$2");
  let naiveUtc = Date.parse(normalized.endsWith("Z") ? normalized : `${normalized}Z`);
  if (Number.isNaN(naiveUtc)) {
    // Fallback for MM/DD/YYYY HH:MM:SS etc.
    const localParsed = Date.parse(s);
    if (Number.isNaN(localParsed)) return null;
    const d = new Date(localParsed);
    naiveUtc = Date.UTC(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes(), d.getSeconds());
  }

  if (!sourceTz || sourceTz === "UTC") return naiveUtc;
  const offset = getTzOffsetMs(sourceTz, naiveUtc);
  return naiveUtc - offset;
}

function formatTimeInTz(ms, timeZone = "UTC", fallback = "—") {
  if (ms === null || ms === undefined) return fallback;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return fallback;
  try {
    const fmt = new Intl.DateTimeFormat("sv-SE", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
    const tzShort =
      timeZone === "UTC"
        ? "UTC"
        : new Intl.DateTimeFormat("en-US", { timeZone, timeZoneName: "short" })
            .formatToParts(d)
            .find((p) => p.type === "timeZoneName")?.value || timeZone;
    return `${fmt.format(d)} ${tzShort}`;
  } catch {
    return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  }
}

// ---------------- Multi-Format Offline Parser (CSV / TSV / JSON / TXT) ----------------

function parseDelimitedText(text, delimiter = ",") {
  const input = String(text || "").replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === delimiter) {
        row.push(field.trim());
        field = "";
      } else if (ch === "\n") {
        row.push(field.trim());
        if (row.some((c) => c !== "")) rows.push(row);
        row = [];
        field = "";
      } else {
        field += ch;
      }
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field.trim());
    if (row.some((c) => c !== "")) rows.push(row);
  }

  if (rows.length < 2) return null;
  const headers = rows[0].map((h, idx) => h || `Column ${idx + 1}`);
  return { headers, rows: rows.slice(1) };
}

function flattenJsonRow(obj, prefix = "", out = {}) {
  if (!obj || typeof obj !== "object") return out;
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      flattenJsonRow(v, key, out);
    } else {
      out[key] = v === null || v === undefined ? "" : Array.isArray(v) ? v.join(", ") : String(v);
    }
  }
  return out;
}

function parseJsonLog(text) {
  try {
    let parsed = JSON.parse(text);
    if (!Array.isArray(parsed)) {
      const arrVal = Object.values(parsed).find((v) => Array.isArray(v));
      if (arrVal) parsed = arrVal;
      else parsed = [parsed];
    }
    if (!Array.isArray(parsed) || parsed.length === 0) return null;
    const flatRows = parsed.map((item) => flattenJsonRow(item));
    const headerSet = new Set();
    flatRows.forEach((r) => Object.keys(r).forEach((k) => headerSet.add(k)));
    const headers = [...headerSet];
    const rows = flatRows.map((r) => headers.map((h) => r[h] || ""));
    return { headers, rows };
  } catch {
    return null;
  }
}

function parseAnyStructuredLog(text, fileName = "") {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;

  // JSON
  if (fileName.toLowerCase().endsWith(".json") || trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const j = parseJsonLog(trimmed);
    if (j) return j;
  }

  // TSV
  const firstLine = trimmed.split(/\r?\n/)[0] || "";
  if (fileName.toLowerCase().endsWith(".tsv") || (firstLine.includes("\t") && !firstLine.includes(","))) {
    const t = parseDelimitedText(trimmed, "\t");
    if (t) return t;
  }

  // CSV
  const c = parseDelimitedText(trimmed, ",");
  if (c && c.headers.length >= 2) {
    const firstTokens = c.headers.map((t) => t.trim()).filter(Boolean);
    if (!(firstTokens.length > 0 && firstTokens.every((t) => isValidIp(t)))) {
      return c;
    }
  }

  // Plain TXT / LOG fallback: one line per entry if IPs exist
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() !== "");
  const ipLines = lines
    .map((line) => {
      const ips = extractIpsFromText(line);
      return ips.length > 0 ? [ips[0], line] : null;
    })
    .filter(Boolean);
  if (ipLines.length > 0 && fileName) {
    return { headers: ["Extracted IP", "Raw Log Line"], rows: ipLines };
  }

  return null;
}

function guessColumnIndex(headers, patterns) {
  for (const re of patterns) {
    const idx = headers.findIndex((h) => re.test(h));
    if (idx !== -1) return idx;
  }
  return -1;
}

function isDefaultPassValue(val) {
  const v = String(val || "").trim().toLowerCase();
  return ["0", "success", "succeeded", "pass", "passed", "ok", "true", "allow", "allowed"].includes(v);
}

// ---------------- Impossible Travel (Per-User) & Password Spray ----------------

function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function computeInsights(rows, userEvents) {
  const travelAlerts = [];
  const sprayAlerts = [];
  const countryCounts = new Map();
  const rowByIp = new Map();

  for (const r of rows) {
    rowByIp.set(r.ip, r);
    const cc = r.intel?.geo?.countryCode || r.intel?.rdap?.country || "";
    if (cc) countryCounts.set(cc, (countryCounts.get(cc) || 0) + (r.totalCount || 1));

    // Password spray: single IP with failed sign-ins targeting 3+ distinct users
    if (r.failCount >= 3 && Array.isArray(r.users) && r.users.length >= 3) {
      sprayAlerts.push(
        `${r.ip} (${r.intel?.network?.org || "Unknown"}) recorded ${r.failCount} failed sign-ins across ${r.users.length} distinct users.`
      );
    }
  }

  // Per-user impossible travel
  if (Array.isArray(userEvents) && userEvents.length > 0) {
    const byUser = new Map();
    for (const ev of userEvents) {
      if (!ev.user || ev.ms === null) continue;
      if (!byUser.has(ev.user)) byUser.set(ev.user, []);
      byUser.get(ev.user).push(ev);
    }

    const seenPairs = new Set();
    for (const [user, events] of byUser.entries()) {
      const sorted = events
        .map((ev) => ({ ...ev, geo: rowByIp.get(ev.ip)?.intel?.geo }))
        .filter((ev) => ev.geo && typeof ev.geo.lat === "number" && typeof ev.geo.lon === "number")
        .sort((a, b) => a.ms - b.ms);

      for (let i = 1; i < sorted.length; i++) {
        const prev = sorted[i - 1];
        const curr = sorted[i];
        if (prev.ip === curr.ip) continue;
        const hours = Math.abs(curr.ms - prev.ms) / 3600000;
        const km = haversineKm(prev.geo.lat, prev.geo.lon, curr.geo.lat, curr.geo.lon);
        if (km >= 500 && hours > 0 && km / hours > 900) {
          const pairKey = `${user}|${prev.ip}|${curr.ip}`;
          if (seenPairs.has(pairKey)) continue;
          seenPairs.add(pairKey);
          const fromLoc = [prev.geo.city, prev.geo.countryCode].filter(Boolean).join(", ") || prev.ip;
          const toLoc = [curr.geo.city, curr.geo.countryCode].filter(Boolean).join(", ") || curr.ip;
          travelAlerts.push(
            `${formatUsername(user)}: ${fromLoc} (${prev.ip}) → ${toLoc} (${curr.ip}) — ~${Math.round(km).toLocaleString()} km in ${hours.toFixed(1)}h.`
          );
        }
      }
    }
  }

  const rareCountries = [];
  if (countryCounts.size >= 2) {
    const totalEvents = [...countryCounts.values()].reduce((a, b) => a + b, 0);
    for (const [cc, count] of countryCounts.entries()) {
      if (count <= 2 && count / totalEvents <= 0.15) {
        rareCountries.push(`${cc} (${count})`);
      }
    }
  }

  return { travelAlerts, sprayAlerts, rareCountries };
}

// ---------------- Formatting & Executive Detail Panel ----------------

function levelToTone(level) {
  if (level === "err") return { badge: "badge--bad", color: "var(--bad)" };
  if (level === "warn") return { badge: "badge--warn", color: "var(--warn)" };
  if (level === "info") return { badge: "badge--info", color: "var(--accent)" };
  return { badge: "badge--ok", color: "var(--ok)" };
}

function formatLocation(geo) {
  if (!geo) return "Unknown location";
  const parts = [geo.city, geo.region, geo.country || geo.countryCode].filter(Boolean);
  return parts.length > 0 ? parts.join(", ") : "Unknown location";
}

function buildCopySummary(r, displayTz) {
  const d = r.intel || {};
  const loc = formatLocation(d.geo);
  const net = [d.network?.org, d.network?.asn].filter(Boolean).join(" / ");
  const flags = [...(d.threatFlags || []), ...(d.benignFlags || [])].join(", ") || "None";
  const lines = [
    `IP Address: ${r.ip}`,
    `Executive Verdict: ${d.verdict || "Pending"}`,
    `Assessment: ${d.verdictReason || ""}`,
    `Recommended Action: ${d.executiveAction || ""}`,
    `Location: ${loc}${d.geo?.timezone ? ` (${d.geo.timezone})` : ""}`,
    `Provider / Network: ${net || "Unknown"}`,
    `Reverse DNS (PTR): ${d.ptrHost || "None"}`,
    `Signals: ${flags}`,
  ];
  if (r.users?.length) lines.push(`Associated Users: ${r.users.map(formatUsername).join(", ")}`);
  if (r.lastSeenMs !== null) {
    lines.push(`Last Seen: ${formatTimeInTz(r.lastSeenMs, displayTz)} | First Seen: ${formatTimeInTz(r.firstSeenMs, displayTz)}`);
  }
  if (d.abuse?.available && d.abuse.score !== null) {
    lines.push(`AbuseIPDB (60-day): ${d.abuse.score}% confidence (${d.abuse.totalReports} reports)`);
  }
  return lines.join("\n");
}

function buildInlineExecutivePanel(r, displayTz) {
  const d = r.intel;
  if (!d) {
    return `<div class="ip-inline-panel"><span style="color:var(--muted);">Still fetching intelligence for ${esc(r.ip)}...</span></div>`;
  }

  const tone = levelToTone(d.verdictLevel);
  const geo = d.geo || {};
  const net = d.network || {};
  const abuse = d.abuse || {};
  const rdap = d.rdap || null;
  const threatFlags = Array.isArray(d.threatFlags) ? d.threatFlags : [];
  const benignFlags = Array.isArray(d.benignFlags) ? d.benignFlags : [];
  const locText = formatLocation(geo);

  const flagsHtml =
    threatFlags.length || benignFlags.length
      ? [
          ...threatFlags.map((f) => {
            const isTor = f === "Tor Exit Node";
            const cls = isTor ? "badge--tor" : "badge--bad";
            const tip = isTor
              ? ' title="This address is a Tor exit node. Neither the owner nor the provider are directly behind the offending action."'
              : "";
            return `<span class="badge ${cls}"${tip}>${esc(f)}</span>`;
          }),
          ...benignFlags.map((f) => `<span class="badge badge--info">${esc(f)}</span>`),
        ].join(" ")
      : '<span style="color:var(--muted);">No threat or relay flags detected</span>';

  // Presentation adapts based on whether BYOK AbuseIPDB key was entered
  let abuseBlockHtml = "";
  if (abuse.provided) {
    if (abuse.available) {
      const scoreTone = abuse.score >= 50 ? "badge--bad" : abuse.score >= 15 ? "badge--warn" : "badge--ok";
      abuseBlockHtml = `
        <div style="margin-top:0.4rem;">
          <div class="status-card__label">AbuseIPDB Reputation (60-day)</div>
          <div style="margin-top:0.2rem;">
            <span class="badge ${scoreTone}">${esc(abuse.score)}% Abuse Confidence</span>
            <span style="font-size:0.85rem; margin-left:0.4rem;"><strong>${esc(abuse.totalReports)}</strong> report${abuse.totalReports === 1 ? "" : "s"}</span>
          </div>
          ${abuse.usageType ? `<div class="prop-row__meta">Usage type: ${esc(abuse.usageType)}</div>` : ""}
          ${abuse.lastReportedAt ? `<div class="prop-row__meta">Last reported: ${esc(formatTimeInTz(Date.parse(abuse.lastReportedAt), displayTz, abuse.lastReportedAt))}</div>` : ""}
        </div>
      `;
    } else {
      abuseBlockHtml = `
        <div style="margin-top:0.4rem;">
          <div class="status-card__label">AbuseIPDB Reputation (60-day)</div>
          <div class="prop-row__meta" style="color:var(--warn);">${esc(abuse.error || "No data returned")} — verify manually using the link below.</div>
        </div>
      `;
    }
  } else {
    abuseBlockHtml = `
      <div style="margin-top:0.4rem;">
        <div class="status-card__label">AbuseIPDB Community Score</div>
        <div class="prop-row__meta">No AbuseIPDB API key entered. Use the direct <strong>AbuseIPDB ↗</strong> link below to view community reports, or add your free key at the top.</div>
      </div>
    `;
  }

  const encodedIp = encodeURIComponent(r.ip);
  const manualLinks = [
    `<a class="act-btn" href="https://www.abuseipdb.com/check/${encodedIp}" target="_blank" rel="noopener noreferrer">AbuseIPDB &#8599;</a>`,
    `<a class="act-btn" href="https://www.virustotal.com/gui/ip-address/${encodedIp}" target="_blank" rel="noopener noreferrer">VirusTotal &#8599;</a>`,
    `<a class="act-btn" href="https://viz.greynoise.io/ip/${encodedIp}" target="_blank" rel="noopener noreferrer">GreyNoise &#8599;</a>`,
    `<a class="act-btn" href="https://www.shodan.io/host/${encodedIp}" target="_blank" rel="noopener noreferrer">Shodan &#8599;</a>`,
    `<a class="act-btn" href="https://client.rdap.org/?type=ip&object=${encodedIp}&follow-referral=1" target="_blank" rel="noopener noreferrer">RDAP &#8599;</a>`,
  ];
  if (!d.isPrivate) {
    manualLinks.push(`<a class="act-btn" href="/tools/blacklist?target=${encodedIp}">Blacklist Scan &rarr;</a>`);
  }

  return `
    <div class="ip-inline-panel">
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-start; gap:0.75rem; margin-bottom:0.75rem;">
        <div>
          <span class="badge ${tone.badge}" style="font-size:0.85rem;">${esc(d.verdict)}</span>
          <p style="margin:0.35rem 0 0.25rem 0; font-size:0.92rem;"><strong>Executive Summary:</strong> ${esc(d.verdictReason || "")}</p>
          <p style="margin:0; font-size:0.88rem; color:var(--muted);"><strong>Recommended Action:</strong> ${esc(d.executiveAction || "")}</p>
        </div>
        <button type="button" class="act-btn act-btn--primary" data-copy-ip="${esc(r.ip)}">Copy summary</button>
      </div>

      <div class="cards-grid" style="margin-bottom:0.5rem;">
        <div class="status-card status-card--accent" style="padding:0.85rem;">
          <div class="status-card__label">Network &amp; Geolocation</div>
          <div style="font-weight:600; margin-top:0.2rem;">${esc(net.org || "Unknown")}</div>
          <div class="prop-row__meta">${esc(locText)}${geo.timezone ? ` · ${esc(geo.timezone)}` : ""}</div>
          <div class="prop-row__meta">${net.asn ? `${esc(net.asn)} · ` : ""}Type: ${esc(net.type || "Unknown")}${net.domain ? ` · ${esc(net.domain)}` : ""}</div>
        </div>

        <div class="status-card status-card--accent" style="padding:0.85rem;">
          <div class="status-card__label">Threat &amp; Relay Signals</div>
          <div style="margin-top:0.25rem; display:flex; flex-wrap:wrap; gap:0.35rem;">${flagsHtml}</div>
          ${abuseBlockHtml}
        </div>

        <div class="status-card status-card--accent" style="padding:0.85rem;">
          <div class="status-card__label">Registration &amp; Reverse DNS</div>
          <div class="prop-row__meta"><strong>PTR:</strong> ${d.ptrHost ? esc(d.ptrHost) : "None"}</div>
          ${
            rdap
              ? `<div class="prop-row__meta"><strong>CIDR:</strong> ${esc(rdap.cidr || "—")} (${esc(rdap.rir || "RIR")})</div>
                 <div class="prop-row__meta"><strong>NetName:</strong> ${esc(rdap.netName || "—")}</div>
                 ${rdap.abuseEmail ? `<div class="prop-row__meta"><strong>Abuse contact:</strong> ${esc(rdap.abuseEmail)}</div>` : ""}`
              : `<div class="prop-row__meta">No public RDAP record returned.</div>`
          }
          <div class="prop-row__meta" style="margin-top:0.25rem;">Source: ${esc(d.engines?.geoSource || "local")}</div>
        </div>
      </div>

      ${
        (r.users || []).map(formatUsername).filter(Boolean).length > 0
          ? `<div class="verify-links-bar" style="border-top-style:solid;">
               <span style="font-size:0.85rem; font-weight:600; color:var(--muted);">Associated Users (${(r.users || []).map(formatUsername).filter(Boolean).length}):</span>
               ${(r.users || [])
                 .map(formatUsername)
                 .filter(Boolean)
                 .map((u) => `<span class="badge badge--muted" style="font-family:monospace; font-size:0.84rem;">${esc(u)}</span>`)
                 .join("")}
             </div>`
          : ""
      }

      <div class="verify-links-bar">
        <span style="font-size:0.8rem; font-weight:600; color:var(--muted);">Manual Verification:</span>
        ${manualLinks.join("")}
      </div>
    </div>
  `;
}

// ---------------- Multi-File Column & Timezone Mapper ----------------

function renderFileMapper() {
  if (!pendingFiles.length || !mapperPanel) return;
  mapperPanel.hidden = false;

  const tzOptionsHtml = (selectedTz) =>
    TIMEZONES.map((tz) => `<option value="${esc(tz.id)}"${tz.id === selectedTz ? " selected" : ""}>${esc(tz.label)}</option>`).join("");

  const cardsHtml = pendingFiles
    .map((pf, idx) => {
      const optionsHtml = (selectedIdx, allowNone = true) => {
        const opts = allowNone ? [`<option value="-1"${selectedIdx === -1 ? " selected" : ""}>— None / Skip —</option>`] : [];
        pf.headers.forEach((h, i) => {
          opts.push(`<option value="${i}"${i === selectedIdx ? " selected" : ""}>${esc(h)}</option>`);
        });
        return opts.join("");
      };

      let statusValuesHtml = "";
      if (pf.map.status >= 0) {
        const counts = new Map();
        for (const r of pf.rows) {
          const val = (r[pf.map.status] ?? "").trim() || "(blank)";
          counts.set(val, (counts.get(val) || 0) + 1);
        }
        const distinct = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20);
        statusValuesHtml = `
          <div style="margin-top:0.75rem;">
            <div class="status-card__label" style="margin-bottom:0.35rem;">Status values (checked = Pass, unchecked = Failed)</div>
            <div style="display:flex; flex-wrap:wrap; gap:0.4rem;">
              ${distinct
                .map(([val, cnt]) => {
                  const checked = pf.passValues.has(val) ? "checked" : "";
                  return `
                    <label class="act-btn" style="cursor:pointer; display:inline-flex; align-items:center; gap:0.35rem;">
                      <input type="checkbox" data-file-idx="${idx}" data-status-pass="${esc(val)}" ${checked} />
                      <span>${esc(val)} <small style="color:var(--muted);">(${cnt})</small></span>
                    </label>
                  `;
                })
                .join("")}
            </div>
          </div>
        `;
      }

      return `
        <div class="tool-panel" style="border-color: var(--accent); margin-bottom:0.85rem;">
          <h3 style="margin:0 0 0.5rem 0; font-size:1rem; display:flex; flex-wrap:wrap; align-items:center; gap:0.5rem;">
            <span>File ${idx + 1}: ${esc(pf.name)}</span>
            <span class="badge badge--info">${pf.rows.length.toLocaleString()} row${pf.rows.length === 1 ? "" : "s"}</span>
          </h3>

          <div class="cards-grid" style="margin-bottom:0.5rem;">
            <div>
              <label class="status-card__label">IP address column (required)</label>
              <select class="tool-input" data-file-idx="${idx}" data-map-field="ip" style="width:100%;">${optionsHtml(pf.map.ip, false)}</select>
            </div>
            <div>
              <label class="status-card__label">Username column (local only)</label>
              <select class="tool-input" data-file-idx="${idx}" data-map-field="user" style="width:100%;">${optionsHtml(pf.map.user, true)}</select>
            </div>
            <div>
              <label class="status-card__label">Timing column</label>
              <select class="tool-input" data-file-idx="${idx}" data-map-field="time" style="width:100%;">${optionsHtml(pf.map.time, true)}</select>
            </div>
            <div>
              <label class="status-card__label">Sign-in status column</label>
              <select class="tool-input" data-file-idx="${idx}" data-map-field="status" style="width:100%;">${optionsHtml(pf.map.status, true)}</select>
            </div>
            <div>
              <label class="status-card__label">Source timezone of timestamps</label>
              <select class="tool-input" data-file-idx="${idx}" data-map-field="sourceTz" style="width:100%;">${tzOptionsHtml(pf.sourceTz)}</select>
            </div>
          </div>
          ${statusValuesHtml}
        </div>
      `;
    })
    .join("");

  mapperPanel.innerHTML = `
    <div style="margin-bottom:1rem;">
      <h2 class="res-title" style="margin-top:0; font-size:1.15rem;">
        Map log columns &amp; confirm timezone (100% offline)
      </h2>
      <p class="tool-hint" style="margin-top:0; margin-bottom:0.85rem;">
        Confirm which columns hold IP addresses, usernames, timing, and status—and the timezone used in each file so multi-file logs align accurately.
      </p>
      ${cardsHtml}
      <div class="tool-actions">
        <button type="button" class="btn btn--primary" id="map-apply-btn">Analyze unique IPs</button>
        <button type="button" class="act-btn" id="map-cancel-btn">Cancel</button>
      </div>
    </div>
  `;

  mapperPanel.querySelectorAll("[data-map-field]").forEach((sel) => {
    sel.addEventListener("change", () => {
      const idx = Number(sel.getAttribute("data-file-idx"));
      const field = sel.getAttribute("data-map-field");
      const pf = pendingFiles[idx];
      if (!pf) return;
      if (field === "sourceTz") {
        pf.sourceTz = sel.value;
      } else {
        pf.map[field] = Number(sel.value);
        if (field === "status") {
          pf.passValues = new Set();
          if (pf.map.status >= 0) {
            for (const r of pf.rows) {
              const val = (r[pf.map.status] ?? "").trim() || "(blank)";
              if (isDefaultPassValue(val)) pf.passValues.add(val);
            }
          }
          renderFileMapper();
        }
      }
    });
  });

  mapperPanel.querySelectorAll("[data-status-pass]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const idx = Number(cb.getAttribute("data-file-idx"));
      const val = cb.getAttribute("data-status-pass");
      const pf = pendingFiles[idx];
      if (!pf) return;
      if (cb.checked) pf.passValues.add(val);
      else pf.passValues.delete(val);
    });
  });

  mapperPanel.querySelector("#map-cancel-btn")?.addEventListener("click", () => {
    pendingFiles = [];
    mapperPanel.hidden = true;
    mapperPanel.innerHTML = "";
  });

  mapperPanel.querySelector("#map-apply-btn")?.addEventListener("click", () => {
    buildTableFromMappedFiles();
  });
}

function buildTableFromMappedFiles() {
  const byIp = new Map();
  const userEvents = [];
  const fileNames = pendingFiles.map((f) => f.name);

  for (const pf of pendingFiles) {
    const { rows, map, passValues, sourceTz } = pf;
    for (const r of rows) {
      const rawIpCell = r[map.ip] ?? "";
      let ip = cleanIp(rawIpCell);
      if (!isValidIp(ip)) {
        const extracted = extractIpsFromText(rawIpCell);
        ip = extracted[0] || "";
      }
      if (!ip) continue;

      const key = ip.toLowerCase();
      if (!byIp.has(key)) {
        byIp.set(key, {
          ip,
          users: new Set(),
          firstSeenMs: null,
          lastSeenMs: null,
          rawTimeSample: "",
          totalCount: 0,
          passCount: 0,
          failCount: 0,
          intel: null,
          loading: true,
        });
      }

      const entry = byIp.get(key);
      entry.totalCount += 1;

      let uVal = "";
      if (map.user >= 0) {
        uVal = String(r[map.user] ?? "").trim();
        if (uVal) entry.users.add(uVal);
      }

      let ms = null;
      if (map.time >= 0) {
        const rawTime = String(r[map.time] ?? "").trim();
        if (rawTime && !entry.rawTimeSample) entry.rawTimeSample = rawTime;
        ms = parseTimestampWithTz(rawTime, sourceTz);
        if (ms !== null) {
          if (entry.firstSeenMs === null || ms < entry.firstSeenMs) entry.firstSeenMs = ms;
          if (entry.lastSeenMs === null || ms > entry.lastSeenMs) entry.lastSeenMs = ms;
        }
      }

      if (uVal && ms !== null) {
        userEvents.push({ user: uVal, ip, ms });
      }

      if (map.status >= 0) {
        const val = (r[map.status] ?? "").trim() || "(blank)";
        if (passValues.has(val)) entry.passCount += 1;
        else entry.failCount += 1;
      }
    }
  }

  const uniqueRows = [...byIp.values()].map((e) => ({
    ...e,
    users: [...e.users],
  }));

  if (uniqueRows.length === 0) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">No valid IPv4 or IPv6 addresses were found in the selected IP column(s).</div>';
    return;
  }

  uniqueRows.sort((a, b) => {
    if (a.lastSeenMs !== null && b.lastSeenMs !== null) return b.lastSeenMs - a.lastSeenMs;
    if (a.lastSeenMs !== null) return -1;
    if (b.lastSeenMs !== null) return 1;
    return a.ip.localeCompare(b.ip);
  });

  pendingFiles = [];
  mapperPanel.hidden = true;
  mapperPanel.innerHTML = "";

  startLookupFlow("log", uniqueRows, { fileNames, userEvents });
}

// ---------------- Table Rendering & All-Column Filters ----------------

function getFilteredRows() {
  if (!viewState) return [];
  const f = viewState.filters;
  const startMs = f.timeStart ? parseTimestampWithTz(f.timeStart.replace("T", " "), viewState.displayTz) : null;
  const endMs = f.timeEnd ? parseTimestampWithTz(f.timeEnd.replace("T", " "), viewState.displayTz) : null;

  return viewState.rows.filter((r) => {
    if (f.ip && !r.ip.toLowerCase().includes(f.ip.toLowerCase())) return false;

    if (f.location) {
      const q = f.location.toLowerCase();
      const org = (r.intel?.network?.org || "").toLowerCase();
      const loc = formatLocation(r.intel?.geo).toLowerCase();
      const ptr = (r.intel?.ptrHost || "").toLowerCase();
      if (!org.includes(q) && !loc.includes(q) && !ptr.includes(q)) return false;
    }

    if (f.user) {
      const q = f.user.toLowerCase();
      const joined = (r.users || []).join(" ").toLowerCase();
      if (!joined.includes(q)) return false;
    }

    if (startMs !== null && r.lastSeenMs !== null && r.lastSeenMs < startMs) return false;
    if (endMs !== null && r.firstSeenMs !== null && r.firstSeenMs > endMs) return false;

    if (f.signins === "FAILED" && r.failCount <= 0) return false;
    if (f.signins === "PASSED" && r.failCount > 0) return false;

    if (f.verdict !== "ALL") {
      const lvl = r.intel?.verdictLevel || "";
      if (f.verdict === "ERR" && lvl !== "err") return false;
      if (f.verdict === "WARN" && lvl !== "warn") return false;
      if (f.verdict === "INFO" && lvl !== "info") return false;
      if (f.verdict === "OK" && lvl !== "ok") return false;
    }

    return true;
  });
}

function renderTableView() {
  if (!viewState) return;

  const isLog = viewState.sourceType === "log";
  const rows = viewState.rows;
  const visible = getFilteredRows();
  const displayTz = viewState.displayTz || "UTC";
  const f = viewState.filters;

  const { travelAlerts, sprayAlerts, rareCountries } = computeInsights(rows, viewState.userEvents);

  const highRiskCount = rows.filter((r) => r.intel?.verdictLevel === "err").length;
  const warnCount = rows.filter((r) => r.intel?.verdictLevel === "warn").length;
  const colSpan = isLog ? 6 : 3;

  const insightsHtml = [
    ...travelAlerts.map((m) => `<div class="alert-box alert-box--bad"><strong>Impossible Travel:</strong> ${esc(m)}</div>`),
    ...sprayAlerts.map((m) => `<div class="alert-box alert-box--bad"><strong>Password Spray Alert:</strong> ${esc(m)}</div>`),
    rareCountries.length > 0
      ? `<div class="alert-box alert-box--warn"><strong>Rare Countries in Log:</strong> ${esc(rareCountries.join(", "))}</div>`
      : "",
  ].join("");

  const tzOptionsHtml = TIMEZONES.map(
    (tz) => `<option value="${esc(tz.id)}"${tz.id === displayTz ? " selected" : ""}>${esc(tz.label)}</option>`
  ).join("");

  const rowsHtml =
    visible.length === 0
      ? `<tr><td colspan="${colSpan}" style="text-align:center; padding:1.5rem; color:var(--muted);">No IPs match the current column filters.</td></tr>`
      : visible
          .map((r) => {
            const expanded = viewState.expandedIps.has(r.ip);
            const org = r.intel?.network?.org || (r.loading ? "Looking up..." : "Unknown");
            const locStr = r.intel?.geo ? formatLocation(r.intel.geo) : r.loading ? "..." : "—";
            const ptr = r.intel?.ptrHost || "";

            let verdictHtml = '<span class="badge badge--muted">Checking...</span>';
            if (r.intel) {
              const tone = levelToTone(r.intel.verdictLevel);
              const torBadge = r.intel.flags?.tor
                ? ` <span class="badge badge--tor" title="This address is a Tor exit node.">Tor Exit Node</span>`
                : "";
              const abuseNote =
                r.intel.abuse?.available && r.intel.abuse.score !== null
                  ? `<div class="prop-row__meta">AbuseIPDB: ${esc(r.intel.abuse.score)}% (${esc(r.intel.abuse.totalReports)})</div>`
                  : "";
              verdictHtml = `<span class="badge ${tone.badge}">${esc(r.intel.verdict)}</span>${torBadge}${abuseNote}`;
            }

            const displayUsers = (r.users || []).map(formatUsername).filter(Boolean);
            const userCell = isLog
              ? `<td>${
                  displayUsers.length > 0
                    ? `<div class="mono-line">${esc(displayUsers.slice(0, 2).join(", "))}${
                        displayUsers.length > 2 ? ` +${displayUsers.length - 2} more` : ""
                      }</div>`
                    : '<span style="color:var(--muted);">—</span>'
                }</td>`
              : "";

            const timeCell = isLog
              ? `<td>
                  <div class="mono-line" style="white-space:nowrap;">${esc(formatTimeInTz(r.lastSeenMs, displayTz, r.rawTimeSample || "—"))}</div>
                  ${
                    r.firstSeenMs !== null && r.lastSeenMs !== null && r.firstSeenMs !== r.lastSeenMs
                      ? `<div class="prop-row__meta" style="white-space:nowrap;">First: ${esc(formatTimeInTz(r.firstSeenMs, displayTz))}</div>`
                      : ""
                  }
                </td>`
              : "";

            const countCell = isLog
              ? `<td>
                  <strong>${r.totalCount}</strong>
                  <div class="prop-row__meta">
                    <span style="color:var(--ok);">${r.passCount} pass</span> ·
                    <span style="color:${r.failCount > 0 ? "var(--bad)" : "var(--muted)"};">${r.failCount} failed</span>
                  </div>
                </td>`
              : "";

            const detailRow = expanded
              ? `<tr class="signin-row-expanded"><td colspan="${colSpan}" style="padding:0.5rem 0.75rem 0.9rem 0.75rem;">${buildInlineExecutivePanel(
                  r,
                  displayTz
                )}</td></tr>`
              : "";

            return `
              <tr class="signin-row-clickable" data-toggle-ip="${esc(r.ip)}">
                <td>
                  <strong>${expanded ? "▾ " : "▸ "}${esc(r.ip)}</strong>
                  ${ptr ? `<div class="prop-row__meta">${esc(ptr)}</div>` : ""}
                </td>
                <td>
                  <div>${esc(org)}</div>
                  <div class="prop-row__meta">${esc(locStr)}</div>
                </td>
                ${userCell}
                ${timeCell}
                ${countCell}
                <td>${verdictHtml}</td>
              </tr>
              ${detailRow}
            `;
          })
          .join("");

  output.innerHTML = `
    <h2 class="res-title" style="display:flex; flex-wrap:wrap; align-items:center; gap:0.5rem;">
      <span>Sign-In Intelligence (${visible.length} of ${rows.length} Unique IP${rows.length === 1 ? "" : "s"})</span>
      ${highRiskCount > 0 ? `<span class="badge badge--bad">${highRiskCount} High Risk</span>` : ""}
      ${warnCount > 0 ? `<span class="badge badge--warn">${warnCount} Suspicious / VPN</span>` : ""}
      <span class="badge badge--info">${getAbuseKey() ? "AbuseIPDB BYOK Active" : "Standard Multi-Provider"}</span>
    </h2>

    ${insightsHtml}

    <div class="tool-panel" style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:0.75rem; padding:0.75rem 1rem;">
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:0.6rem;">
        ${
          isLog
            ? `<label style="font-size:0.82rem; font-weight:600;">Display Timezone:</label>
               <select id="ip-display-tz" class="col-filter-input" style="width:auto;">${tzOptionsHtml}</select>`
            : `<span style="font-size:0.85rem; color:var(--muted);">Click any IP row to expand executive details &amp; manual verification links.</span>`
        }
      </div>
      <div class="tool-actions">
        <button type="button" class="act-btn" id="ip-reset-filters-btn">Reset filters</button>
        <button type="button" class="btn btn--primary" id="ip-board-report-btn">Export Report (PDF)</button>
        <button type="button" class="act-btn" id="ip-export-csv-btn">Download CSV</button>
      </div>
    </div>

    <div class="table-scroll">
      <table class="tool-table signin-table">
        <thead>
          <tr>
            <th>IP Address</th>
            <th>Provider &amp; Location</th>
            ${
              isLog
                ? `<th>
                    Username
                    <button type="button" class="act-btn" id="ip-toggle-mask-btn" style="padding:0.15rem 0.45rem; font-size:0.72rem; margin-left:0.35rem;">
                      ${maskUsernames ? "Show" : "Mask"}
                    </button>
                  </th>
                  <th>Timing (${esc(displayTz === "UTC" ? "UTC" : displayTz.split("/").pop())})</th>
                  <th>Sign-ins</th>`
                : ""
            }
            <th>Verdict / Risk</th>
          </tr>
          <tr>
            <th><input type="text" class="col-filter-input" data-col-filter="ip" placeholder="Filter IP..." value="${esc(f.ip)}" /></th>
            <th><input type="text" class="col-filter-input" data-col-filter="location" placeholder="Filter org/city..." value="${esc(f.location)}" /></th>
            ${
              isLog
                ? `<th><input type="text" class="col-filter-input" data-col-filter="user" placeholder="Filter user..." value="${esc(f.user)}" /></th>
                   <th>
                     <div style="display:flex; flex-direction:column; gap:0.25rem;">
                       <input type="datetime-local" class="col-filter-input" data-col-filter="timeStart" title="From time" value="${esc(f.timeStart)}" />
                       <input type="datetime-local" class="col-filter-input" data-col-filter="timeEnd" title="To time" value="${esc(f.timeEnd)}" />
                     </div>
                   </th>
                   <th>
                     <select class="col-filter-input" data-col-filter="signins">
                       <option value="ALL"${f.signins === "ALL" ? " selected" : ""}>All</option>
                       <option value="FAILED"${f.signins === "FAILED" ? " selected" : ""}>Has Failed</option>
                       <option value="PASSED"${f.signins === "PASSED" ? " selected" : ""}>Pass Only</option>
                     </select>
                   </th>`
                : ""
            }
            <th>
              <select class="col-filter-input" data-col-filter="verdict">
                <option value="ALL"${f.verdict === "ALL" ? " selected" : ""}>All Verdicts</option>
                <option value="ERR"${f.verdict === "ERR" ? " selected" : ""}>High Risk</option>
                <option value="WARN"${f.verdict === "WARN" ? " selected" : ""}>Suspicious / VPN</option>
                <option value="INFO"${f.verdict === "INFO" ? " selected" : ""}>Cloud / Unverified</option>
                <option value="OK"${f.verdict === "OK" ? " selected" : ""}>Legitimate / Mobile</option>
              </select>
            </th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;

  // Wire table interactions
  output.querySelector("#ip-toggle-mask-btn")?.addEventListener("click", () => {
    maskUsernames = !maskUsernames;
    savePersistentState();
    renderTableView();
  });

  output.querySelector("#ip-display-tz")?.addEventListener("change", (e) => {
    viewState.displayTz = e.target.value;
    savePersistentState();
    renderTableView();
  });

  output.querySelector("#ip-reset-filters-btn")?.addEventListener("click", () => {
    viewState.filters = { ip: "", location: "", user: "", timeStart: "", timeEnd: "", signins: "ALL", verdict: "ALL" };
    renderTableView();
  });

  output.querySelectorAll("[data-col-filter]").forEach((el) => {
    const evtName = el.tagName === "SELECT" || el.type === "datetime-local" ? "change" : "input";
    el.addEventListener(evtName, () => {
      const key = el.getAttribute("data-col-filter");
      viewState.filters[key] = el.value;
      const cursorPos = el.selectionStart;
      renderTableView();
      if (evtName === "input") {
        const refocused = output.querySelector(`[data-col-filter="${key}"]`);
        if (refocused) {
          refocused.focus();
          if (typeof cursorPos === "number") refocused.setSelectionRange(cursorPos, cursorPos);
        }
      }
    });
  });

  output.querySelectorAll("[data-toggle-ip]").forEach((tr) => {
    tr.addEventListener("click", () => {
      const ip = tr.getAttribute("data-toggle-ip");
      if (!ip) return;
      if (viewState.expandedIps.has(ip)) viewState.expandedIps.delete(ip);
      else viewState.expandedIps.add(ip);
      renderTableView();
    });
  });

  output.querySelectorAll("[data-copy-ip]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const ip = btn.getAttribute("data-copy-ip");
      const row = viewState.rows.find((x) => x.ip === ip);
      if (!row) return;
      try {
        await navigator.clipboard.writeText(buildCopySummary(row, displayTz));
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = "Copy summary";
        }, 1600);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  });

  output.querySelector("#ip-board-report-btn")?.addEventListener("click", () => {
    generateBoardReport();
  });

  output.querySelector("#ip-export-csv-btn")?.addEventListener("click", () => {
    downloadCsvReport();
  });
}

// ---------------- Board-Ready Executive Report (PDF Print + CSV) ----------------

function generateBoardReport() {
  if (!viewState) return;
  const rows = getFilteredRows();
  const displayTz = viewState.displayTz || "UTC";
  const { travelAlerts, sprayAlerts, rareCountries } = computeInsights(rows, viewState.userEvents);

  const highRisk = rows.filter((r) => r.intel?.verdictLevel === "err");
  const suspicious = rows.filter((r) => r.intel?.verdictLevel === "warn");
  const totalFailed = rows.reduce((s, r) => s + (r.failCount || 0), 0);
  const allUsers = new Set();
  rows.forEach((r) => (r.users || []).forEach((u) => allUsers.add(u)));

  const generatedAt = formatTimeInTz(Date.now(), displayTz);
  const filesText = viewState.fileNames?.length ? viewState.fileNames.join(", ") : "Direct IP / Pasted Input";

  const tableRowsHtml = rows
    .map((r) => {
      const d = r.intel || {};
      const badgeColor =
        d.verdictLevel === "err" ? "#dc2626" : d.verdictLevel === "warn" ? "#d97706" : d.verdictLevel === "info" ? "#2563eb" : "#16a34a";
      const abuseText = d.abuse?.available ? `${d.abuse.score}% (${d.abuse.totalReports})` : "N/A";
      return `
        <tr>
          <td><strong>${esc(r.ip)}</strong></td>
          <td>${esc(d.network?.org || "Unknown")}<br/><small>${esc(formatLocation(d.geo))}</small></td>
          <td>${esc((r.users || []).map(formatUsername).join(", ") || "—")}</td>
          <td style="white-space:nowrap;">${esc(formatTimeInTz(r.lastSeenMs, displayTz))}<br/><small>First: ${esc(formatTimeInTz(r.firstSeenMs, displayTz))}</small></td>
          <td>${r.totalCount} (${r.passCount}P / ${r.failCount}F)</td>
          <td style="color:${badgeColor}; font-weight:700;">${esc(d.verdict || "Unverified")}</td>
          <td>${esc(abuseText)}</td>
        </tr>
      `;
    })
    .join("");

  const html = `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Sign-In Security Audit Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
    h1 { margin: 0 0 4px 0; font-size: 22px; }
    .meta { color: #475569; font-size: 12px; margin-bottom: 18px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; }
    .kpi-label { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 600; }
    .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .alert { border-left: 4px solid #dc2626; background: #fef2f2; padding: 10px 12px; margin-bottom: 8px; font-size: 13px; }
    .scope { border: 1px solid #cbd5e1; background: #f8fafc; padding: 10px 12px; border-radius: 6px; font-size: 12px; margin: 14px 0; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 12px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; }
    @media print { body { margin: 12px; } }
  </style>
</head>
<body>
  <h1>Sign-In Security Audit Report</h1>
  <div class="meta">
    Generated: ${esc(generatedAt)} · Display Timezone: ${esc(displayTz)} · Sources: ${esc(filesText)} · AbuseIPDB Mode: ${getAbuseKey() ? "BYOK Active (60-day)" : "Standard Multi-Provider"}
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Unique IPs Reviewed</div><div class="kpi-val">${rows.length}</div></div>
    <div class="kpi"><div class="kpi-label">High-Risk IPs</div><div class="kpi-val" style="color:#dc2626;">${highRisk.length}</div></div>
    <div class="kpi"><div class="kpi-label">Suspicious / VPN IPs</div><div class="kpi-val" style="color:#d97706;">${suspicious.length}</div></div>
    <div class="kpi"><div class="kpi-label">Failed Sign-Ins / Users</div><div class="kpi-val">${totalFailed} / ${allUsers.size}</div></div>
  </div>

  ${travelAlerts.map((a) => `<div class="alert"><strong>Impossible Travel Detected:</strong> ${esc(a)}</div>`).join("")}
  ${sprayAlerts.map((a) => `<div class="alert"><strong>Password Spray Indicator:</strong> ${esc(a)}</div>`).join("")}
  ${rareCountries.length ? `<div class="alert" style="border-color:#d97706; background:#fffbeb;"><strong>Rare Countries Observed:</strong> ${esc(rareCountries.join(", "))}</div>` : ""}

  <div class="scope">
    <strong>Scope &amp; Methodology Note:</strong> All log parsing, username correlation, and timezone normalization were performed locally in-browser with zero external upload of user identities. IP geolocation reflects ISP/carrier routing (cellular networks frequently geolocate to regional towers). Any IP marked <em>High Risk</em> should be validated against post-login audit trails (MFA changes, mailbox rules, OAuth grants) before incident escalation.
  </div>

  <table>
    <thead>
      <tr>
        <th>IP Address</th>
        <th>Provider &amp; Location</th>
        <th>Associated Users</th>
        <th>Timing (${esc(displayTz)})</th>
        <th>Sign-Ins</th>
        <th>Executive Verdict</th>
        <th>AbuseIPDB</th>
      </tr>
    </thead>
    <tbody>${tableRowsHtml}</tbody>
  </table>

  <script>window.onload = () => window.print();</script>
</body>
</html>`;

  const w = window.open("", "_blank");
  if (w) {
    w.document.open();
    w.document.write(html);
    w.document.close();
  }
}

function downloadCsvReport() {
  if (!viewState) return;
  const rows = getFilteredRows();
  const displayTz = viewState.displayTz || "UTC";
  const csvEsc = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;

  const header = [
    "IP Address",
    "Provider",
    "Location",
    "Users",
    `First Seen (${displayTz})`,
    `Last Seen (${displayTz})`,
    "Total Sign-Ins",
    "Pass",
    "Failed",
    "Verdict",
    "AbuseIPDB Score",
    "PTR",
  ];

  const lines = [header.map(csvEsc).join(",")];
  for (const r of rows) {
    const d = r.intel || {};
    lines.push(
      [
        r.ip,
        d.network?.org || "Unknown",
        formatLocation(d.geo),
        (r.users || []).map(formatUsername).join("; "),
        formatTimeInTz(r.firstSeenMs, displayTz, ""),
        formatTimeInTz(r.lastSeenMs, displayTz, ""),
        r.totalCount,
        r.passCount,
        r.failCount,
        d.verdict || "Unverified",
        d.abuse?.available ? `${d.abuse.score}%` : "N/A",
        d.ptrHost || "",
      ]
        .map(csvEsc)
        .join(",")
    );
  }

  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `sign-in-audit-report-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------------- Unified Lookup Runner ----------------

async function runLookups(rows, thisRun, signal) {
  const total = rows.length;
  let completed = 0;
  let cursor = 0;
  const abuseKey = getAbuseKey();

  toggleIpLoading(true, `Checking 0 / ${total} unique IP${total === 1 ? "" : "s"}...`);

  try {
    async function worker() {
      while (cursor < total) {
        if (thisRun !== runId) return;
        const row = rows[cursor++];
        if (row.intel) {
          row.loading = false;
          completed++;
          continue;
        }
        try {
          const headers = {};
          if (abuseKey) headers["X-AbuseIPDB-Key"] = abuseKey;
          const res = await fetch(`${API_BASE}/api/ip-intel?ip=${encodeURIComponent(row.ip)}`, {
            headers,
            signal,
          });
          const data = await res.json();
          if (thisRun !== runId) return;
          if (!data.error) row.intel = data;
        } catch (err) {
          if (err?.name === "AbortError" || thisRun !== runId) return;
        }
        row.loading = false;
        completed++;
        toggleIpLoading(true, `Checking ${completed} / ${total} unique IP${total === 1 ? "" : "s"}...`);
        renderTableView();
      }
    }

    const workers = Array.from({ length: Math.min(LOOKUP_CONCURRENCY, total) }, () => worker());
    await Promise.all(workers);

    if (thisRun === runId) {
      // Auto-expand if only 1 IP was checked
      if (total === 1 && rows[0]) viewState.expandedIps.add(rows[0].ip);
      renderTableView();
      savePersistentState();
    }
  } finally {
    if (thisRun === runId) toggleIpLoading(false);
  }
}

function startLookupFlow(sourceType, rows, { fileNames = [], userEvents = [] } = {}) {
  cancelActiveRun();
  const thisRun = runId;
  currentAbort = new AbortController();

  viewState = {
    sourceType,
    fileNames,
    rows,
    userEvents,
    expandedIps: new Set(),
    displayTz: "UTC",
    filters: { ip: "", location: "", user: "", timeStart: "", timeEnd: "", signins: "ALL", verdict: "ALL" },
  };

  renderTableView();
  runLookups(rows, thisRun, currentAbort.signal);
}

// ---------------- Unified Run Dispatcher ----------------

function cancelActiveRun() {
  runId += 1;
  toggleIpLoading(false);
  if (currentAbort) {
    currentAbort.abort();
    currentAbort = null;
  }
}

function prepareMapperFromFiles(files) {
  const mapped = [];
  for (const f of files) {
    const parsed = parseAnyStructuredLog(f.text, f.name);
    if (!parsed) continue;

    const ipIdx = guessColumnIndex(parsed.headers, [/^ip/i, /ip[\s_-]*addr/i, /client[\s_-]*ip/i, /source[\s_-]*ip/i, /extracted ip/i]);
    const userIdx = guessColumnIndex(parsed.headers, [/user\s*principal/i, /username/i, /^user$/i, /email/i, /account/i, /actor/i]);
    const timeIdx = guessColumnIndex(parsed.headers, [/date/i, /time/i, /created/i, /timestamp/i]);
    const statusIdx = guessColumnIndex(parsed.headers, [/status/i, /result/i, /error\s*code/i, /outcome/i]);

    const passValues = new Set();
    if (statusIdx >= 0) {
      for (const r of parsed.rows) {
        const val = (r[statusIdx] ?? "").trim() || "(blank)";
        if (isDefaultPassValue(val)) passValues.add(val);
      }
    }

    mapped.push({
      name: f.name,
      headers: parsed.headers,
      rows: parsed.rows,
      map: {
        ip: ipIdx >= 0 ? ipIdx : 0,
        user: userIdx,
        time: timeIdx,
        status: statusIdx,
      },
      passValues,
      sourceTz: "UTC",
    });
  }
  return mapped;
}

function handleUnifiedRun() {
  // 1. Uploaded file(s) -> multi-file mapper
  if (uploadedFiles.length > 0) {
    const mapped = prepareMapperFromFiles(uploadedFiles);
    if (mapped.length === 0) {
      output.innerHTML = '<div class="alert-box alert-box--bad">Could not parse any valid rows or IPs from the uploaded file(s).</div>';
      return;
    }
    pendingFiles = mapped;
    output.innerHTML = "";
    renderFileMapper();
    return;
  }

  const trimmed = String(unifiedInput?.value || "").trim();
  if (!trimmed) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Enter an IPv4/IPv6 address, paste a list of IPs, paste log contents, or upload file(s) first.</div>';
    return;
  }

  // 2. Single IPv4 or IPv6 -> skip mapper, run directly
  if (!/[\s,;]/.test(trimmed) && isValidIp(trimmed)) {
    const ip = cleanIp(trimmed);
    pendingFiles = [];
    if (mapperPanel) {
      mapperPanel.hidden = true;
      mapperPanel.innerHTML = "";
    }
    startLookupFlow("list", [
      { ip, users: [], firstSeenMs: null, lastSeenMs: null, rawTimeSample: "", totalCount: 1, passCount: 0, failCount: 0, intel: null, loading: true },
    ]);
    return;
  }

  // 3. Pasted structured CSV / TSV / JSON -> open mapper
  const pastedStructured = parseAnyStructuredLog(trimmed, "");
  if (pastedStructured) {
    pendingFiles = prepareMapperFromFiles([{ name: "Pasted Log Data", text: trimmed }]);
    output.innerHTML = "";
    renderFileMapper();
    return;
  }

  // 4. Plain list of IPv4 / IPv6 addresses -> skip mapper, run directly
  const uniqueIps = extractIpsFromText(trimmed);
  if (uniqueIps.length === 0) {
    output.innerHTML = '<div class="alert-box alert-box--bad">No valid IPv4 or IPv6 addresses were found in the input.</div>';
    return;
  }

  pendingFiles = [];
  if (mapperPanel) {
    mapperPanel.hidden = true;
    mapperPanel.innerHTML = "";
  }
  const rows = uniqueIps.map((ip) => ({
    ip,
    users: [],
    firstSeenMs: null,
    lastSeenMs: null,
    rawTimeSample: "",
    totalCount: 1,
    passCount: 0,
    failCount: 0,
    intel: null,
    loading: true,
  }));
  startLookupFlow("list", rows);
}

// ---------------- Event Listeners & Init ----------------

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  handleUnifiedRun();
});

unifiedInput?.addEventListener("input", () => {
  if (uploadedFiles.length > 0) {
    uploadedFiles = [];
    if (logFilesInput) logFilesInput.value = "";
    if (fileListLabel) fileListLabel.textContent = "";
  }
});

logFilesInput?.addEventListener("change", async () => {
  const files = Array.from(logFilesInput.files || []);
  if (files.length === 0) return;
  uploadedFiles = await Promise.all(
    files.map(
      (file) =>
        new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = () => resolve({ name: file.name, text: String(reader.result || "") });
          reader.readAsText(file);
        })
    )
  );
  if (fileListLabel) {
    fileListLabel.textContent =
      uploadedFiles.length === 1
        ? `Loaded offline: ${uploadedFiles[0].name}`
        : `Loaded offline: ${uploadedFiles.length} files (${uploadedFiles.map((f) => f.name).join(", ")})`;
  }
  if (unifiedInput) unifiedInput.value = "";
});

clearBtn?.addEventListener("click", () => {
  cancelActiveRun();
  uploadedFiles = [];
  pendingFiles = [];
  viewState = null;
  if (unifiedInput) unifiedInput.value = "";
  if (logFilesInput) logFilesInput.value = "";
  if (fileListLabel) fileListLabel.textContent = "";
  if (mapperPanel) {
    mapperPanel.hidden = true;
    mapperPanel.innerHTML = "";
  }
  output.innerHTML = "";
  clearPersistentState();
  unifiedInput?.focus();
});

window.addEventListener("beforeunload", cancelActiveRun);

// Init BYOK badge + restore from URL or localStorage
updateByokUi();

const urlIp = cleanIp(getQueryParam("ip") || getQueryParam("target"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlIp && isValidIp(urlIp)) {
  if (unifiedInput) unifiedInput.value = urlIp;
  startLookupFlow("list", [
    { ip: urlIp, users: [], firstSeenMs: null, lastSeenMs: null, rawTimeSample: "", totalCount: 1, passCount: 0, failCount: 0, intel: null, loading: true },
  ]);
} else {
  const saved = loadPersistentState();
  if (saved && saved.rows.length > 0) {
    maskUsernames = Boolean(saved.maskUsernames);
    viewState = {
      sourceType: saved.sourceType || "list",
      fileNames: saved.fileNames || [],
      rows: saved.rows,
      userEvents: saved.userEvents || [],
      expandedIps: new Set(),
      displayTz: saved.displayTz || "UTC",
      filters: { ip: "", location: "", user: "", timeStart: "", timeEnd: "", signins: "ALL", verdict: "ALL" },
    };
    renderTableView();
  }
}