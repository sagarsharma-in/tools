import {
  API_BASE,
  cleanDomain,
  esc,
  getQueryParam,
  getSavedDomain,
  getTabCache,
  rememberDomain,
  setQueryParam,
  setTabCache,
} from "../client.js";

const form = document.getElementById("prop-form");
const hostInput = document.getElementById("prop-domain-input");
const typeSelect = document.getElementById("prop-type-select");
const expectedInput = document.getElementById("prop-expected-input");
const cdCheckbox = document.getElementById("prop-cd-flag");
const refreshSelect = document.getElementById("prop-refresh-select");
const refreshStatus = document.getElementById("prop-refresh-status");
const btn = document.getElementById("prop-btn");
const output = document.getElementById("prop-output");

const customUrlInput = document.getElementById("prop-custom-url");
const customNameInput = document.getElementById("prop-custom-name");
const customCityInput = document.getElementById("prop-custom-city");
const customLatInput = document.getElementById("prop-custom-lat");
const customLonInput = document.getElementById("prop-custom-lon");
const customAddBtn = document.getElementById("prop-custom-add");
const customErrEl = document.getElementById("prop-custom-error");
const customListEl = document.getElementById("prop-custom-list");

const scopeSummaryEl = document.getElementById("prop-scope-summary");
const scopeGridEl = document.getElementById("prop-scope-grid");
let selectedScope = "WORLD";

const CUSTOM_STORAGE_KEY = "sagarsharma_custom_doh_v1";

let activeHost = "";
let lastData = null;
let activeRegion = "ALL";
let refreshTimer = null;
let secondsLeft = 0;
let customResolvers = loadCustomResolvers();

// Small visual offsets so tightly clustered resolvers remain individually clickable on the map.
const PIN_OFFSETS = {
  cf: { dx: -5, dy: -5 },
  google: { dx: 7, dy: 2 },
  opendns: { dx: -2, dy: 8 },
  "dnssb-fra": { dx: 5, dy: -3 },
  quad9: { dx: 5, dy: 5 },
  alidns: { dx: 4, dy: -4 },
  dnspod: { dx: -5, dy: 5 },
  twnic: { dx: 7, dy: 2 },
};

// Detailed world landmass silhouettes in equirectangular 1000x500 coordinates.
const WORLD_PATHS = [
  // North America
  "M 38,72 L 72,56 L 122,52 L 188,46 L 245,48 L 292,58 L 320,84 L 332,122 L 304,136 L 292,152 L 278,180 L 254,170 L 236,192 L 258,196 L 252,210 L 278,224 L 270,229 L 238,214 L 210,196 L 182,168 L 160,146 L 152,114 L 118,92 L 82,84 L 46,98 Z",
  // Greenland
  "M 310,38 L 366,22 L 406,20 L 442,56 L 408,78 L 376,84 L 346,66 Z",
  // South America
  "M 292,218 L 328,222 L 366,244 L 404,268 L 394,298 L 380,316 L 344,348 L 322,388 L 310,406 L 292,396 L 298,342 L 302,300 L 274,264 L 286,236 Z",
  // UK & Ireland
  "M 480,96 L 488,86 L 504,108 L 486,112 Z",
  // Scandinavia
  "M 516,86 L 542,60 L 568,54 L 580,82 L 552,96 L 528,100 Z",
  // Eurasia
  "M 474,148 L 474,130 L 490,116 L 516,102 L 546,96 L 584,82 L 628,60 L 712,52 L 796,48 L 898,56 L 972,66 L 950,86 L 936,106 L 884,98 L 864,134 L 858,154 L 846,144 L 828,142 L 838,164 L 818,190 L 794,196 L 792,222 L 788,248 L 778,236 L 768,206 L 750,190 L 714,228 L 696,204 L 688,186 L 656,182 L 622,214 L 594,170 L 600,150 L 578,136 L 564,144 L 538,124 L 544,144 L 522,128 L 486,150 Z",
  // Africa
  "M 482,154 L 528,148 L 588,164 L 610,198 L 642,218 L 626,254 L 610,280 L 592,324 L 556,346 L 544,340 L 532,298 L 524,240 L 488,236 L 452,208 L 464,172 Z",
  // Madagascar
  "M 624,292 L 636,296 L 630,322 L 620,318 Z",
  // Sri Lanka
  "M 718,232 L 724,234 L 722,242 L 716,240 Z",
  // Japan
  "M 864,164 L 878,150 L 889,133 L 903,128 L 895,146 L 889,154 Z",
  // Taiwan & Maritime SE Asia
  "M 833,183 L 839,180 L 837,189 Z",
  "M 776,246 L 796,264 L 832,272 L 848,266 L 820,256 L 796,254 Z",
  "M 822,238 L 842,236 L 840,254 L 820,252 Z",
  // Australia
  "M 816,312 L 864,282 L 896,284 L 926,322 L 912,358 L 878,348 L 818,344 Z",
  // New Zealand
  "M 964,378 L 981,347 L 986,356 L 975,375 Z",
];

function loadCustomResolvers() {
  try {
    const raw = sessionStorage.getItem(CUSTOM_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.slice(0, 5) : [];
  } catch {
    return [];
  }
}

function saveCustomResolvers() {
  try {
    sessionStorage.setItem(CUSTOM_STORAGE_KEY, JSON.stringify(customResolvers));
  } catch {}
}

function parseCustomInput(raw) {
  const val = String(raw || "").trim();
  if (!val) return null;

  if (/^https:\/\//i.test(val)) {
    try {
      const u = new URL(val);
      return { target: u.toString(), label: u.hostname, proto: "DoH" };
    } catch {
      return null;
    }
  }
  if (/^tls:\/\//i.test(val)) {
    try {
      const u = new URL(val.replace(/^tls:\/\//i, "https://"));
      return { target: val, label: u.hostname, proto: "DoT :853" };
    } catch {
      return null;
    }
  }
  if (/^tcp:\/\//i.test(val)) {
    try {
      const u = new URL(val.replace(/^tcp:\/\//i, "http://"));
      return { target: val, label: u.hostname, proto: `TCP :${u.port || 53}` };
    } catch {
      return null;
    }
  }
  // Bare IPv4, IPv6, or host[:port]
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(val) || (val.includes(":") && /^[0-9a-fA-F:]+$/.test(val))) {
    return { target: val, label: val, proto: "TCP :53" };
  }
  const m = val.match(/^([a-zA-Z0-9.-]+)(?::(\d{1,5}))?$/);
  if (m && m[1].includes(".")) {
    const port = m[2] ? Number(m[2]) : 53;
    return { target: val, label: m[1], proto: port === 853 ? "DoT :853" : `TCP :${port}` };
  }
  return null;
}

function renderCustomResolverList() {
  if (!customListEl) return;
  if (customResolvers.length === 0) {
    customListEl.innerHTML = "";
    return;
  }
  customListEl.innerHTML = customResolvers
    .map(
      (c, idx) => `
        <span class="badge badge--info" style="display:inline-flex; align-items:center; gap:0.4rem; padding:0.3rem 0.6rem;">
          <span>${esc(c.name)} (${esc(c.proto || "Custom")})</span>
          <button type="button" data-remove-custom="${idx}" aria-label="Remove ${esc(c.name)}" style="background:none; border:none; color:inherit; cursor:pointer; font-weight:700; padding:0;">&times;</button>
        </span>
      `
    )
    .join("");

  customListEl.querySelectorAll("[data-remove-custom]").forEach((rmBtn) => {
    rmBtn.addEventListener("click", () => {
      const idx = Number(rmBtn.getAttribute("data-remove-custom"));
      if (Number.isInteger(idx)) {
        customResolvers.splice(idx, 1);
        saveCustomResolvers();
        renderCustomResolverList();
      }
    });
  });
}

function setSelectedScope(scopeCode) {
  selectedScope = scopeCode || "WORLD";
  activeRegion = "ALL";
  if (!scopeGridEl) return;
  scopeGridEl.querySelectorAll("[data-scope]").forEach((pill) => {
    const isMatch = pill.getAttribute("data-scope") === selectedScope;
    pill.classList.toggle("is-active", isMatch);
    if (isMatch && scopeSummaryEl) {
      scopeSummaryEl.textContent = pill.getAttribute("data-scope-label") || selectedScope;
    }
  });
}

scopeGridEl?.querySelectorAll("[data-scope]").forEach((pill) => {
  pill.addEventListener("click", () => {
    setSelectedScope(pill.getAttribute("data-scope") || "WORLD");
  });
});

function cleanHost(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split("?")[0];
}

function isIpOrSpecialHost(host) {
  return (
    host.startsWith("_") ||
    host.endsWith(".arpa") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(":")
  );
}

function formatTtl(ttl) {
  if (ttl === null || ttl === undefined) return "—";
  if (ttl < 60) return `${ttl}s`;
  if (ttl < 3600) return `${ttl}s (${Math.round(ttl / 60)}m)`;
  return `${ttl}s (${(ttl / 3600).toFixed(1)}h)`;
}

function normalizeMatchText(str) {
  return String(str || "")
    .trim()
    .toLowerCase()
    .replace(/^"|"$/g, "")
    .replace(/\.$/, "");
}

function evaluateResolver(r, expectedRaw) {
  const expected = normalizeMatchText(expectedRaw);

  if (r.status === "unreachable" || r.status === "timeout") {
    return { state: "bad", label: "Unreachable", badgeClass: "badge--bad" };
  }
  if (r.status === "declined" || r.status === "error") {
    return { state: "bad", label: "Declined", badgeClass: "badge--bad" };
  }

  if (expected) {
    const matched = (r.records || []).some((rec) =>
      normalizeMatchText(rec).includes(expected)
    );
    if (matched) {
      return { state: "ok", label: "Matches", badgeClass: "badge--ok" };
    }
    if (r.status === "nxdomain") {
      return { state: "bad", label: "Not found", badgeClass: "badge--bad" };
    }
    return { state: "warn", label: "Different", badgeClass: "badge--warn" };
  }

  if (r.status === "nxdomain") {
    return { state: "warn", label: "No record", badgeClass: "badge--muted" };
  }
  if (r.matchesConsensus) {
    return { state: "ok", label: "Propagated", badgeClass: "badge--ok" };
  }
  return { state: "warn", label: "Differs", badgeClass: "badge--warn" };
}

function pinColor(state) {
  if (state === "ok") return "var(--ok)";
  if (state === "warn") return "var(--warn)";
  return "var(--bad)";
}

function projectCoord(lat, lon, id) {
  const off = PIN_OFFSETS[id] || { dx: 0, dy: 0 };
  const x = ((lon + 180) / 360) * 1000 + off.dx;
  const y = ((90 - lat) / 180) * 500 + off.dy;
  return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)) };
}

function buildWorldMapSvg(evaluatedRows) {
  const gridLines = [
    '<line x1="0" y1="125" x2="1000" y2="125" stroke="var(--line)" stroke-dasharray="3 6" stroke-width="0.75" opacity="0.6" />',
    '<line x1="0" y1="250" x2="1000" y2="250" stroke="var(--line)" stroke-dasharray="4 6" stroke-width="1" />',
    '<line x1="0" y1="375" x2="1000" y2="375" stroke="var(--line)" stroke-dasharray="3 6" stroke-width="0.75" opacity="0.6" />',
    '<line x1="500" y1="0" x2="500" y2="500" stroke="var(--line)" stroke-dasharray="4 6" stroke-width="1" />',
  ].join("");

  const continents = WORLD_PATHS.map(
  (d) => `<path class="prop-map-land" d="${d}" fill="var(--surface)" stroke="var(--line)" stroke-width="1.25" />`
  ).join("");

  const pins = evaluatedRows
    .filter(({ r }) => !r.isCustom)
    .map(({ r, evalInfo }) => {
      const { x, y } = projectCoord(r.lat, r.lon, r.id);
      const color = pinColor(evalInfo.state);
      const dimmed = activeRegion !== "ALL" && r.region !== activeRegion;
      const opacity = dimmed ? "0.22" : "1";
      const valPreview =
        r.records.length > 0
          ? r.records.join(", ")
          : r.errorDetail || evalInfo.label;

      const glyph =
        evalInfo.state === "ok"
          ? `<path d="M ${x - 3.2},${y + 0.2} L ${x - 0.8},${y + 2.6} L ${x + 3.4},${y - 2.4}" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />`
          : evalInfo.state === "bad"
          ? `<path d="M ${x - 2.6},${y - 2.6} L ${x + 2.6},${y + 2.6} M ${x + 2.6},${y - 2.6} L ${x - 2.6},${y + 2.6}" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" />`
          : `<circle cx="${x}" cy="${y}" r="2.2" fill="#fff" />`;

      return `
        <g class="prop-pin" data-resolver-id="${esc(r.id)}" style="cursor:pointer; opacity:${opacity};">
          <circle cx="${x}" cy="${y}" r="12" fill="${color}" opacity="0.18" />
          <circle cx="${x}" cy="${y}" r="7.5" fill="${color}" stroke="var(--surface)" stroke-width="1.6" />
          ${glyph}
          <title>${esc(r.city)} (${esc(r.name)}) — ${esc(evalInfo.label)}: ${esc(valPreview)}</title>
        </g>
      `;
    })
    .join("");

  return `
    <svg class="prop-map-svg" viewBox="0 0 1000 500" role="img" aria-label="Global DNS propagation map across resolvers">
      ${gridLines}
      ${continents}
      ${pins}
    </svg>
  `;
}

function renderResults(data) {
  if (!data || !Array.isArray(data.resolverResults)) return;

  const expectedRaw = expectedInput.value.trim();
  const hasExpected = expectedRaw.length > 0;
  const evaluated = data.resolverResults.map((r) => ({
    r,
    evalInfo: evaluateResolver(r, expectedRaw),
  }));

  const okCount = evaluated.filter((x) => x.evalInfo.state === "ok").length;
  const warnCount = evaluated.filter((x) => x.evalInfo.state === "warn").length;
  const badCount = evaluated.filter((x) => x.evalInfo.state === "bad").length;
  const total = evaluated.length;

  let statusTitle = "";
  let statusTone = "status-card--warn";
  let statusValueClass = "status-card__value--warn";
  let statusText = "";

  if (hasExpected) {
    if (okCount === total) {
      statusTitle = `All ${total} match`;
      statusTone = "status-card--ok";
      statusValueClass = "status-card__value--ok";
      statusText = "Every checked resolver returned your expected value.";
    } else if (okCount > 0) {
      statusTitle = `${okCount} of ${total} match`;
      statusTone = "status-card--warn";
      statusValueClass = "status-card__value--warn";
      statusText = "Propagation is still in progress or some resolvers are serving cached records.";
    } else {
      statusTitle = `0 of ${total} match`;
      statusTone = "status-card--bad";
      statusValueClass = "status-card__value--bad";
      statusText = "No resolver returned your expected value yet.";
    }
  } else if (data.resolvedCount === 0) {
    statusTitle = "No records found";
    statusTone = "status-card--bad";
    statusValueClass = "status-card__value--bad";
    statusText = `No ${data.recordType} records were returned by any resolver.`;
  } else if (data.isConsistent) {
    statusTitle = "Fully propagated";
    statusTone = "status-card--ok";
    statusValueClass = "status-card__value--ok";
    statusText = `All ${total} resolvers agree on the exact same ${data.recordType} answer.`;
  } else {
    statusTitle = `${data.consensusCount} of ${total} agree`;
    statusTone = "status-card--warn";
    statusValueClass = "status-card__value--warn";
    statusText = "Some resolvers returned different answers, declined to answer, or could not be reached.";
  }

  const answeredTtls = data.resolverResults
    .map((r) => r.ttl)
    .filter((t) => typeof t === "number" && t >= 0);
  const minTtl = answeredTtls.length > 0 ? Math.min(...answeredTtls) : null;
  const maxTtl = answeredTtls.length > 0 ? Math.max(...answeredTtls) : null;

  const latencies = data.resolverResults
    .filter((r) => r.status !== "unreachable" && r.status !== "timeout" && typeof r.latencyMs === "number")
    .map((r) => r.latencyMs);
  const avgLatency = latencies.length
    ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length)
    : null;

  const consensusPreview =
    data.consensusRecords && data.consensusRecords.length > 0
      ? data.consensusRecords
          .slice(0, 3)
          .map((rec) => `<div class="mono-line">${esc(rec)}</div>`)
          .join("") +
        (data.consensusRecords.length > 3
          ? `<div class="prop-row__meta">+${data.consensusRecords.length - 3} more record(s)</div>`
          : "")
      : '<span class="empty-msg">No consensus answer</span>';

  const regions =
  data.scope && data.scope !== "WORLD"
    ? ["ALL", "Custom"]
    : ["ALL", "North America", "South America", "Europe", "West Asia & Africa", "Asia", "Oceania", "Custom"];
  const regionCounts = { ALL: total };
  for (const { r } of evaluated) {
    regionCounts[r.region] = (regionCounts[r.region] || 0) + 1;
  }

  const filterBarHtml = regions
    .filter((reg) => reg === "ALL" || regionCounts[reg] > 0)
    .map((reg) => {
      const label = reg === "ALL" ? "All regions" : reg;
      const activeCls = activeRegion === reg ? " is-active" : "";
      return `<button type="button" class="filter-pill${activeCls}" data-region="${esc(reg)}">${esc(label)} (${regionCounts[reg] || 0})</button>`;
    })
    .join("");

  const visibleRows = evaluated.filter(
    ({ r }) => activeRegion === "ALL" || r.region === activeRegion
  );

  const listHtml = visibleRows
    .map(({ r, evalInfo }) => {
      const recordsHtml =
        r.records && r.records.length > 0
          ? r.records.map((rec) => `<div class="prop-row__val">${esc(rec)}</div>`).join("")
          : `<div class="prop-row__meta">${esc(
              r.errorDetail ||
                (r.status === "unreachable" || r.status === "timeout"
                  ? "Could not establish connection to resolver"
                  : r.status === "declined" || r.status === "error"
                  ? "Server declined to answer"
                  : "No record returned (NXDOMAIN / empty)")
            )}</div>`;

      const metaParts = [r.name, r.ip];
      if (r.ttl !== null) metaParts.push(`TTL ${formatTtl(r.ttl)}`);
      if (typeof r.latencyMs === "number") metaParts.push(`${r.latencyMs}ms`);

      return `
        <div class="prop-row" data-row-id="${esc(r.id)}">
          <div>
            <div class="prop-row__loc">${esc(r.city)}</div>
            <div class="prop-row__meta">${esc(metaParts.join(" · "))}</div>
          </div>
          <div>${recordsHtml}</div>
          <div><span class="badge ${evalInfo.badgeClass}">${esc(evalInfo.label)}</span></div>
        </div>
      `;
    })
    .join("");

  output.innerHTML = `
    <h2 class="res-title">
      ${esc(data.recordType)} propagation for ${esc(data.host)}
      ${data.cdFlag ? '<span class="badge badge--info">DNSSEC check disabled (cd=1)</span>' : ""}
      ${hasExpected ? `<span class="badge badge--info">Matching: ${esc(expectedRaw)}</span>` : ""}
      ${data.scope && data.scope !== "WORLD" ? `<span class="badge badge--info">${esc(data.scopeLabel || data.scope)}</span>` : ""}
    </h2>

    <div class="cards-grid">
      <div class="status-card ${statusTone}">
        <div>
          <div class="status-card__label">${hasExpected ? "Expected match" : "Global consensus"}</div>
          <div class="status-card__value ${statusValueClass}">${esc(statusTitle)}</div>
          <p class="status-card__text">${esc(statusText)}</p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Majority ${esc(data.recordType)} answer</div>
          <div class="callout-code">${consensusPreview}</div>
        </div>
      </div>

      <div class="status-card ${badCount > 0 ? "status-card--warn" : "status-card--ok"}">
        <div>
          <div class="status-card__label">Resolvers reporting</div>
          <div class="status-card__value">${data.resolvedCount} of ${total} answered</div>
          <p class="status-card__text">
            ${okCount} aligned · ${warnCount} differing/empty · ${badCount} declined/unreachable
          </p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">TTL &amp; response speed</div>
          <div class="status-card__value">${minTtl !== null ? esc(formatTtl(minTtl)) : "No TTL"}</div>
          <p class="status-card__text">
            ${
              maxTtl !== null && maxTtl !== minTtl
                ? `Remaining cache TTL spans ${esc(formatTtl(minTtl))} to ${esc(formatTtl(maxTtl))}.`
                : "Lowest remaining cache TTL seen across answering resolvers."
            }
            ${avgLatency !== null ? ` Avg latency: ${avgLatency}ms.` : ""}
          </p>
        </div>
      </div>
    </div>

    <div class="filter-bar" id="prop-region-bar">${filterBarHtml}</div>

    <div class="prop-layout">
      <div class="prop-map-card">
        ${buildWorldMapSvg(evaluated)}
        <div class="prop-legend">
          <span><i class="prop-dot" style="background:var(--ok);"></i> ${hasExpected ? "Matches expected" : "Matches majority"}</span>
          <span><i class="prop-dot" style="background:var(--warn);"></i> ${hasExpected ? "Old / different" : "Different / empty"}</span>
          <span><i class="prop-dot" style="background:var(--bad);"></i> Declined / unreachable</span>
        </div>
      </div>

      <div class="prop-list">${listHtml}</div>
    </div>
  `;

  output.querySelectorAll("#prop-region-bar .filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      activeRegion = pill.getAttribute("data-region") || "ALL";
      renderResults(lastData);
    });
  });

  output.querySelectorAll(".prop-pin").forEach((pin) => {
    pin.addEventListener("click", () => {
      const id = pin.getAttribute("data-resolver-id");
      if (!id) return;
      if (activeRegion !== "ALL") {
        const target = data.resolverResults.find((x) => x.id === id);
        if (target && target.region !== activeRegion) {
          activeRegion = "ALL";
          renderResults(lastData);
        }
      }
      const row = output.querySelector(`.prop-row[data-row-id="${CSS.escape(id)}"]`);
      if (row) {
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        row.style.borderColor = "var(--accent-fill)";
        setTimeout(() => {
          row.style.borderColor = "";
        }, 1200);
      }
    });
  });
}

function stopAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  secondsLeft = 0;
  if (refreshStatus) refreshStatus.textContent = "";
}

function syncAutoRefresh() {
  stopAutoRefresh();
  const intervalSec = Number(refreshSelect?.value || 0);
  if (!intervalSec || !activeHost) return;

  secondsLeft = intervalSec;
  if (refreshStatus) refreshStatus.textContent = `Next check in ${secondsLeft}s`;

  refreshTimer = setInterval(() => {
    secondsLeft -= 1;
    if (secondsLeft <= 0) {
      stopAutoRefresh();
      runPropagation(activeHost, { isAutoRefresh: true });
    } else if (refreshStatus) {
      refreshStatus.textContent = `Next check in ${secondsLeft}s`;
    }
  }, 1000);
}

function saveCurrentCache() {
  if (!lastData || !activeHost) return;
  setTabCache("propagation", activeHost, lastData, {
    type: typeSelect.value,
    expected: expectedInput.value,
    cd: cdCheckbox.checked,
    scope: selectedScope,
  });
}

async function runPropagation(rawHost, { isAutoRefresh = false } = {}) {
  const host = cleanHost(rawHost);
  if (!host) return;

  stopAutoRefresh();
  hostInput.value = host;

  if (!isIpOrSpecialHost(host)) {
    rememberDomain(host);
  }

  const recordType = typeSelect.value || "A";
  const cdFlag = Boolean(cdCheckbox?.checked);
  const totalCount = 30 + customResolvers.length;

  btn.disabled = true;
  btn.textContent = isAutoRefresh ? "Refreshing..." : "Checking resolvers...";
  if (!isAutoRefresh) {
    output.innerHTML = "";
  }

  try {
    let url =
      `${API_BASE}/api/propagation?host=${encodeURIComponent(host)}` +
      `&type=${encodeURIComponent(recordType)}` +
      `&scope=${encodeURIComponent(selectedScope)}` +
      (cdFlag ? "&cd=1" : "");

    if (customResolvers.length > 0) {
      url += `&custom=${encodeURIComponent(JSON.stringify(customResolvers))}`;
    }

    const res = await fetch(url);
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      lastData = null;
      activeHost = "";
      return;
    }

    activeHost = host;
    lastData = data;
    renderResults(data);
    saveCurrentCache();
    syncAutoRefresh();
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the propagation API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Check propagation";
  }
}

customAddBtn?.addEventListener("click", () => {
  if (customErrEl) customErrEl.textContent = "";
  if (customResolvers.length >= 5) {
    if (customErrEl) customErrEl.textContent = "You can add up to 5 custom resolvers.";
    return;
  }

  const spec = parseCustomInput(customUrlInput?.value);
  if (!spec) {
    if (customErrEl) {
      customErrEl.textContent = "Enter an https:// DoH URL, tls:// DoT host (port 853), or public IPv4/IPv6 address (TCP port 53).";
    }
    return;
  }

  customResolvers.push({
    target: spec.target,
    name: String(customNameInput?.value || spec.label).trim(),
    proto: spec.proto,
  });
  saveCustomResolvers();
  renderCustomResolverList();

  if (customUrlInput) customUrlInput.value = "";
  if (customNameInput) customNameInput.value = "";
});

renderCustomResolverList();

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runPropagation(hostInput.value);
});

hostInput?.addEventListener("input", () => {
  if (activeHost && cleanHost(hostInput.value) !== activeHost) {
    stopAutoRefresh();
    output.innerHTML = "";
    activeHost = "";
    lastData = null;
  }
});

expectedInput?.addEventListener("input", () => {
  if (lastData) {
    renderResults(lastData);
    saveCurrentCache();
  }
});

refreshSelect?.addEventListener("change", () => {
  syncAutoRefresh();
});

window.addEventListener("beforeunload", stopAutoRefresh);

// Restore from URL param, active tab domain, or tab cache
const urlDom = cleanHost(getQueryParam("domain"));
const urlType = (getQueryParam("type") || "").toUpperCase();
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlType && [...typeSelect.options].some((o) => o.value === urlType)) {
  typeSelect.value = urlType;
}

if (urlDom && !isIpOrSpecialHost(urlDom)) {
  rememberDomain(urlDom);
}

const savedDom = getSavedDomain();
const currentDom = urlDom || savedDom;
const rawCached = getTabCache("propagation");
const cacheMatchesTab =
  rawCached &&
  (!currentDom ||
    rawCached.target === currentDom ||
    cleanDomain(rawCached.target) === currentDom ||
    rawCached.target.endsWith(`.${currentDom}`));

if (cacheMatchesTab && (!urlType || rawCached.meta?.type === urlType)) {
  hostInput.value = rawCached.target;
  if (rawCached.meta?.type) typeSelect.value = rawCached.meta.type;
  if (rawCached.meta?.expected !== undefined) expectedInput.value = rawCached.meta.expected;
  if (rawCached.meta?.scope) setSelectedScope(rawCached.meta.scope);
  if (typeof rawCached.meta?.cd === "boolean") cdCheckbox.checked = rawCached.meta.cd;
  activeHost = rawCached.target;
  lastData = rawCached.data;
  renderResults(lastData);
} else if (currentDom) {
  hostInput.value = currentDom;
  if (autorun || urlDom) runPropagation(currentDom);
}