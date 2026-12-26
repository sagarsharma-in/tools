import {
  API_BASE,
  rblListingScope,
  cleanDomain,
  esc,
  getQueryParam,
  getSavedDomain,
  getTabCache,
  rememberDomain,
  setQueryParam,
  setTabCache,
} from "../client.js";

const form = document.getElementById("rbl-form");
const targetInput = document.getElementById("rbl-target-input");
const btn = document.getElementById("rbl-btn");
const output = document.getElementById("rbl-output");

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

let activeTarget = "";
let activeMeta = null;
let allChecks = [];
let activeFilter = "ALL";
let scanInProgress = false;
let completedBatches = 0;
let totalBatches = 0;
let scanRunId = 0;
let currentAbort = null;

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function isIpv4(val) {
  return IPV4_RE.test(val) && val.split(".").every((n) => Number(n) <= 255);
}

function isIpv6(val) {
  return val.includes(":") && !val.includes("://");
}

function normalizeTarget(raw) {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) return "";
  if (isIpv6(trimmed)) return trimmed;
  let cleaned = trimmed.includes("@") ? trimmed.split("@").pop() : trimmed;
  cleaned = cleaned.replace(/^(https?:\/\/)?(www\.)?/, "").split("/")[0].split(":")[0];
  return cleaned;
}

function classifyCheck(raw, scopeFallback) {
  const statusStr = String(raw?.status || "").toLowerCase();
  const isListed = raw?.listed === true || statusStr === "listed";
  const isSkipped =
    statusStr === "manual_check" ||
    statusStr === "skipped" ||
    statusStr === "blocked" ||
    statusStr === "requires_key" ||
    statusStr === "unconfigured";
  const isError =
    !isListed &&
    !isSkipped &&
    (raw?.error === true ||
      Boolean(raw?.error) ||
      statusStr === "error" ||
      statusStr === "timeout");

  const state = isListed
    ? "listed"
    : isSkipped
    ? "skipped"
    : isError
    ? "error"
    : statusStr === "clean" ? "clean" : "error";

  const scopeRaw = String(raw?.category || raw?.type || raw?.scope || scopeFallback || "IP").toLowerCase();
  const scope = rblListingScope({...raw,category:scopeRaw});

  const name = raw?.name || raw?.label || raw?.zone || "Unknown RBL";
  const zone = raw?.zone || raw?.host || "";
  const returnCodes = Array.isArray(raw?.returnCodes || raw?.codes)
    ? (raw.returnCodes || raw.codes).join(", ")
    : raw?.returnCode || raw?.code || "";
  const detail =
    raw?.reason ||
    raw?.detail ||
    raw?.txt ||
    returnCodes ||
    (isListed
      ? "Listed in DNSBL"
      : isSkipped
      ? "Skipped (requires API key / query limit)"
      : isError
      ? "DNS lookup failed or timed out"
      : "Not listed");

  const delistUrl = raw?.delistUrl || raw?.delist || raw?.url || raw?.infoUrl || "";
  const latencyMs = typeof raw?.latencyMs === "number" ? raw.latencyMs : null;

  return {
    name,
    zone,
    scope,
    state,
    detail,
    returnCodes,
    delistUrl,
    latencyMs,
  };
}

function sortChecks(list) {
  const rank = { listed: 0, error: 1, skipped: 2, clean: 3 };
  return [...list].sort((a, b) => {
    const rDiff = (rank[a.state] ?? 9) - (rank[b.state] ?? 9);
    if (rDiff !== 0) return rDiff;
    return a.name.localeCompare(b.name);
  });
}

function renderResults() {
  if (!activeMeta) return;

  const meta = activeMeta;
  const sorted = sortChecks(allChecks);
  const listedItems = sorted.filter((c) => c.state === "listed");
  const cleanItems = sorted.filter((c) => c.state === "clean");
  const errorItems = sorted.filter((c) => c.state === "error" || c.state === "skipped");
  const ipItems = sorted.filter((c) => c.scope !== "Domain");
  const domainItems = sorted.filter((c) => c.scope === "Domain");

  const listedCount = listedItems.length;
  const checkedCount = sorted.length;
  const conclusiveCount = cleanItems.length + listedCount;
  const domainListed = listedItems.filter(c=>c.scope === "Domain").length;
  const ipListed = listedItems.filter(c=>c.scope === "IP").length;
  const directCount = domainListed + ipListed;
  const broadCount = listedCount - directCount;
  const plannedTotal = Number(meta.totalLists || checkedCount || 0);
  const incomplete = errorItems.length > 0 || checkedCount < plannedTotal;
  const pct =
    totalBatches > 0
      ? Math.min(100, Math.round((completedBatches / totalBatches) * 100))
      : 100;

  let statusTone = "status-card--ok";
  let statusValCls = "status-card__value--ok";
  let statusTitle = "Clean";
  let statusText = `0 listings found across ${checkedCount} checked blocklists.`;

  if (listedCount > 0) {
    statusTone = directCount ? "status-card--bad" : "status-card--warn";
    statusValCls = directCount ? "status-card__value--bad" : "status-card__value--warn";
    statusTitle = directCount ? `Listed on ${listedCount}` : `${broadCount} network / ASN listing${broadCount===1?"":"s"}`;
    statusText = `Found on ${listedCount} of ${conclusiveCount} conclusive checks${
      scanInProgress ? " so far" : ""
    }. ${directCount} direct; ${broadCount} network / ASN. Review the list policy before requesting delisting.`;
  } else if (scanInProgress) {
    statusTone = "status-card--accent";
    statusValCls = "status-card__value--accent";
    statusTitle = `Scanning (${pct}%)`;
    statusText = `Checked ${checkedCount} of ${plannedTotal} blocklists so far...`;
  } else if (checkedCount === 0) {
    statusTone = "status-card--warn";
    statusValCls = "status-card__value--warn";
    statusTitle = "No lists scanned";
    statusText = "No IP or domain blocklists could be queried for this target.";
  } else if (incomplete) {
    statusTone = "status-card--warn";
    statusValCls = "status-card__value--warn";
    statusTitle = "Incomplete scan";
    statusText = `No listings found on ${cleanItems.length} successful checks; other checks were unavailable.`;
  }

  const ptrTone = meta.ptrHost
    ? "status-card--ok"
    : meta.scannedIp
    ? "status-card--warn"
    : "status-card--accent";
  const ptrValCls = meta.ptrHost
    ? "status-card__value--ok"
    : meta.scannedIp
    ? "status-card__value--warn"
    : "";

  const resolvedIps = Array.isArray(meta.resolvedIps) ? meta.resolvedIps : [];
  const ipSwitcherHtml =
    resolvedIps.length > 1
      ? `
        <div class="tool-panel" style="padding:0.85rem 1rem;">
          <div class="status-card__label" style="margin-bottom:0.45rem;">
            Resolved IP addresses for ${esc(meta.input)} (click to scan a different IP)
          </div>
          <p class="tool-hint">Only the selected IP is scanned alongside domain lists. Incoming MX addresses may differ from outgoing sending IPs; use a message header or bounce to identify the sender IP.</p>
          <div class="filter-bar" style="margin:0;">
            ${resolvedIps
              .map((entry) => {
                const isActive = entry.ip === meta.scannedIp;
                return `<button
                  type="button"
                  class="filter-pill${isActive ? " is-active" : ""}"
                  data-switch-ip="${esc(entry.ip)}"
                  ${scanInProgress ? "disabled" : ""}
                >${esc(entry.ip)} · ${esc(entry.role)}</button>`;
              })
              .join("")}
          </div>
        </div>
      `
      : "";

  const progressBannerHtml = scanInProgress
    ? `
      <div class="alert-box">
        Scanning batch ${Math.min(completedBatches + 1, totalBatches)} of ${totalBatches}
        (${checkedCount} / ${plannedTotal} blocklists checked)...
        <div style="margin-top:0.5rem; height:6px; border-radius:999px; background:var(--line); overflow:hidden;">
          <div style="height:100%; width:${pct}%; background:var(--accent-fill); transition:width 0.2s ease;"></div>
        </div>
      </div>
    `
    : "";

  const listedBannerHtml =
    !scanInProgress && listedCount > 0
      ? `
        <div class="alert-box ${directCount ? "alert-box--bad" : "alert-box--warn"}">
          <strong>Review listing scope:</strong>
          ${domainListed ? `<div>Domain <code>${esc(meta.input)}</code>: ${domainListed} listing${domainListed===1?'':'s'}.</div>` : ''}
          ${ipListed ? `<div>IP <code>${esc(meta.scannedIp || meta.input)}</code>: ${ipListed} direct listing${ipListed===1?'':'s'}.</div>` : ''}
          ${broadCount ? `<div>Network / ASN associated with <code>${esc(meta.scannedIp || meta.input)}</code>: ${broadCount} listing${broadCount===1?'':'s'}. This does not establish that the individual IP sent spam.</div>` : ''}
          ${domainListed && !ipListed ? 'A domain listing does not mean the selected IP is listed.' : ''}
        </div>
      `
      : "";

  const filterDefs = [
    { key: "ALL", label: `All (${checkedCount})` },
    { key: "LISTED", label: `Listed (${listedCount})` },
    { key: "CLEAN", label: `Clean (${cleanItems.length})` },
  ];
  if (errorItems.length > 0) {
    filterDefs.push({ key: "ERROR", label: `Errors / Skipped (${errorItems.length})` });
  }
  if (ipItems.length > 0 && domainItems.length > 0) {
    filterDefs.push({ key: "IP", label: `IP Lists (${ipItems.length})` });
    filterDefs.push({ key: "DOMAIN", label: `Domain Lists (${domainItems.length})` });
  }

  if (!filterDefs.some((f) => f.key === activeFilter)) {
    activeFilter = "ALL";
  }

  const visibleItems = sorted.filter((c) => {
    if (activeFilter === "LISTED") return c.state === "listed";
    if (activeFilter === "CLEAN") return c.state === "clean";
    if (activeFilter === "ERROR") return c.state === "error" || c.state === "skipped";
    if (activeFilter === "IP") return c.scope === "IP";
    if (activeFilter === "DOMAIN") return c.scope === "Domain";
    return true;
  });

  const rowsHtml =
    visibleItems.length > 0
      ? visibleItems
          .map((c) => {
            const badgeHtml =
              c.state === "listed"
                ? '<span class="badge badge--bad">Listed</span>'
                : c.state === "skipped"
                ? '<span class="badge badge--muted">Skipped</span>'
                : c.state === "error"
                ? '<span class="badge badge--warn">Error / Timeout</span>'
                : '<span class="badge badge--ok">Clean</span>';

            const scopeBadge =
              c.scope === "Domain"
                ? '<span class="badge badge--info">Domain</span>'
                : `<span class="badge badge--muted">${esc(c.scope)}</span>`;

            const actionHtml =
              c.delistUrl && c.state === "listed"
                ? `<a class="act-btn act-btn--primary" href="${safeHref(c.delistUrl)}" target="_blank" rel="noopener noreferrer">${c.scope === "ASN" || c.scope === "Network" ? "List details" : "Delist"}</a>`
                : c.delistUrl
                ? `<a class="act-btn" href="${safeHref(c.delistUrl)}" target="_blank" rel="noopener noreferrer">Info</a>`
                : "—";

            return `
              <tr>
                <td>
                  <strong>${esc(c.name)}</strong>
                  ${c.zone ? `<div class="prop-row__meta">${esc(c.zone)}</div>` : ""}
                </td>
                <td>${scopeBadge}</td>
                <td>${badgeHtml}</td>
                <td>
                  <div class="mono-line">${esc(c.detail)}</div>
                  ${c.latencyMs !== null ? `<div class="prop-row__meta">${c.latencyMs}ms</div>` : ""}
                </td>
                <td>${actionHtml}</td>
              </tr>
            `;
          })
          .join("")
      : `<tr><td colspan="5"><span style="color:var(--muted);">${
          scanInProgress ? "Waiting for first batch results..." : "No blocklists match this filter."
        }</span></td></tr>`;

  const quickLinks = [];
  if (meta.inputType === "Domain Name") {
    const encDom = encodeURIComponent(meta.input);
    quickLinks.push(`<a class="act-btn" href="/tools/domain?domain=${encDom}">Domain lookup</a>`);
    quickLinks.push(`<a class="act-btn" href="/tools/spf?domain=${encDom}">Check SPF</a>`);
    quickLinks.push(`<a class="act-btn" href="/tools/ports?domain=${encDom}">Test TLS ports</a>`);
  }

  const resolvedRowsHtml =
    resolvedIps.length > 0
      ? resolvedIps
          .map(
            (r) =>
              `<div class="mono-line"><strong>${esc(r.ip)}</strong> — ${esc(r.role)}${
                r.ip === meta.scannedIp ? ' <span class="badge badge--info">Scanned</span>' : ""
              }</div>`
          )
          .join("")
      : '<span class="empty-msg">No IP addresses resolved</span>';

  output.innerHTML = `
    <h2 class="res-title">
      Blacklist report for ${esc(meta.input)}
      ${
        scanInProgress
          ? `<span class="badge badge--info">Scanning ${checkedCount}/${plannedTotal}</span>`
          : listedCount > 0
          ? `<span class="badge ${directCount ? "badge--bad" : "badge--warn"}">${listedCount} listed</span>`
          : incomplete
          ? '<span class="badge badge--warn">Incomplete scan</span>'
          : checkedCount > 0
          ? `<span class="badge badge--ok">Clean (${checkedCount} lists)</span>`
          : '<span class="badge badge--warn">0 lists scanned</span>'
      }
    </h2>

    ${progressBannerHtml}
    ${listedBannerHtml}
    ${meta.inputType === 'Domain Name' ? `<div class="alert-box"><strong>Scan coverage:</strong> ${meta.scannedIp ? `Selected IP <code>${esc(meta.scannedIp)}</code> plus domain <code>${esc(meta.input)}</code>.` : `Domain <code>${esc(meta.input)}</code> only.`} Other resolved IPs are not scanned automatically. ${meta.mxCoverage ? `MX host resolution attempted for ${esc(meta.mxCoverage.attempted)} of ${esc(meta.mxCoverage.total)} hostnames${meta.mxCoverage.dnsAvailable?'':'; MX DNS lookup unavailable'}.${meta.mxCoverage.omitted?.length ? ` Not resolved in this scan: ${esc(meta.mxCoverage.omitted.join(', '))}.` : ''}` : ''}</div>` : ''}

    <div class="cards-grid">
      <div class="status-card ${statusTone}">
        <div>
          <div class="status-card__label">Blacklist status</div>
          <div class="status-card__value ${statusValCls}">${esc(statusTitle)}</div>
          <p class="status-card__text">${esc(statusText)}</p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Scanned IP &amp; network</div>
          <div class="status-card__value">${esc(meta.scannedIp || "No IP")}</div>
          <div class="callout-code">${esc(meta.ipOrg || "Unknown Network")}</div>
          <p class="status-card__text">Input type: ${esc(meta.inputType || "Unknown")}</p>
        </div>
      </div>

      <div class="status-card ${ptrTone}">
        <div>
          <div class="status-card__label">Reverse DNS (PTR)</div>
          <div class="status-card__value ${ptrValCls}">
            ${meta.ptrHost ? "PTR record found" : meta.scannedIp ? "No PTR record" : "N/A"}
          </div>
          <p class="status-card__text">
            ${
              meta.ptrHost
                ? `<code>${esc(meta.ptrHost)}</code>`
                : meta.scannedIp
                ? "Mail servers without reverse DNS (PTR) are commonly rejected or flagged as spam."
                : "PTR lookup requires a resolved IP address."
            }
          </p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Scan coverage</div>
          <div class="status-card__value">${conclusiveCount} / ${plannedTotal} conclusive</div>
          <p class="status-card__text">
            ${checkedCount} attempted · ${errorItems.length} inconclusive · ${ipItems.length} IP/network/ASN lists · ${domainItems.length} domain lists ·
            Spamhaus DQS: <strong>${meta.spamhausDqsActive ? "Active" : "Standard"}</strong>
          </p>
        </div>
        ${quickLinks.length > 0 ? `<div class="act-row">${quickLinks.join("")}</div>` : ""}
      </div>
    </div>

    ${ipSwitcherHtml}

    <div class="filter-bar" id="rbl-filter-bar">
      ${filterDefs
        .map(
          (f) =>
            `<button type="button" class="filter-pill${activeFilter === f.key ? " is-active" : ""}" data-filter="${esc(f.key)}">${esc(f.label)}</button>`
        )
        .join("")}
    </div>

    <div class="table-scroll">
      <table class="tool-table rbl-results-table">
        <thead>
          <tr>
            <th>Blocklist</th>
            <th>Scope</th>
            <th>Status</th>
            <th>Details / Response</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>Target resolution &amp; scan metadata</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Input target<small>${esc(meta.inputType || "")}</small></th>
              <td><strong>${esc(meta.input)}</strong></td>
            </tr>
            <tr>
              <th>Resolved IP list<small>${resolvedIps.length} address(es) found</small></th>
              <td>${resolvedRowsHtml}</td>
            </tr>
            <tr>
              <th>Reverse DNS (PTR)<small>Checked for ${esc(meta.scannedIp || "N/A")}</small></th>
              <td>${meta.ptrHost ? `<div class="mono-line">${esc(meta.ptrHost)}</div>` : '<span class="empty-msg">No PTR record found</span>'}</td>
            </tr>
            <tr>
              <th>ASN / Network owner<small>RDAP / IP attribution</small></th>
              <td><div class="mono-line">${esc(meta.ipOrg || "Unknown")}</div></td>
            </tr>
            <tr>
              <th>Batch plan<small>Max 22 zones per Worker call</small></th>
              <td><div class="mono-line">IP batches: ${esc(meta.ipBatches)} · Domain batches: ${esc(meta.domainBatches)} · Spamhaus DQS: ${meta.spamhausDqsActive ? "Enabled" : "Not configured"}</div></td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  `;

  output.querySelectorAll("#rbl-filter-bar .filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      activeFilter = pill.getAttribute("data-filter") || "ALL";
      renderResults();
    });
  });

  output.querySelectorAll("[data-switch-ip]").forEach((ipBtn) => {
    ipBtn.addEventListener("click", () => {
      const nextIp = ipBtn.getAttribute("data-switch-ip");
      if (nextIp && nextIp !== meta.scannedIp) {
        runBlacklistScan(meta.input, nextIp);
      }
    });
  });
}

function cancelActiveScan() {
  scanRunId += 1;
  if (currentAbort) {
    currentAbort.abort();
    currentAbort = null;
  }
  scanInProgress = false;
}

async function runBlacklistScan(rawTarget, forcedIp = "") {
  const cleaned = normalizeTarget(rawTarget);
  if (!cleaned) return;

  cancelActiveScan();
  const thisRun = scanRunId;
  currentAbort = new AbortController();
  const { signal } = currentAbort;

  targetInput.value = cleaned;
  const targetIsIp = isIpv4(cleaned) || isIpv6(cleaned);
  if (!targetIsIp) {
    rememberDomain(cleaned);
  }

  activeTarget = cleaned;
  activeMeta = null;
  allChecks = [];
  activeFilter = "ALL";
  completedBatches = 0;
  totalBatches = 0;
  scanInProgress = true;

  btn.disabled = true;
  btn.textContent = "Resolving...";
  output.innerHTML =
    '<div class="alert-box">Resolving MX/A records, PTR, and network metadata...</div>';

  const loader = window.SiteLoader;
  loader?.show("Resolving mail servers and network details...");
  try {
    const metaParams = new URLSearchParams({ target: cleaned, phase: "meta" });
    if (forcedIp) metaParams.set("ip", forcedIp);

    const metaRes = await fetch(`${API_BASE}/api/blacklist?${metaParams.toString()}`, { signal });
    const meta = await metaRes.json();

    if (thisRun !== scanRunId) return;

    if (meta.error) {
      scanInProgress = false;
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(meta.error)}</div>`;
      return;
    }

    activeMeta = meta;
    const ipBatches = Number(meta.ipBatches || 0);
    const domainBatches = Number(meta.domainBatches || 0);
    totalBatches = ipBatches + domainBatches;

    const batchQueue = [];
    for (let i = 0; i < ipBatches; i++) {
      batchQueue.push({ phase: "ip_batch", batch: i, scope: "IP" });
    }
    for (let i = 0; i < domainBatches; i++) {
      batchQueue.push({ phase: "domain_batch", batch: i, scope: "Domain" });
    }

    if (batchQueue.length === 0) {
      scanInProgress = false;
      renderResults();
      setTabCache("blacklist", cleaned, { meta: activeMeta, checks: allChecks }, {
        scannedIp: meta.scannedIp || "",
        savedDomainAtScan: getSavedDomain(),
      });
      return;
    }

    btn.textContent = `Scanning (0/${totalBatches})...`;
    renderResults();

    for (const job of batchQueue) {
      if (thisRun !== scanRunId) return;
      loader?.update(`Checking blocklists (${completedBatches + 1} of ${totalBatches})...`);

      const params = new URLSearchParams({
        target: cleaned,
        phase: job.phase,
        batch: String(job.batch),
      });
      if (meta.scannedIp && job.phase === "ip_batch") {
        params.set("ip", meta.scannedIp);
      }

      try {
        const res = await fetch(`${API_BASE}/api/blacklist?${params.toString()}`, { signal });
        const data = await res.json();
        if (thisRun !== scanRunId) return;

        if (Array.isArray(data.checks)) {
          const normalized = data.checks.map((c) => classifyCheck(c, job.scope));
          allChecks.push(...normalized);
        }
      } catch (err) {
        if (err?.name === "AbortError" || thisRun !== scanRunId) return;
      }

      completedBatches += 1;
      btn.textContent = `Scanning (${completedBatches}/${totalBatches})...`;
      renderResults();
    }

    if (thisRun !== scanRunId) return;

    scanInProgress = false;
    renderResults();

    setTabCache(
      "blacklist",
      cleaned,
      { meta: activeMeta, checks: allChecks },
      {
        scannedIp: meta.scannedIp || "",
        savedDomainAtScan: getSavedDomain(),
      }
    );
  } catch (err) {
    if (err?.name === "AbortError" || thisRun !== scanRunId) return;
    scanInProgress = false;
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the blacklist API. Make sure the tools worker is running.</div>';
  } finally {
    loader?.hide();
    if (thisRun === scanRunId) {
      btn.disabled = false;
      btn.textContent = "Scan blacklists";
      currentAbort = null;
    }
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runBlacklistScan(targetInput.value);
});

targetInput?.addEventListener("input", () => {
  if (activeTarget && normalizeTarget(targetInput.value) !== activeTarget) {
    cancelActiveScan();
    output.innerHTML = "";
    activeTarget = "";
    activeMeta = null;
    allChecks = [];
    btn.disabled = false;
    btn.textContent = "Scan blacklists";
  }
});

window.addEventListener("beforeunload", cancelActiveScan);

// Restore from URL param, active tab domain, or tab cache
const urlTarget = normalizeTarget(getQueryParam("target") || getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlTarget && !isIpv4(urlTarget) && !isIpv6(urlTarget)) {
  rememberDomain(urlTarget);
}

const savedDom = getSavedDomain();
const currentTarget = urlTarget || savedDom;
const rawCached = getTabCache("blacklist");
const cacheMatchesTab =
  rawCached?.data?.meta &&
  (urlTarget
    ? rawCached.target === urlTarget
    : !savedDom ||
      rawCached.target === savedDom ||
      cleanDomain(rawCached.target) === savedDom ||
      rawCached.meta?.savedDomainAtScan === savedDom);

if (cacheMatchesTab) {
  targetInput.value = rawCached.target;
  activeTarget = rawCached.target;
  activeMeta = rawCached.data.meta;
  allChecks = Array.isArray(rawCached.data.checks) ? rawCached.data.checks : [];
  completedBatches =
    Number(activeMeta.ipBatches || 0) + Number(activeMeta.domainBatches || 0);
  totalBatches = completedBatches;
  scanInProgress = false;
  renderResults();
} else if (currentTarget) {
  targetInput.value = currentTarget;
  if (autorun || urlTarget) runBlacklistScan(currentTarget);
}
