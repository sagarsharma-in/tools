import {
  API_BASE,
  cleanDomain,
  esc,
  formatList,
  getQueryParam,
  getSavedDomain,
  getTabCache,
  rememberDomain,
  setQueryParam,
  setTabCache,
} from "../client.js";

const form = document.getElementById("ports-form");
const hostInput = document.getElementById("ports-host-input");
const btn = document.getElementById("ports-btn");
const output = document.getElementById("ports-output");

let activeHost = "";
let lastData = null;

function cleanHost(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split("?")[0];
}

function parseMtaStsMode(policyText) {
  if (!policyText) return null;
  const m = String(policyText).match(/^\s*mode\s*:\s*([a-z]+)/im);
  return m ? m[1].toLowerCase() : "unknown";
}

function renderResults(data) {
  if (!data) return;

  const ports = Array.isArray(data.portResults) ? data.portResults : [];
  const ts = data.transportSecurity || {};
  const mtaStsRec = Array.isArray(ts.mtaStsRecord) ? ts.mtaStsRecord : [];
  const mtaStsPolicy = ts.mtaStsPolicy || null;
  const tlsRptRec = Array.isArray(ts.tlsRptRecord) ? ts.tlsRptRecord : [];
  const daneRec = Array.isArray(ts.daneTlsaRecord) ? ts.daneTlsaRecord : [];
  const mxList = Array.isArray(data.mxList) ? data.mxList : [];

  const openPorts = ports.filter((p) => p.open);
  const openCount = openPorts.length;
  const totalPorts = ports.length || 4;
  const hasSeparateMx =
    data.primaryMxHost &&
    data.inputHost &&
    data.primaryMxHost.toLowerCase() !== data.inputHost.toLowerCase();

  const portTone =
    openCount > 0 ? "status-card--ok" : hasSeparateMx ? "status-card--warn" : "status-card--bad";
  const portValCls =
    openCount > 0
      ? "status-card__value--ok"
      : hasSeparateMx
      ? "status-card__value--warn"
      : "status-card__value--bad";

  // MTA-STS evaluation
  const hasMtaStsDns = mtaStsRec.length > 0;
  const stsMode = parseMtaStsMode(mtaStsPolicy);
  let stsTitle = "Not configured";
  let stsTone = "status-card--warn";
  let stsValCls = "status-card__value--warn";
  let stsText = "No _mta-sts TXT record or HTTPS policy file was found.";

  if (hasMtaStsDns && mtaStsPolicy) {
    if (stsMode === "enforce") {
      stsTitle = "Enforced";
      stsTone = "status-card--ok";
      stsValCls = "status-card__value--ok";
      stsText = "Valid _mta-sts DNS record and live HTTPS policy set to mode: enforce.";
    } else if (stsMode === "testing") {
      stsTitle = "Testing mode";
      stsTone = "status-card--accent";
      stsValCls = "status-card__value--accent";
      stsText = "MTA-STS policy is live with mode: testing. Switch to enforce once reports look clean.";
    } else {
      stsTitle = stsMode === "none" ? "Disabled (none)" : "Policy found";
      stsTone = "status-card--warn";
      stsValCls = "status-card__value--warn";
      stsText = "Both DNS record and policy file exist, but enforcement is not active.";
    }
  } else if (hasMtaStsDns && !mtaStsPolicy) {
    stsTitle = "Policy file missing";
    stsTone = "status-card--bad";
    stsValCls = "status-card__value--bad";
    stsText = `_mta-sts TXT record exists, but https://mta-sts.${data.inputHost}/.well-known/mta-sts.txt did not respond.`;
  } else if (!hasMtaStsDns && mtaStsPolicy) {
    stsTitle = "DNS TXT missing";
    stsTone = "status-card--warn";
    stsValCls = "status-card__value--warn";
    stsText = "Policy file is reachable over HTTPS, but no _mta-sts TXT record was found.";
  }

  // TLS-RPT evaluation
  const hasTlsRpt = tlsRptRec.length > 0;
  const hasDane = daneRec.length > 0;

  const portRowsHtml = ports
    .map((p) => {
      const badge = p.open
        ? `<span class="badge badge--ok">Open · ${esc(p.latencyMs)}ms</span>`
        : `<span class="badge badge--bad">Not reached</span>`;
      return `
        <tr>
          <td><strong>${esc(p.port)}</strong></td>
          <td>${esc(p.protocol)}</td>
          <td><span class="badge badge--muted">${esc(p.tlsMode)}</span></td>
          <td>${badge}</td>
          <td><div class="mono-line">${esc(p.banner)}</div></td>
        </tr>
      `;
    })
    .join("");

  const mxHintHtml =
    openCount === 0 && hasSeparateMx
      ? `<div class="alert-box alert-box--warn">
          No client mail ports responded on <code>${esc(data.inputHost)}</code> (normal when the root domain points to a web server). Incoming server-to-server mail for this domain routes through <code>${esc(data.primaryMxHost)}</code>.
          <div class="act-row" style="margin-top:0.6rem;">
            <button type="button" class="act-btn act-btn--primary" id="ports-probe-mx-btn">Test client ports on MX (may not be supported) &rarr;</button>
          </div>
        </div>`
      : "";

  output.innerHTML = `
    <h2 class="res-title">
      Port &amp; TLS report for ${esc(data.inputHost)}
      ${openCount > 0 ? `<span class="badge badge--ok">${openCount}/${totalPorts} ports open</span>` : '<span class="badge badge--warn">0 ports open</span>'}
    </h2>

    ${mxHintHtml}
    <p class="tool-hint">Tests run from Cloudflare, not your device. An unreachable port may reflect network restrictions, not a closed server. Port 587 tests TCP only; STARTTLS and server-to-server SMTP port 25 are not verified.</p>

    <div class="cards-grid">
      <div class="status-card ${portTone}">
        <div>
          <div class="status-card__label">Client mail ports</div>
          <div class="status-card__value ${portValCls}">${openCount} of ${totalPorts} open</div>
          <p class="status-card__text">
            ${
              openCount > 0
                ? `Responding on: <strong>${openPorts.map((p) => esc(p.port)).join(", ")}</strong>`
                : "Ports 993, 465, 587, and 995 did not respond on this hostname."
            }
          </p>
        </div>
        ${
          hasSeparateMx
            ? `<div class="act-row"><button type="button" class="act-btn" id="ports-card-mx-btn">Test client ports on MX</button></div>`
            : ""
        }
      </div>

      <div class="status-card ${stsTone}">
        <div>
          <div class="status-card__label">MTA-STS</div>
          <div class="status-card__value ${stsValCls}">${esc(stsTitle)}</div>
          <p class="status-card__text">${esc(stsText)}</p>
        </div>
      </div>

      <div class="status-card ${hasTlsRpt ? "status-card--ok" : "status-card--warn"}">
        <div>
          <div class="status-card__label">TLS-RPT (_smtp._tls)</div>
          <div class="status-card__value ${hasTlsRpt ? "status-card__value--ok" : "status-card__value--warn"}">
            ${hasTlsRpt ? "Configured" : "Not configured"}
          </div>
          <p class="status-card__text">
            ${
              hasTlsRpt
                ? "Receiving servers can send daily TLS failure reports for this domain."
                : "Optional: publish a _smtp._tls TXT record to receive SMTP TLS failure reports."
            }
          </p>
        </div>
      </div>

      <div class="status-card ${hasDane ? "status-card--ok" : "status-card--accent"}">
        <div>
          <div class="status-card__label">DANE (TLSA)</div>
          <div class="status-card__value ${hasDane ? "status-card__value--ok" : ""}">
            ${hasDane ? `${daneRec.length} TLSA record(s)` : "Not published"}
          </div>
          <p class="status-card__text">
            ${
              hasDane
                ? `Published at _25._tcp.${esc(data.primaryMxHost)}.`
                : `No TLSA record found at _25._tcp.${esc(data.primaryMxHost)}.`
            }
          </p>
        </div>
      </div>
    </div>

    <h3 class="res-title" style="font-size:1.1rem;">Live TCP / TLS port handshakes</h3>
    <div class="table-scroll">
      <table class="tool-table">
        <thead>
          <tr>
            <th>Port</th>
            <th>Protocol</th>
            <th>TLS mode</th>
            <th>Status</th>
            <th>Server banner / response</th>
          </tr>
        </thead>
        <tbody>${portRowsHtml}</tbody>
      </table>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>Transport security DNS records &amp; MTA-STS policy</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Tested hostname<small>Direct socket probe target</small></th>
              <td><strong>${esc(data.inputHost)}</strong></td>
            </tr>
            <tr>
              <th>Primary MX host<small>Used for DANE TLSA check</small></th>
              <td>
                <div class="mono-line">${esc(data.primaryMxHost)}</div>
                ${mxList.length > 1 ? `<div style="margin-top:0.35rem;">${formatList(mxList)}</div>` : ""}
              </td>
            </tr>
            <tr>
              <th>MTA-STS DNS (_mta-sts)<small>Policy ID TXT record</small></th>
              <td>${formatList(mtaStsRec, "No _mta-sts TXT record found")}</td>
            </tr>
            <tr>
              <th>MTA-STS policy file<small>/.well-known/mta-sts.txt</small></th>
              <td>
                ${
                  mtaStsPolicy
                    ? `<pre class="mono-line" style="margin:0; white-space:pre-wrap;">${esc(mtaStsPolicy)}</pre>`
                    : `<span class="empty-msg">Could not fetch https://mta-sts.${esc(data.inputHost)}/.well-known/mta-sts.txt</span>`
                }
              </td>
            </tr>
            <tr>
              <th>TLS-RPT (_smtp._tls)<small>SMTP TLS reporting</small></th>
              <td>${formatList(tlsRptRec, "No _smtp._tls TXT record found")}</td>
            </tr>
            <tr>
              <th>DANE TLSA<small>_25._tcp.${esc(data.primaryMxHost)}</small></th>
              <td>${formatList(daneRec, "No TLSA record published")}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  `;

  const wireMxProbe = (el) => {
    el?.addEventListener("click", () => {
      if (data.primaryMxHost) {
        runPortTest(data.primaryMxHost, { preserveTabDomain: true });
      }
    });
  };
  wireMxProbe(output.querySelector("#ports-probe-mx-btn"));
  wireMxProbe(output.querySelector("#ports-card-mx-btn"));
}

async function runPortTest(rawHost, { preserveTabDomain = false } = {}) {
  const host = cleanHost(rawHost);
  if (!host) return;

  hostInput.value = host;
  if (!preserveTabDomain) {
    rememberDomain(host);
  }

  btn.disabled = true;
  btn.textContent = "Testing ports...";
  output.innerHTML = "";

  try {
    const res = await fetch(`${API_BASE}/api/port-test?host=${encodeURIComponent(host)}`);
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

    setTabCache("ports", host, data, {
      rootDomain: getSavedDomain() || cleanDomain(host),
    });
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the port test API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Test ports & TLS";
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runPortTest(hostInput.value);
});

hostInput?.addEventListener("input", () => {
  if (activeHost && cleanHost(hostInput.value) !== activeHost) {
    output.innerHTML = "";
    activeHost = "";
    lastData = null;
  }
});

// Restore from URL param, active tab domain, or tab cache
const urlHost = cleanHost(getQueryParam("host") || getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlHost) rememberDomain(urlHost);
const currentDom = urlHost || getSavedDomain();
const rawCached = getTabCache("ports");
const cacheMatchesTab =
  rawCached &&
  rawCached.data &&
  (!currentDom ||
    rawCached.target === currentDom ||
    rawCached.meta?.rootDomain === currentDom);

if (cacheMatchesTab) {
  hostInput.value = rawCached.target;
  activeHost = rawCached.target;
  lastData = rawCached.data;
  renderResults(lastData);
} else if (currentDom) {
  hostInput.value = currentDom;
  if (autorun || urlHost) runPortTest(currentDom);
}