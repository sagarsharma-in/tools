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

const form = document.getElementById("bimi-form");
const domainInput = document.getElementById("bimi-domain-input");
const selectorInput = document.getElementById("bimi-selector-input");
const btn = document.getElementById("bimi-btn");
const output = document.getElementById("bimi-output");

let activeDomain = "";
let lastData = null;

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (!num) return "0 B";
  if (num < 1024) return `${num} B`;
  return `${(num / 1024).toFixed(1)} KB`;
}

function renderResults(data) {
  if (!data) return;

  const svg = data.svgCheck || { reachable: false, isSvgTinyPs: false, sizeBytes: 0, issues: [] };
  const svgIssues = Array.isArray(svg.issues) ? svg.issues : [];
  const hasLogo = Boolean(data.logoUrl);
  const hasVmc = Boolean(data.vmcUrl);
  const svgValid = Boolean(svg.reachable && svg.isSvgTinyPs && svgIssues.length === 0);

  const bimiReady = Boolean(data.bimiDnsAvailable !== false && data.dmarcDnsAvailable !== false && data.bimiFound && data.dmarcBimiCompliant && svgValid);

  // Build actionable checklist of missing pieces / issues
  const fixes = [];
  if (data.dmarcDnsAvailable === false) {
    fixes.push("DMARC lookup was inconclusive. Retry before changing DNS.");
  } else if (!data.dmarcRaw) {
    fixes.push(
      `Publish a DMARC TXT record at _dmarc.${data.domain} with p=quarantine (pct=100) or p=reject. BIMI will not display without DMARC enforcement.`
    );
  } else if (!data.dmarcBimiCompliant) {
    fixes.push(
      `Strengthen your DMARC policy (currently p=${data.dmarcPolicy}, pct=${data.dmarcPct}). BIMI requires p=reject or p=quarantine, both with pct=100.`
    );
  }

  if (data.bimiDnsAvailable === false) {
    fixes.push("BIMI lookup was inconclusive. Retry before publishing a record.");
  } else if (!data.bimiFound) {
    fixes.push(
      `Publish a BIMI TXT record at ${data.bimiFqdn}, for example: v=BIMI1; l=https://${data.domain}/logo.svg; a=https://${data.domain}/vmc.pem;`
    );
  } else if (!hasLogo) {
    fixes.push("Add an HTTPS SVG Tiny-PS logo URL to the l= tag in your BIMI TXT record.");
  }

  for (const issue of svgIssues) {
    fixes.push(issue);
  }

  if (data.bimiFound && !hasVmc) {
    fixes.push(
      "No VMC/CMC certificate URL (a= tag) is published. Yahoo and Fastmail may still show your logo, but Gmail and Apple Mail require a Verified or Common Mark Certificate."
    );
  } else if (hasVmc && !data.vmcReachable) {
    fixes.push(`The published VMC/CMC URL (${data.vmcUrl}) did not return an HTTP 200 response.`);
  }

  // Card tones & labels
  const bimiTone = data.bimiFound ? "status-card--ok" : "status-card--warn";
  const bimiValCls = data.bimiFound ? "status-card__value--ok" : "status-card__value--warn";

  const dmarcTone = data.dmarcBimiCompliant
    ? "status-card--ok"
    : data.dmarcRaw
    ? "status-card--warn"
    : "status-card--bad";
  const dmarcValCls = data.dmarcBimiCompliant
    ? "status-card__value--ok"
    : data.dmarcRaw
    ? "status-card__value--warn"
    : "status-card__value--bad";

  const svgTone = !hasLogo
    ? "status-card--bad"
    : svgValid
    ? "status-card--ok"
    : svg.reachable
    ? "status-card--warn"
    : "status-card--bad";
  const svgValCls = !hasLogo
    ? "status-card__value--bad"
    : svgValid
    ? "status-card__value--ok"
    : svg.reachable
    ? "status-card__value--warn"
    : "status-card__value--bad";

  const vmcTone = !hasVmc
    ? "status-card--warn"
    : data.vmcReachable
    ? "status-card--warn"
    : "status-card--bad";
  const vmcValCls = !hasVmc
    ? "status-card__value--warn"
    : data.vmcReachable
    ? "status-card__value--warn"
    : "status-card__value--bad";

  const encDom = encodeURIComponent(data.domain);

  const logoPreviewHtml =
    hasLogo && svg.reachable && /^https:\/\//i.test(data.logoUrl)
      ? `
        <div class="tool-panel" style="display:flex; flex-wrap:wrap; align-items:center; gap:1.25rem;">
          <div style="display:flex; align-items:center; gap:0.875rem;">
            <img
              data-bimi-src="${safeHref(data.logoUrl)}" referrerpolicy="no-referrer" hidden
              alt="Published BIMI brand logo for ${esc(data.domain)}"
              width="64"
              height="64"
              style="width:64px; height:64px; border-radius:50%; object-fit:contain; background:#fff; border:1px solid var(--line); padding:4px;"
            />
            <img
              data-bimi-src="${safeHref(data.logoUrl)}" referrerpolicy="no-referrer" hidden
              alt=""
              width="48"
              height="48"
              style="width:48px; height:48px; border-radius:10px; object-fit:contain; background:#fff; border:1px solid var(--line); padding:4px;"
            />
          </div>
          <div style="min-width:0; flex:1 1 16rem;">
            <div class="status-card__label" style="margin-bottom:0.2rem;">Inbox avatar preview</div>
            <div style="font-weight:600;">${esc(data.domain)}</div>
            <div class="prop-row__meta">
              Shown in circular (Gmail / Apple Mail) and rounded-square containers · ${esc(formatBytes(svg.sizeBytes))}
              ${svg.isSvgTinyPs ? ' · <span style="color:var(--ok); font-weight:600;">Tiny-PS profile detected</span>' : ' · <span style="color:var(--warn); font-weight:600;">Missing tiny-ps profile</span>'}
            </div>
          </div>
          <div class="act-row" style="margin-top:0;">
            <button type="button" class="act-btn" data-bimi-preview>Load external logo preview</button>
            <span class="prop-row__meta">The image host can see your IP address.</span>
            <a class="act-btn" href="${safeHref(data.logoUrl)}" target="_blank" rel="noopener noreferrer">Open SVG &rarr;</a>
          </div>
        </div>
      `
      : "";

  const fixesHtml =
    fixes.length > 0
      ? `
        <div class="tool-panel">
          <h3 class="res-title" style="margin-top:0; font-size:1.1rem;">What needs attention (${fixes.length})</h3>
          <ol class="step-list">
            ${fixes.map((f) => `<li>${esc(f)}</li>`).join("")}
          </ol>
        </div>
      `
      : '<div class="alert-box alert-box--ok">Basic DNS and logo checks passed. Certificate trust, validity, logo binding and mailbox display are not verified.</div>';

  output.innerHTML = `
    <h2 class="res-title">
      BIMI report for ${esc(data.domain)}
      ${
        bimiReady && data.vmcReachable
          ? '<span class="badge badge--ok">Basic checks passed; certificate unverified</span>'
          : bimiReady
          ? '<span class="badge badge--ok">Basic checks passed</span>'
          : '<span class="badge badge--warn">Setup incomplete</span>'
      }
    </h2>

    <div class="cards-grid">
      <div class="status-card ${bimiTone}">
        <div>
          <div class="status-card__label">BIMI TXT record</div>
          <div class="status-card__value ${bimiValCls}">
            ${data.bimiDnsAvailable === false ? "Lookup unavailable" : data.bimiFound ? "Published" : "Not found"}
          </div>
          <div class="callout-code">${esc(data.bimiFqdn)}</div>
          <p class="status-card__text">
            ${
              data.bimiFound
                ? "Valid v=BIMI1 TXT record detected."
                : data.bimiDnsAvailable === false ? "DNS lookup did not complete successfully." : "No v=BIMI1 TXT record found for this selector."
            }
          </p>
        </div>
      </div>

      <div class="status-card ${dmarcTone}">
        <div>
          <div class="status-card__label">DMARC prerequisite</div>
          <div class="status-card__value ${dmarcValCls}">
            ${
              data.dmarcBimiCompliant
                ? `Compliant (p=${esc(data.dmarcPolicy)})`
                : data.dmarcRaw
                ? `Not enforced (p=${esc(data.dmarcPolicy)})`
                : data.dmarcDnsAvailable === false ? "Lookup unavailable" : "No DMARC record"
            }
          </div>
          <p class="status-card__text">
            ${
              data.dmarcBimiCompliant
                ? `Policy p=${esc(data.dmarcPolicy)} at pct=${esc(data.dmarcPct)}% satisfies BIMI enforcement rules.`
                : "BIMI requires p=reject or p=quarantine, both with pct=100."
            }
          </p>
        </div>
        <div class="act-row">
          <a class="act-btn" href="/tools/domain?domain=${encDom}">Domain lookup</a>
          <a class="act-btn" href="/tools/spf?domain=${encDom}">Check SPF</a>
        </div>
      </div>

      <div class="status-card ${svgTone}">
        <div>
          <div class="status-card__label">SVG Tiny-PS logo (l=)</div>
          <div class="status-card__value ${svgValCls}">
            ${
              !hasLogo
                ? "Not set"
                : svgValid
                ? "Basic SVG checks passed"
                : svg.reachable
                ? `${svgIssues.length} spec issue(s)`
                : "Unreachable"
            }
          </div>
          <p class="status-card__text">
            ${
              !hasLogo
                ? "No l= logo URL published in the BIMI record."
                : svg.reachable
                ? `Fetched over HTTPS (${esc(formatBytes(svg.sizeBytes))}). ${svg.isSvgTinyPs ? "baseProfile=\"tiny-ps\" detected." : "Missing tiny-ps profile."}`
                : "Could not download the published SVG logo over HTTPS."
            }
          </p>
        </div>
        ${
          hasLogo
            ? `<div class="act-row"><a class="act-btn" href="${safeHref(data.logoUrl)}" target="_blank" rel="noopener noreferrer">View SVG &rarr;</a></div>`
            : ""
        }
      </div>

      <div class="status-card ${vmcTone}">
        <div>
          <div class="status-card__label">VMC / CMC certificate (a=)</div>
          <div class="status-card__value ${vmcValCls}">
            ${
              !hasVmc
                ? "Self-asserted (none)"
                : data.vmcReachable
                ? "Reachable over HTTPS"
                : "Unreachable"
            }
          </div>
          <p class="status-card__text">
            ${
              !hasVmc
                ? "Optional for Yahoo/Fastmail; required by Gmail and Apple Mail."
                : data.vmcReachable
                ? "URL responded over HTTPS; certificate contents and trust were not verified."
                : "The a= certificate URL did not return HTTP 200."
            }
          </p>
        </div>
        ${
          hasVmc
            ? `<div class="act-row"><a class="act-btn" href="${safeHref(data.vmcUrl)}" target="_blank" rel="noopener noreferrer">Open PEM &rarr;</a></div>`
            : ""
        }
      </div>
    </div>

    ${logoPreviewHtml}
    ${fixesHtml}

    <details class="tech-box" data-admin-gate="1">
      <summary>Raw BIMI &amp; DMARC DNS records and SVG diagnostics</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>BIMI FQDN<small>Queried TXT hostname</small></th>
              <td><div class="mono-line">${esc(data.bimiFqdn)}</div></td>
            </tr>
            <tr>
              <th>Raw BIMI record<small>v=BIMI1 TXT value</small></th>
              <td>${data.bimiRaw ? `<div class="mono-line">${esc(data.bimiRaw)}</div>` : '<span class="empty-msg">No BIMI TXT record found</span>'}</td>
            </tr>
            <tr>
              <th>Logo URL (l=)<small>Must be HTTPS SVG Tiny-PS</small></th>
              <td>${hasLogo ? `<div class="mono-line"><a href="${safeHref(data.logoUrl)}" target="_blank" rel="noopener noreferrer">${esc(data.logoUrl)}</a></div>` : '<span class="empty-msg">Not published</span>'}</td>
            </tr>
            <tr>
              <th>Certificate URL (a=)<small>VMC or CMC PEM file</small></th>
              <td>${hasVmc ? `<div class="mono-line"><a href="${safeHref(data.vmcUrl)}" target="_blank" rel="noopener noreferrer">${esc(data.vmcUrl)}</a> ${data.vmcReachable ? '<span class="badge badge--ok">HTTP 200</span>' : '<span class="badge badge--bad">Unreachable</span>'}</div>` : '<span style="color:var(--muted);">None published (self-asserted)</span>'}</td>
            </tr>
            <tr>
              <th>DMARC record (_dmarc)<small>Enforcement prerequisite</small></th>
              <td>
                ${
                  data.dmarcRaw
                    ? `<div class="mono-line">${esc(data.dmarcRaw)}</div><div style="margin-top:0.3rem;"><span class="badge ${data.dmarcBimiCompliant ? "badge--ok" : "badge--warn"}">p=${esc(data.dmarcPolicy)} · pct=${esc(data.dmarcPct)}%</span></div>`
                    : '<span class="empty-msg">No _dmarc TXT record found</span>'
                }
              </td>
            </tr>
            <tr>
              <th>SVG Tiny-PS checks<small>Size, profile &amp; safety</small></th>
              <td>
                <div class="mono-line"><strong>Reachable:</strong> ${svg.reachable ? "Yes" : "No"} · <strong>Size:</strong> ${esc(formatBytes(svg.sizeBytes))} · <strong>tiny-ps:</strong> ${svg.isSvgTinyPs ? "Yes" : "No"}</div>
                ${
                  svgIssues.length > 0
                    ? `<ul class="step-list" style="margin-top:0.4rem;">${svgIssues.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`
                    : svg.reachable
                    ? '<span class="badge badge--ok" style="margin-top:0.35rem;">Basic SVG checks passed</span>'
                    : ""
                }
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  `;
}

async function runBimiCheck(rawDomain, rawSelector = "") {
  const dom = cleanDomain(rawDomain);
  if (!dom) return;

  const sel = String(rawSelector || "").trim().toLowerCase() || "default";
  domainInput.value = dom;
  if (selectorInput) selectorInput.value = sel === "default" ? "" : sel;
  rememberDomain(dom);

  btn.disabled = true;
  btn.textContent = "Checking...";
  output.innerHTML = "";

  try {
    const url =
      `${API_BASE}/api/bimi?domain=${encodeURIComponent(dom)}` +
      `&selector=${encodeURIComponent(sel)}`;
    const res = await fetch(url);
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      lastData = null;
      activeDomain = "";
      return;
    }

    activeDomain = dom;
    lastData = data;
    renderResults(data);
    setTabCache("bimi", dom, data, { selector: sel });
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">The BIMI check could not be completed. Please retry. No conclusion about the domain can be drawn from this error.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Check BIMI";
  }
}

output?.addEventListener("click", (event) => {
  const button = event.target.closest("[data-bimi-preview]");
  if (!button) return;
  for (const image of output.querySelectorAll("img[data-bimi-src]")) {
    const url = new URL(image.dataset.bimiSrc);
    if (url.protocol !== "https:" || url.username || url.password) continue;
    image.src = url.href;
    image.hidden = false;
  }
  button.disabled = true;
  button.textContent = "External preview requested";
});

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runBimiCheck(domainInput.value, selectorInput?.value || "");
});

domainInput?.addEventListener("input", () => {
  if (activeDomain && cleanDomain(domainInput.value) !== activeDomain) {
    output.innerHTML = "";
    activeDomain = "";
    lastData = null;
  }
});

// Restore from URL param, active tab domain, or tab cache
const urlDom = cleanDomain(getQueryParam("domain"));
const urlSelector = (getQueryParam("selector") || "").trim().toLowerCase();
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlDom) rememberDomain(urlDom);
const currentDom = urlDom || getSavedDomain();
const cached = currentDom ? getTabCache("bimi", currentDom) : null;

if (cached?.data && (!urlSelector || cached.meta?.selector === urlSelector)) {
  domainInput.value = cached.target;
  if (selectorInput) {
    selectorInput.value =
      cached.meta?.selector && cached.meta.selector !== "default"
        ? cached.meta.selector
        : "";
  }
  activeDomain = cached.target;
  lastData = cached.data;
  renderResults(lastData);
} else if (currentDom) {
  domainInput.value = currentDom;
  if (selectorInput && urlSelector && urlSelector !== "default") {
    selectorInput.value = urlSelector;
  }
  if (autorun || urlDom) runBimiCheck(currentDom, urlSelector);
}
