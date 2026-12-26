import {
  API_BASE,
  cleanDomain,
  esc,
  formatList,
  getQueryParam,
  getSavedDomain,
  rememberDomain,
  setQueryParam,
} from "../client.js";

import { renderMailRouting } from "./mail-routing-view.js";

const form = document.getElementById("lookup-form");
const input = document.getElementById("domain-input");
const btn = document.getElementById("run-btn");
const output = document.getElementById("output");

let activeDomain = "";

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function buildRegistrarActions(registrar, portal) {
  let html = '<div class="act-row">';
  if (portal) {
    html += `<a class="act-btn act-btn--primary" href="${safeHref(portal.url)}" target="_blank" rel="noopener noreferrer">Open ${esc(portal.label)} &rarr;</a>`;
  }
  const cleanName = !registrar || /unavailable|not published/i.test(registrar) ? "my domain registrar" : registrar;
  const q = encodeURIComponent(`how to login and check domain expiration renewal in ${cleanName}`);
  html += `<a class="act-btn" href="https://www.google.com/search?q=${q}" target="_blank" rel="noopener noreferrer">Billing guide</a>`;
  html += "</div>";
  return html;
}

function buildDnsActions(nsProvider, portal) {
  let html = '<div class="act-row">';
  if (portal) {
    html += `<a class="act-btn act-btn--primary" href="${safeHref(portal.url)}" target="_blank" rel="noopener noreferrer">Open ${esc(portal.label)} DNS &rarr;</a>`;
  }
  const cleanName = !nsProvider || nsProvider.startsWith("None") || nsProvider.startsWith("Custom")
    ? "my DNS provider"
    : nsProvider;
  const q = encodeURIComponent(`how to edit DNS records MX TXT CNAME in ${cleanName}`);
  html += `<a class="act-btn" href="https://www.google.com/search?q=${q}" target="_blank" rel="noopener noreferrer">DNS edit guide</a>`;
  html += "</div>";
  return html;
}

function explainEppStatus(st) {
  const s = String(st || "").toLowerCase().replace(/\s+/g, "");
  if (s.includes("clienthold") || s.includes("serverhold")) return "Critical: domain suspended from DNS";
  if (s.includes("redemptionperiod")) return "Critical: expired and in redemption grace period";
  if (s.includes("pendingdelete")) return "Critical: scheduled for permanent deletion";
  if (s.includes("renewprohibited")) return "Renewal blocked: contact registrar before expiry";
  if (s.includes("transferprohibited")) return "Transfer lock active (normal protection)";
  if (s.includes("deleteprohibited")) return "Delete lock active";
  if (s.includes("updateprohibited")) return "Update lock active";
  if (s.includes("addperiod")) return "Recently registered";
  if (s.includes("autorenewperiod")) return "Recently auto-renewed";
  if (s === "ok" || s === "active") return "Active and healthy";
  return "Standard registry status";
}

async function runLookup(rawDomain) {
  const domain = cleanDomain(rawDomain);
  if (!domain) return;

  input.value = domain;
  rememberDomain(domain);

  btn.disabled = true;
  btn.textContent = "Checking...";
  output.innerHTML = "";

  try {
    const legacy = document.getElementById("legacy-whois")?.checked === true;
    const res = await fetch(`${API_BASE}/api?domain=${encodeURIComponent(domain)}${legacy ? "&legacyWhois=1" : ""}`, {cache:"no-store"});
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      return;
    }

    const spfBadge = data.spf.length === 1
      ? '<span class="badge badge--muted">Published (1 record)</span>'
      : data.spf.length > 1
      ? '<span class="badge badge--bad">Multiple SPF records</span>'
      : '<span class="badge badge--bad">Missing</span>';

    const webBadge = data.website.hasWebsite
      ? '<span class="badge badge--ok">Online</span>'
      : '<span class="badge badge--bad">Offline / none</span>';

    const mxFirst = data.mx.length ? data.mx[0] : "No MX record found";
    const w = data.whois || {};
    const expDate = w.dates?.expires || null;
    const daysLeft = typeof w.daysUntilExpiry === "number" ? w.daysUntilExpiry : null;

    let expiryHtml = "";
    if (expDate) {
      const expCls = daysLeft !== null && daysLeft <= 0
        ? "badge--bad"
        : daysLeft !== null && daysLeft <= 30
        ? "badge--warn"
        : "badge--ok";
      const expLabel = daysLeft === null ? "" : daysLeft <= 0 ? "Expired" : `${daysLeft} days left`;
      expiryHtml = `<div class="callout-code">Expires: <strong>${esc(expDate)}</strong>${expLabel ? ` <span class="badge ${expCls}">${esc(expLabel)}</span>` : ""}</div>`;
    }
    if (w.hasCriticalStatus) {
      expiryHtml += '<div class="callout-code" style="color:var(--bad); font-weight:600;">Domain hold, redemption or pending deletion detected.</div>';
    }

    const renewBlocked = (w.statuses || []).some(st => /renew\s*prohibited/i.test(st));
    if (renewBlocked) expiryHtml += '<div class="callout-code" style="color:var(--warn);">Renewal blocked: contact the registrar before expiry.</div>';

    const regTone = w.available === false ? "status-card--warn" : w.hasCriticalStatus || (daysLeft !== null && daysLeft <= 0)
      ? "status-card--bad"
      : renewBlocked || (daysLeft !== null && daysLeft <= 30)
      ? "status-card--warn"
      : "status-card--accent";

    const mailTone = data.mailRouting?.mixed || data.mailRouting?.nullMx ? "status-card--warn" : data.mx.length > 0 ? "status-card--ok" : "status-card--bad";
    const webTone = data.website.hasWebsite ? "status-card--ok" : "status-card--warn";

    const whoisContactsHtml = w.contacts && w.contacts.length > 0
      ? w.contacts.map((c) => {
          const addr = [c.street, c.city, c.state, c.postalCode, c.country].filter(Boolean).join(", ");
          return `<tr>
            <th>${esc(c.role)}<small>Authoritative RDAP</small></th>
            <td>
              ${c.name ? `<div class="mono-line"><strong>Name:</strong> ${esc(c.name)}</div>` : ""}
              ${c.org ? `<div class="mono-line"><strong>Org:</strong> ${esc(c.org)}</div>` : ""}
              ${addr ? `<div class="mono-line"><strong>Address:</strong> ${esc(addr)}</div>` : ""}
              ${c.phone ? `<div class="mono-line"><strong>Phone:</strong> ${esc(c.phone)}</div>` : ""}
              ${c.email ? `<div class="mono-line"><strong>Email:</strong> ${esc(c.email)}</div>` : ""}
            </td>
          </tr>`;
        }).join("")
      : '<tr><th>Contacts<small>Privacy / GDPR</small></th><td><span style="color:var(--muted);">Not returned by the registration service.</span></td></tr>';

    const nsIpRowsHtml = w.nsWithIps && w.nsWithIps.length > 0
      ? w.nsWithIps.map((n) => `<div class="mono-line">${esc(n.host)}${n.ip ? ` &rarr; ${esc(n.ip)}` : ""}</div>`).join("")
      : formatList(data.ns);

    const encDom = encodeURIComponent(data.domain);

    const registryLinks = (w.registryLinks || []).filter(l=>safeHref(l.url)!=="#").map(l=>`<a class="act-btn" href="${safeHref(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)}</a>`).join("");
    const registrationHelp = `<div class="registration-help"><strong>${w.available ? "Registration source" : "Registration information unavailable"}</strong><p>${esc(w.registrationSource || w.registrationReason || "No registration record was returned.")}${w.registrationDomain ? ` · ${esc(w.registrationDomain)}` : ""}</p>${!w.available ? `<p>DNS results below are independent. Missing registration data does not mean the domain is unregistered or expired.</p>` : ""}${registryLinks ? `<div class="act-row">${registryLinks}</div><p class="tool-hint">Open the registry and enter the domain yourself. Registry access and disclosure rules vary.</p>` : ""}</div>`;
    output.innerHTML = `
      <h2 class="res-title">Summary for ${esc(data.domain)}</h2>
      ${!w.available ? registrationHelp : ""}
      <div class="cards-grid">
        <div class="status-card ${regTone}">
          <div>
            <div class="status-card__label">Domain registrar</div>
            <div class="status-card__value status-card__value--accent">${esc(data.registrar)}</div>
            <p class="status-card__text">Where this domain is registered and renewed.</p>
            ${expiryHtml}
          </div>
          ${w.available ? buildRegistrarActions(data.registrar, data.registrarPortal) : ""}
        </div>

        <div class="status-card status-card--accent">
          <div>
            <div class="status-card__label">DNS host (nameservers)</div>
            <div class="status-card__value">${esc(data.nsProvider)}</div>
            <p class="status-card__text">Edit MX, SPF, DKIM, DMARC and website records here.</p>
          </div>
          ${buildDnsActions(data.nsProvider, data.nsPortal)}
        </div>

        <div class="status-card ${webTone}">
          <div>
            <div class="status-card__label">Website ${webBadge}</div>
            <div class="status-card__value">${esc(data.website.hostProvider)}</div>
            <p class="status-card__text">${data.website.hasWebsite ? "Responded over HTTP/HTTPS." : "No live website responded on this domain."}</p>
          </div>
          <div class="act-row">
            ${data.website.hasWebsite ? `<a class="act-btn act-btn--primary" href="https://${esc(data.domain)}" target="_blank" rel="noopener noreferrer">Visit site &rarr;</a>` : ""}
            ${data.website.portal ? `<a class="act-btn" href="${safeHref(data.website.portal.url)}" target="_blank" rel="noopener noreferrer">Host login</a>` : ""}
          </div>
        </div>

        <div class="status-card ${mailTone}">
          <div>
            <div class="status-card__label">Incoming mail service</div>
            <div class="status-card__value">${esc(data.emailProvider)}</div>
            <div class="callout-code">${data.mailRouting?.mixed ? `${esc(data.mailRouting.providers.length)} service groups · ${esc(data.mx.length)} MX records` : `MX: ${esc(mxFirst)}`}</div>
            ${data.mailRouting?.mixed ? `<p class="status-card__text">Preferred MX: ${esc(mxFirst)}. Mailbox host not confirmed.</p>` : ""}
          </div>
          <div class="act-row">
            <a class="act-btn" href="/tools/spf?domain=${encDom}">Check SPF</a>
            <a class="act-btn" href="/tools/dkim?domain=${encDom}">Check DKIM</a>
            <a class="act-btn" href="/tools/blacklist?target=${encDom}">Blacklists</a>
          </div>
        </div>
      </div>

      <details class="tech-box" data-admin-gate="1">
        <summary>Detailed DNS records &amp; cloud identity</summary>
        <div class="table-scroll">
          <table class="tool-table">
            <tbody>
              <tr>
                <th>Domain<small>Inspected hostname</small></th>
                <td><strong>${esc(data.domain)}</strong></td>
              </tr>
              <tr>
                <th>Incoming mail (MX)<small>Routes incoming mail</small></th>
                <td>
                  <div style="font-weight:600; margin-bottom:0.35rem;">${esc(data.emailProvider)}</div>
                  ${renderMailRouting(data.mailRouting) || formatList(data.mx, "No MX records found")}
                </td>
              </tr>
              <tr>
                <th>Registrar (RDAP)<small>Domain billing &amp; renewal</small></th>
                <td>
                  <div style="font-weight:600;">${esc(data.registrar)}</div>
                  ${w.available ? buildRegistrarActions(data.registrar, data.registrarPortal) : ""}
                </td>
              </tr>
              <tr>
                <th>Authoritative DNS (NS)<small>Controls live DNS records</small></th>
                <td>
                  <div style="font-weight:600; margin-bottom:0.35rem;">${esc(data.nsProvider)}</div>
                  ${formatList(data.ns)}
                  ${buildDnsActions(data.nsProvider, data.nsPortal)}
                </td>
              </tr>
              <tr>
                <th>Website &amp; host<small>HTTP probe and IP owner</small></th>
                <td>
                  <div>${esc(data.website.statusText)}</div>
                  <div style="margin-top:0.25rem;"><strong>Host:</strong> ${esc(data.website.hostProvider)}</div>
                  ${data.website.ip ? `<div class="mono-line">A record: ${esc(data.website.ip)}</div>` : ""}
                </td>
              </tr>
              <tr>
                <th>SPF record ${spfBadge}<small>Authorized sending servers</small></th>
                <td>${formatList(data.spf, "No v=spf1 TXT record found")}</td>
              </tr>
              <tr>
                <th>DMARC (_dmarc)<small>Policy for unauthenticated mail</small></th>
                <td>${formatList(data.dmarc, "No _dmarc TXT record found")}</td>
              </tr>
              <tr>
                <th>Autodiscover (CNAME)<small>Automatic mail app config</small></th>
                <td>${formatList(data.autodiscover, "No autodiscover CNAME found")}</td>
              </tr>
              <tr>
                <th>Cloud &amp; M365 tenant<small>TXT verifications &amp; OpenID scope</small></th>
                <td>
                  ${data.cloudVerifications && data.cloudVerifications.length > 0
                    ? `<div style="display:flex; flex-wrap:wrap; gap:0.35rem; margin-bottom:0.5rem;">${data.cloudVerifications.map((v) => `<span class="badge badge--ok">${esc(v)}</span>`).join("")}</div>`
                    : ""}
                  ${data.m365Tenant && data.m365Tenant.hasTenant
                    ? `
                      <div class="mono-line"><strong>Region scope:</strong> <span class="badge badge--ok">${esc(data.m365Tenant.partnerRegionHint || "Detected")}</span></div>
                      <div class="mono-line"><strong>Initial domain:</strong> ${esc(data.m365Tenant.initialDomain || "Not exposed")}</div>
                      <div class="mono-line"><strong>Tenant ID:</strong> ${esc(data.m365Tenant.tenantId || "N/A")}</div>
                      <div class="mono-line"><strong>Auth type:</strong> ${esc(data.m365Tenant.federationStatus || "Unknown")}</div>
                      ${data.m365Tenant.tenantDomains && data.m365Tenant.tenantDomains.length > 1
                        ? `<details style="margin-top:0.4rem;"><summary style="cursor:pointer; font-size:0.85rem; color:var(--accent);">Show all ${data.m365Tenant.tenantDomains.length} tenant domains</summary><div class="mono-line" style="margin-top:0.3rem;">${data.m365Tenant.tenantDomains.map(esc).join("<br>")}</div></details>`
                        : ""}
                    `
                    : '<span style="color:var(--muted);">No Microsoft 365 / Entra ID tenant detected.</span>'}
                </td>
              </tr>
              <tr>
                <th>All root TXT records<small>Verifications and policies</small></th>
                <td>${formatList(data.txt)}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>

      ${w.available ? registrationHelp : ""}
      <details class="tech-box" data-admin-gate="1">
        <summary>Full WHOIS / RDAP record</summary>
        <div class="table-scroll">
          <table class="tool-table">
            <tbody>
              <tr>
                <th>Important dates<small>Registration, expiry, update</small></th>
                <td>
                  <div class="mono-line"><strong>Registered:</strong> ${esc(w.dates?.registered || "Unavailable")}</div>
                  <div class="mono-line"><strong>Expires:</strong> ${esc(w.dates?.expires || "Unavailable")} ${daysLeft !== null ? `<span class="badge ${daysLeft <= 0 ? "badge--bad" : daysLeft <= 30 ? "badge--warn" : "badge--ok"}">${daysLeft <= 0 ? "Expired" : `${daysLeft} days left`}</span>` : ""}</div>
                  <div class="mono-line"><strong>Updated:</strong> ${esc(w.dates?.updated || "Unavailable")}</div>
                </td>
              </tr>
              <tr>
                <th>EPP statuses<small>Locks, holds and expiry state</small></th>
                <td>
                  ${w.statuses && w.statuses.length > 0
                    ? w.statuses.map((st) => {
                        const isCrit = /hold|redemption|pending\s*delete|inactive/i.test(st);
                        const isRenewBlocked = /renew\s*prohibited/i.test(st);
                        return `<div class="mono-line">${esc(st)} <span class="badge ${isCrit ? "badge--bad" : isRenewBlocked ? "badge--warn" : "badge--ok"}">${esc(explainEppStatus(st))}</span></div>`;
                      }).join("")
                    : '<span class="empty-msg">No EPP status codes returned</span>'}
                </td>
              </tr>
              <tr>
                <th>Registrar details<small>ICANN info &amp; abuse contact</small></th>
                <td>
                  <div class="mono-line"><strong>Registrar:</strong> ${esc(w.registrar || data.registrar)}</div>
                  ${w.ianaId ? `<div class="mono-line"><strong>IANA ID:</strong> ${esc(w.ianaId)}</div>` : ""}
                  ${w.registrarEmail ? `<div class="mono-line"><strong>Email:</strong> ${esc(w.registrarEmail)}</div>` : ""}
                  ${w.abuseEmail ? `<div class="mono-line"><strong>Abuse email:</strong> ${esc(w.abuseEmail)}</div>` : ""}
                  ${w.abusePhone ? `<div class="mono-line"><strong>Abuse phone:</strong> ${esc(w.abusePhone)}</div>` : ""}
                  ${w.whoisServer ? `<div class="mono-line"><strong>WHOIS server:</strong> ${esc(w.whoisServer)}</div>` : ""}
                  ${w.referralUrl ? `<div class="mono-line"><strong>Website:</strong> <a href="${safeHref(w.referralUrl)}" target="_blank" rel="noopener noreferrer">${esc(w.referralUrl)}</a></div>` : ""}
                </td>
              </tr>
              <tr>
                <th>Nameservers &amp; IPs<small>Authoritative DNS with IPv4</small></th>
                <td>${nsIpRowsHtml}</td>
              </tr>
              ${whoisContactsHtml}
            </tbody>
          </table>
        </div>
      </details>
    `;
    activeDomain = domain;
    // Do not persist registration contacts or a legacy WHOIS opt-in in the tab cache.
  } catch {
    output.innerHTML = '<div class="alert-box alert-box--bad">Could not reach the lookup API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Run check";
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runLookup(input.value);
});

input?.addEventListener("input", () => {
  if (activeDomain && cleanDomain(input.value) !== activeDomain) {
    output.innerHTML = "";
    activeDomain = "";
  }
});

const urlDom = cleanDomain(getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlDom) rememberDomain(urlDom);
const currentDom = urlDom || getSavedDomain();
// Always use fresh registration data; do not restore old contact HTML.
if (currentDom) {
  input.value = currentDom;
  if (autorun || urlDom) runLookup(currentDom);
}
