import {
  API_BASE,
  rblListingScope,
  LIVE_TEST_DOMAIN,
  esc,
  copyableValue,
  formatList,
  getTabCache,
  setTabCache,
} from "../client.js";

const form = document.getElementById("email-test-form");
const addressInput = document.getElementById("email-test-address");
const copyBtn = document.getElementById("email-test-copy-btn");
const mailtoLink = document.getElementById("email-test-mailto");
const checkBtn = document.getElementById("email-test-check-btn");
const newBtn = document.getElementById("email-test-new-btn");
const stopBtn = document.getElementById("email-test-stop-btn");
const copyStatus = document.getElementById("email-test-copy-status");
const pollStatus = document.getElementById("email-test-poll-status");
const output = document.getElementById("email-test-output");

const POLL_INTERVAL_MS = 5000;
const MAX_POLL_ATTEMPTS = 24; // 2 minutes max per wait session

let currentTestId = "";
let lastReport = null;
let pollTimer = null;
let pollAttempts = 0;
let pollGeneration = 0;
let reportExpiryTimer = null;

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function generateTestId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return `check-${Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")}`;
}

function getFullAddress(testId) {
  return `${testId}@${LIVE_TEST_DOMAIN}`;
}

function setActiveTestId(testId, { persist = true } = {}) {
  currentTestId = testId;
  const fullAddr = getFullAddress(testId);
  if (addressInput) addressInput.value = fullAddr;
  if (mailtoLink) {
    const subject = encodeURIComponent("Live email deliverability test");
    const body = encodeURIComponent("Testing SPF, DKIM, DMARC, PTR, TLS and blacklist health.");
    mailtoLink.setAttribute("href", `mailto:${fullAddr}?subject=${subject}&body=${body}`);
  }
  if (persist) {
    setTabCache("email-test", testId, null);
  }
}

function stopPolling(message = "") {
  pollGeneration += 1;
  if (pollTimer) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
  pollAttempts = 0;
  if (stopBtn) stopBtn.hidden = true;
  if (checkBtn) {
    checkBtn.disabled = false;
    checkBtn.textContent = "Check for email";
  }
  if (pollStatus) pollStatus.textContent = message;
}

function formatTimestamp(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function renderRblSection(rbl) {
  if (!rbl) {
    return '<p style="color:var(--muted); margin:0;">No RBL report available for this message.</p>';
  }

  const checks = Array.isArray(rbl.checks)
    ? rbl.checks
    : Array.isArray(rbl.results)
    ? rbl.results
    : [];
  const listedCount = Number(rbl.listedCount || 0);
  const totalChecked = Number(rbl.totalChecked || checks.length || 0);

  if (checks.length === 0) {
    return `
      <div class="alert-box ${listedCount > 0 ? "alert-box--bad" : "alert-box--warn"}" style="margin-bottom:0;">
        Target <code>${esc(rbl.target || "—")}</code>: ${
          listedCount > 0
            ? `Listed on ${listedCount} blocklist(s).`
            : "No completed blacklist checks available."
        }
      </div>
    `;
  }

  const rowsHtml = checks
    .map((c) => {
      const isListed =
        c.listed === true || String(c.status || "").toLowerCase() === "listed";
      const isErr = c.status !== "clean";
      const badge = isListed
        ? '<span class="badge badge--bad">Listed</span>'
        : isErr
        ? '<span class="badge badge--warn">Not verified</span>'
        : '<span class="badge badge--ok">Clean</span>';
      const delistUrl = c.delistUrl || c.url || c.infoUrl || "";
      const detail = c.reason || c.detail || c.returnCode || (isListed ? "Listed in DNSBL" : isErr ? "Check unavailable" : "Not listed");

      return `
        <tr>
          <td>
            <strong>${esc(c.name || c.zone || "RBL")}</strong> <span class="badge badge--muted">${esc(rblListingScope(c))}</span>
            ${c.zone ? `<div class="prop-row__meta">${esc(c.zone)}</div>` : ""}
          </td>
          <td>${badge}</td>
          <td><div class="mono-line">${esc(detail)}</div></td>
          <td>
            ${
              delistUrl && isListed
                ? `<a class="act-btn act-btn--primary" href="${safeHref(delistUrl)}" target="_blank" rel="noopener noreferrer">Delist &rarr;</a>`
                : delistUrl
                ? `<a class="act-btn" href="${safeHref(delistUrl)}" target="_blank" rel="noopener noreferrer">Info</a>`
                : "—"
            }
          </td>
        </tr>
      `;
    })
    .join("");

  return `
    <div class="table-scroll">
      <table class="tool-table">
        <thead>
          <tr>
            <th>Blocklist</th>
            <th>Status</th>
            <th>Details</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  `;
}

function renderReport(data) {
  if (!data || !data.emailData) return;

  const email = data.emailData;
  const health = data.serverHealth || {};
  const score = typeof data.score === "number" && Number.isFinite(data.score) ? data.score : null;
  const limitations = Array.isArray(data.limitations) ? data.limitations : [];
  const fixes = Array.isArray(data.fixes) ? data.fixes : [];
  const dkimChecks = Array.isArray(health.liveDkimChecks) ? health.liveDkimChecks : [];
  const hops = Array.isArray(email.receivedHops) ? email.receivedHops : [];
  const allHeaders = Array.isArray(email.allHeadersList) ? email.allHeadersList : [];
  const rbl = health.ipRblReport || null;
  const rblListed = Number(rbl?.listedCount || 0);
  const rblListedRows = (rbl?.checks || rbl?.results || []).filter(c=>c.listed===true || c.status==="listed");
  const broadOnly = rblListedRows.length > 0 && rblListedRows.length === rblListed && rblListedRows.every(c=>["ASN","Network"].includes(rblListingScope(c)));
  const rblComplete = Boolean(rbl?.totalChecked && rbl.cleanCount + rblListed === rbl.totalChecked);

  const scoreTone =
    score === null || (limitations.length && score >= 85) ? "status-card--warn" : score >= 85 ? "status-card--ok" : score >= 60 ? "status-card--warn" : "status-card--bad";
  const scoreValCls =
    score === null || (limitations.length && score >= 85) ? "status-card__value--warn" : score >= 85
      ? "status-card__value--ok"
      : score >= 60
      ? "status-card__value--warn"
      : "status-card__value--bad";
  const scoreLabel =
    score === null ? "Insufficient authentication evidence to rate" : limitations.length ? "Provisional score; some checks could not be verified. Not a delivery guarantee." : score >= 90
      ? "Strong measured checks (not a delivery guarantee)"
      : score >= 75
      ? "Good, minor tweaks advised"
      : score >= 50
      ? "Deliverability risks found"
      : "High risk of spam / rejection";

  const allAuthPass =
    email.spfVerdict === "pass" &&
    email.dkimVerdict === "pass" &&
    email.dmarcVerdict === "pass";
  const anyAuthFail = [email.spfVerdict, email.dkimVerdict, email.dmarcVerdict].some((v) =>
    ["fail", "softfail", "permerror", "policy", "hardfail", "invalid"].includes(v)
  );
  const authTone = allAuthPass
    ? "status-card--ok"
    : anyAuthFail
    ? "status-card--bad"
    : "status-card--warn";
  const authValCls = allAuthPass
    ? "status-card__value--ok"
    : anyAuthFail
    ? "status-card__value--bad"
    : "status-card__value--warn";

  const tlsStatus = health.tlsStatus || "unknown";
  const tlsPtrOk = tlsStatus === "confirmed" && Boolean(health.ptrHost);
  const transportTone = tlsPtrOk ? "status-card--ok" : tlsStatus === "unencrypted" ? "status-card--bad" : "status-card--warn";
  const transportValCls = tlsPtrOk ? "status-card__value--ok" : tlsStatus === "unencrypted" ? "status-card__value--bad" : "status-card__value--warn";
  const liveBadge = (label, value) => {
    const v = value || "unknown";
    const tone = v === "pass" ? "ok" : ["unknown", "temperror", "neutral", "none"].includes(v) ? "warn" : "bad";
    return `<span class="badge badge--${tone}">${esc(label)}: ${esc(v === "unknown" ? "NOT VERIFIED" : v.toUpperCase())}</span>`;
  };

  const rblTone = !rbl
    ? "status-card--accent"
    : rblListed > 0
    ? (broadOnly ? "status-card--warn" : "status-card--bad")
    : rblComplete ? "status-card--ok" : "status-card--warn";
  const rblValCls = !rbl
    ? ""
    : rblListed > 0
    ? (broadOnly ? "status-card__value--warn" : "status-card__value--bad")
    : rblComplete ? "status-card__value--ok" : "status-card__value--warn";

  const quickLinks = [];
  if (email.fromDomain) {
    const encDom = encodeURIComponent(email.fromDomain);
    quickLinks.push(`<a class="act-btn" href="/tools/domain?domain=${encDom}">Inspect ${esc(email.fromDomain)}</a>`);
    if (email.spfDomain) quickLinks.push(`<a class="act-btn" href="/tools/spf?domain=${encodeURIComponent(email.spfDomain)}">Check SPF</a>`);
    quickLinks.push(`<a class="act-btn" href="/tools/dkim?domain=${encDom}">Check DKIM</a>`);
  }
  const rblTarget = health.connectingIp || email.fromDomain || "";
  if (rblTarget) {
    quickLinks.push(
      `<a class="act-btn act-btn--primary" href="/tools/blacklist?target=${encodeURIComponent(rblTarget)}">Full blacklist scan &rarr;</a>`
    );
  }

  const fixesHtml =
    fixes.length > 0
      ? `
        <div class="tool-panel">
          <h3 class="res-title" style="margin-top:0; font-size:1.1rem;">Recommended fixes (${fixes.length})</h3>
          <ol class="step-list">
            ${fixes.map((f) => `<li>${esc(f)}</li>`).join("")}
          </ol>
        </div>
      `
      : limitations.length || !allAuthPass || !tlsPtrOk || !rblComplete || rblListed ? '<div class="alert-box alert-box--warn">No confirmed corrective action from the available checks. Review any unverified results below.</div>' : '<div class="alert-box alert-box--ok">All measured core checks passed. This does not guarantee inbox delivery.</div>';
  const limitationsHtml = limitations.length ? `<div class="tool-panel"><h3 class="res-title" style="margin-top:0;font-size:1.1rem;">Checks needing verification</h3><ul class="step-list">${limitations.map(note => `<li>${esc(note)}</li>`).join("")}</ul></div>` : "";

  const dkimRowsHtml =
    dkimChecks.length > 0
      ? dkimChecks
          .map(
            (sig) => `
              <div style="margin-bottom:0.5rem;">
                <div>
                  <code>${esc(sig.selector)}</code>._domainkey.<code>${esc(sig.domain)}</code>
                  ${sig.foundInDns ? '<span class="badge badge--ok">Key found in DNS</span>' : '<span class="badge badge--bad">Missing in DNS</span>'}
                </div>
                ${sig.cname ? `<div class="mono-line">CNAME: ${esc(sig.cname)}</div>` : ""}
                ${sig.keyPreview ? `<div class="mono-line">Key: ${esc(sig.keyPreview)}${sig.keyPreview.length >= 100 ? "..." : ""}</div>` : ""}
              </div>
            `
          )
          .join("")
      : '<span class="empty-msg">No DKIM-Signature selector detected on this message.</span>';

  const hopsHtml =
    hops.length > 0
      ? hops
          .map((h, idx) => {
            const text = typeof h === "string" ? h : JSON.stringify(h);
            return `<div class="mono-line"><strong>#${idx + 1}:</strong> ${esc(text)}</div>`;
          })
          .join("")
      : '<span style="color:var(--muted);">No Received hops recorded.</span>';

  const headersRowsHtml =
    allHeaders.length > 0
      ? allHeaders
          .map((h) => {
            const name = Array.isArray(h) ? h[0] : h?.name || h?.key || "Header";
            const value = Array.isArray(h) ? h[1] : h?.value ?? String(h);
            return `
              <tr>
                <th><code>${esc(name)}</code></th>
                <td>${copyableValue(value, "Copy header value")}</td>
              </tr>
            `;
          })
          .join("")
      : '<tr><th>Headers</th><td><span style="color:var(--muted);">No raw header list stored.</span></td></tr>';

  output.innerHTML = `
    <h2 class="res-title">
      Live test report
      <span class="badge ${score === null || (limitations.length && score >= 85) ? "badge--warn" : score >= 85 ? "badge--ok" : score >= 60 ? "badge--warn" : "badge--bad"}">${score === null ? "Not rated" : `${limitations.length ? "Provisional score" : "Score"}: ${score}/100`}</span>
      <span class="badge badge--muted">Received ${esc(formatTimestamp(email.receivedAt))}</span>
    </h2>

    <div class="cards-grid">
      <div class="status-card ${scoreTone}">
        <div>
          <div class="status-card__label">Deliverability score</div>
          <div class="status-card__value ${scoreValCls}">${score === null ? "Not rated" : `${score} / 100`}</div>
          <p class="status-card__text">${esc(scoreLabel)}</p>
        </div>
      </div>

      <div class="status-card ${authTone}">
        <div>
          <div class="status-card__label">Live authentication</div>
          <div class="status-card__value ${authValCls}">
            ${allAuthPass ? "SPF, DKIM & DMARC passed" : anyAuthFail ? "Auth check failed" : "Incomplete auth"}
          </div>
          <div style="display:flex; flex-wrap:wrap; gap:0.35rem; margin-top:0.55rem;">
            ${liveBadge("SPF", email.spfVerdict)}
            ${liveBadge("DKIM", email.dkimVerdict)}
            ${liveBadge("DMARC", email.dmarcVerdict)}
            ${email.arc && !["none", "unknown"].includes(email.arc) ? liveBadge("ARC", email.arc) : ""}
          </div>
          <p class="status-card__text">${email.authSource ? `Reported by ${esc(email.authSource)}.` : "Receiving-server results not verified."}${email.spfScope ? ` SPF identity: ${esc(email.spfScope === "mailfrom" ? "MAIL FROM" : email.spfScope === "helo" ? "HELO (empty envelope sender)" : "not specified")}.` : ""}</p>
        </div>
      </div>

      <div class="status-card ${transportTone}">
        <div>
          <div class="status-card__label">Sending IP, TLS &amp; PTR</div>
          <div class="status-card__value ${transportValCls}">
            ${tlsStatus === "confirmed" ? "TLS confirmed" : tlsStatus === "unencrypted" ? "Unencrypted receiving hop" : "TLS not verified"}
          </div>
          <div class="callout-code">
            IP: ${esc(health.connectingIp || "Unknown")}<br>
            PTR: ${esc(health.ptrHost || "Not verified")}
          </div>
          <p class="status-card__text">${esc(health.ipOrg || "Unknown Network")}</p>
        </div>
      </div>

      <div class="status-card ${rblTone}">
        <div>
          <div class="status-card__label">Reputation &amp; RBL check</div>
          <div class="status-card__value ${rblValCls}">
            ${
              !rbl
                ? "Not checked"
                : rblListed > 0
                ? broadOnly ? `${rblListed} network / ASN listing(s)` : `Listed on ${rblListed} RBL(s)`
                : rblComplete ? "No listings found" : "Incomplete blacklist check"
            }
          </div>
          <p class="status-card__text">
            ${
              rbl?.target
                ? `Checked target: <code>${esc(rbl.target)}</code>`
                : "No public IP or sender domain found to check."
            }
          </p>
        </div>
        ${quickLinks.length > 0 ? `<div class="act-row">${quickLinks.join("")}</div>` : ""}
      </div>
    </div>

    ${fixesHtml}
    ${limitationsHtml}

    <div class="table-scroll" style="margin-bottom: 1.5rem;">
      <table class="tool-table">
        <tbody>
          <tr>
            <th>From<small>Visible sender header</small></th>
            <td><div class="mono-line">${esc(email.fromHeader || "—")}</div></td>
          </tr>
          <tr>
            <th>Return-Path<small>Envelope MAIL FROM (SPF)</small></th>
            <td><div class="mono-line">${esc(email.returnPath || "—")}</div></td>
          </tr>
          <tr>
            <th>Subject<small>Test message subject</small></th>
            <td><strong>${esc(email.subjectHeader || "(No Subject)")}</strong></td>
          </tr>
          <tr>
            <th>Message-ID<small>Unique message identifier</small></th>
            <td>${email.messageId ? copyableValue(email.messageId, "Copy message ID") : "None"}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>Table 9A: Live DNS records (DKIM, SPF &amp; DMARC) and transit hops</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Detected DKIM selector(s)<small>Extracted from message &amp; verified in DNS</small></th>
              <td>${dkimRowsHtml}</td>
            </tr>
            <tr>
              <th>Published SPF (${esc(health.spfDomain || "identity not verified")})<small>Live DNS TXT check, separate from received verdict</small></th>
              <td>${formatList(health.publishedSpf, "No SPF record returned / lookup unavailable")}</td>
            </tr>
            <tr>
              <th>Published DMARC (_dmarc)<small>Live DNS TXT check</small></th>
              <td>${formatList(health.publishedDmarc, "No DMARC record returned / lookup unavailable")}</td>
            </tr>
            <tr>
              <th>Authentication-Results<small>Raw headers for reference, not all are trusted</small></th>
              <td>${email.authJoined ? copyableValue(email.authJoined, "Copy authentication results") : '<span style="color:var(--muted);">None captured</span>'}</td>
            </tr>
            <tr>
              <th>SPF identities<small>Receiving server results</small></th>
              <td>Selected: ${esc(email.spfScope || "Not verified")} — ${esc(email.spfDomain || "Unknown domain")}<br>HELO: ${esc((email.spfHelo || "unknown").toUpperCase())}</td>
            </tr>
            <tr>
              <th>Received hops<small>${hops.length} hop(s) captured</small></th>
              <td>${hopsHtml}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>

    <details class="tech-box" data-admin-gate="1">
      <summary>Table 9B: Blacklist / RBL check (${rblListed > 0 ? `${rblListed} listed` : rblComplete ? "No listings found" : "Incomplete / not checked"})</summary>
      ${renderRblSection(rbl)}
    </details>

    <details class="tech-box" data-admin-gate="1">
      <summary>All captured message headers (${allHeaders.length})</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>${headersRowsHtml}</tbody>
        </table>
      </div>
    </details>
  `;
}

async function pollOnce() {
  if (!currentTestId) return;
  pollAttempts += 1;
  const generation = pollGeneration;
  const testId = currentTestId;

  if (checkBtn) {
    checkBtn.disabled = true;
    checkBtn.textContent = "Checking...";
  }
  if (stopBtn) stopBtn.hidden = false;

  try {
    const res = await fetch(`${API_BASE}/api/email-test`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: testId }), cache: "no-store", referrerPolicy: "no-referrer"
    });
    const data = await res.json();
    if (generation !== pollGeneration || testId !== currentTestId) return;

    if (data.error) {
      stopPolling();
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      return;
    }

    if (data.status === "received") {
      stopPolling("Test email received.");
      lastReport = data;
      renderReport(data);
      // Keep the report in page memory only. Restore the address, not the report.
      setTabCache("email-test", currentTestId, null);
      clearTimeout(reportExpiryTimer);
      const remaining = Date.parse(data.emailData?.receivedAt || "") + 3600000 - Date.now();
      reportExpiryTimer = setTimeout(expireDisplayedReport, Math.max(0, Math.min(3600000, remaining || 0)));
      return;
    }

    // Still waiting for incoming message
    if (!data.kvConfigured) {
      output.innerHTML =
        '<div class="alert-box alert-box--warn">Email waiting... Note: Cloudflare KV (<code>EMAIL_TESTS</code>) is not bound in this local dev worker, so live inbound mail delivery requires the deployed worker.</div>';
    } else if (!lastReport) {
      output.innerHTML = `
        <div class="alert-box">
          Waiting for your email to <code>${esc(getFullAddress(currentTestId))}</code>...
          Most servers deliver within 5–20 seconds.
        </div>
      `;
    }

    if (pollAttempts >= MAX_POLL_ATTEMPTS) {
      stopPolling("Timed out after 2 minutes. Click Check for email to check again.");
      return;
    }

    const remaining = MAX_POLL_ATTEMPTS - pollAttempts;
    if (pollStatus) {
      pollStatus.textContent = `Listening for email... (check ${pollAttempts}/${MAX_POLL_ATTEMPTS}, ${remaining * 5}s left)`;
    }
    if (checkBtn) {
      checkBtn.disabled = false;
      checkBtn.textContent = "Check now";
    }

    pollTimer = setTimeout(pollOnce, POLL_INTERVAL_MS);
  } catch {
    if (generation !== pollGeneration || testId !== currentTestId) return;
    stopPolling();
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the live email test API. Make sure the tools worker is running.</div>';
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  stopPolling();
  pollOnce();
});

copyBtn?.addEventListener("click", async () => {
  const addr = getFullAddress(currentTestId);
  try {
    await navigator.clipboard.writeText(addr);
    if (copyStatus) {
      copyStatus.textContent = "Copied!";
      setTimeout(() => {
        copyStatus.textContent = "";
      }, 1800);
    }
  } catch {
    addressInput?.select();
    if (copyStatus) copyStatus.textContent = "Selected—press Ctrl+C";
  }
});

function expireDisplayedReport() {
  clearTimeout(reportExpiryTimer);
  lastReport = null;
  output.innerHTML = "";
  if (pollStatus) pollStatus.textContent = "Report expired. Generate a new address to test again.";
}
document.addEventListener("visibilitychange", () => {
  if (lastReport && Date.now() - Date.parse(lastReport.emailData?.receivedAt || "") >= 3600000) expireDisplayedReport();
});
newBtn?.addEventListener("click", () => {
  stopPolling();
  clearTimeout(reportExpiryTimer);
  lastReport = null;
  output.innerHTML = "";
  setActiveTestId(generateTestId());
});

stopBtn?.addEventListener("click", () => {
  stopPolling("Stopped waiting. Click Check for email whenever you're ready.");
});

window.addEventListener("beforeunload", () => stopPolling());

// Restore only a strong test address; remove any older cached report.
const cached = getTabCache("email-test");
setActiveTestId(/^check-[a-f0-9]{32}$/.test(cached?.target || "") ? cached.target : generateTestId());
