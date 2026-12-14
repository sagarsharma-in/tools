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

const form = document.getElementById("dkim-form");
const domainInput = document.getElementById("dkim-domain-input");
const providerSelect = document.getElementById("dkim-provider-select");
const customInput = document.getElementById("dkim-custom-selector");
const btn = document.getElementById("dkim-btn");
const output = document.getElementById("dkim-output");
let activeDomain = "";

providerSelect?.addEventListener("change", () => {
  if (providerSelect.value === "CUSTOM") {
    customInput.required = true;
    customInput.placeholder = "Enter custom selector (required)";
    customInput.focus();
  } else {
    customInput.required = false;
    customInput.placeholder = "Optional: custom selector (comma-separated)";
  }
});

async function runDkimCheck(rawDomain) {
  const dom = cleanDomain(rawDomain);
  if (!dom) return;

  domainInput.value = dom;
  rememberDomain(dom);

  const selectedVal = providerSelect.value;
  const selectedLabel = providerSelect.options[providerSelect.selectedIndex].text.replace(/\s*\([^)]*\)\s*$/, "");
  const customVal = customInput.value.trim();

  let selectorsToQuery = [];
  if (selectedVal !== "CUSTOM") {
    selectorsToQuery = selectedVal.split(",");
  }
  if (customVal) {
    selectorsToQuery.unshift(...customVal.split(",").map((s) => s.trim()).filter(Boolean));
  }

  if (selectorsToQuery.length === 0) {
    output.innerHTML = '<div class="alert-box alert-box--bad">Enter a custom selector (for example <code>s1</code>, <code>default</code>, or <code>202608</code>).</div>';
    customInput.focus();
    return;
  }

  btn.disabled = true;
  btn.textContent = "Checking...";
  output.innerHTML = "";

  try {
    const providerLabel = selectedVal === "CUSTOM" ? `Custom (${customVal})` : selectedLabel;
    const url =
      `${API_BASE}/api/dkim?domain=${encodeURIComponent(dom)}` +
      `&selectors=${encodeURIComponent(selectorsToQuery.join(","))}` +
      `&provider=${encodeURIComponent(providerLabel)}`;

    const res = await fetch(url);
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      return;
    }

    const activeList = data.results.filter((r) => r.found);
    const hasAny = activeList.length > 0;

    const rowsHtml = data.results
      .map(
        (r) => `
          <tr>
            <th>
              <code>${esc(r.selector)}</code>
              ${r.found ? '<span class="badge badge--ok">Found</span>' : '<span class="badge badge--bad">Not found</span>'}
              <small>${esc(r.fqdn)}</small>
            </th>
            <td>
              ${
                r.found
                  ? `
                    <div><strong>Record type:</strong> ${esc(r.recordType)} ${r.keyLengthHint ? `<span class="badge badge--ok">${esc(r.keyLengthHint)}</span>` : ""}</div>
                    ${r.cnameTarget ? `<div class="mono-line"><strong>CNAME target:</strong> ${esc(r.cnameTarget)}</div>` : ""}
                    ${
                      r.publicKey
                        ? `<div class="mono-line" style="margin-top:0.35rem;"><strong>Public key (TXT):</strong> ${esc(r.publicKey)}</div>`
                        : '<p style="margin-top:0.35rem; color:var(--muted); font-size:0.875rem;">CNAME delegation is published, but the target key is not active yet in the provider console.</p>'
                    }
                  `
                  : `<span class="empty-msg">No DNS record published at ${esc(r.fqdn)}</span>`
              }
            </td>
          </tr>
        `
      )
      .join("");

    output.innerHTML = `
      <h2 class="res-title">DKIM summary for ${esc(data.domain)}</h2>
      <div class="cards-grid">
        <div class="status-card ${hasAny ? "status-card--ok" : "status-card--bad"}">
          <div>
            <div class="status-card__label">DKIM status</div>
            <div class="status-card__value ${hasAny ? "status-card__value--ok" : "status-card__value--bad"}">
              ${hasAny ? "Active record found" : "No DKIM found"}
            </div>
            <p class="status-card__text">
              ${
                hasAny
                  ? "A DKIM public key or CNAME delegation is published for this provider."
                  : "No DKIM record was found for the selected selectors. Mail sent through this service may land in spam."
              }
            </p>
          </div>
        </div>

        <div class="status-card status-card--accent">
          <div>
            <div class="status-card__label">Provider checked</div>
            <div class="status-card__value">${esc(data.providerName)}</div>
            <div class="callout-code">${data.results.map((r) => esc(r.selector)).join(", ")}</div>
          </div>
        </div>

        <div class="status-card ${hasAny ? "status-card--ok" : "status-card--warn"}">
          <div>
            <div class="status-card__label">Matching selectors</div>
            <div class="status-card__value">${data.foundCount} of ${data.checkedCount} active</div>
            <p class="status-card__text">
              ${
                hasAny
                  ? `Active: <strong>${activeList.map((r) => esc(r.selector)).join(", ")}</strong>`
                  : 'Try a custom selector above or use the <a href="/tools/email-test">live email test</a>.'
              }
            </p>
          </div>
        </div>

        <div class="status-card status-card--accent">
          <div>
            <div class="status-card__label">Next step</div>
            <div class="status-card__value">${hasAny ? "Verified in DNS" : "Publish in DNS"}</div>
            <p class="status-card__text">
              ${
                hasAny
                  ? `Confirm signing is turned on inside your ${esc(data.providerName)} admin portal.`
                  : `Generate the DKIM key in ${esc(data.providerName)} and publish the TXT or CNAME record at your DNS host.`
              }
            </p>
          </div>
        </div>
      </div>

      <details class="tech-box" data-admin-gate="1">
        <summary>Detailed DKIM DNS records (${data.foundCount} found / ${data.checkedCount} checked)</summary>
        <div class="table-scroll">
          <table class="tool-table">
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </details>
    `;
    activeDomain = dom;
    setTabCache("dkim", dom, output.innerHTML, {
      provider: providerSelect.value,
      custom: customInput.value,
    });
  } catch {
    output.innerHTML = '<div class="alert-box alert-box--bad">Could not query DKIM records. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Check DKIM";
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runDkimCheck(domainInput.value);
});

domainInput?.addEventListener("input", () => {
  if (activeDomain && cleanDomain(domainInput.value) !== activeDomain) {
    output.innerHTML = "";
    activeDomain = "";
  }
});

const urlDom = cleanDomain(getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlDom) rememberDomain(urlDom);
const currentDom = urlDom || getSavedDomain();
const cached = currentDom ? getTabCache("dkim", currentDom) : null;

if (cached) {
  domainInput.value = cached.target;
  if (cached.meta?.provider) providerSelect.value = cached.meta.provider;
  if (cached.meta?.custom) customInput.value = cached.meta.custom;
  output.innerHTML = cached.data;
  activeDomain = cached.target;
} else if (currentDom) {
  domainInput.value = currentDom;
  if (autorun) runDkimCheck(currentDom);
}

// --- DKIM Explainer Video Controls ---
const dkimVideoPanel = document.getElementById("dkim-video-panel");
const dkimVideoToggleHint = document.getElementById("dkim-vid-toggle-hint");
const dkimVideo = document.getElementById("dkim-video");
const dkimPlayBtn = document.getElementById("dkim-vid-play");
const dkimMuteBtn = document.getElementById("dkim-vid-mute");
const dkimSeekBar = document.getElementById("dkim-vid-seek");
const dkimTimeLabel = document.getElementById("dkim-vid-time");

if (dkimVideoPanel && dkimVideo && dkimPlayBtn && dkimMuteBtn && dkimSeekBar) {
  const fmtTime = (sec) => {
    if (!Number.isFinite(sec)) return "0:00";
    const m = Math.floor(sec / 60);
    const s = Math.floor(sec % 60).toString().padStart(2, "0");
    return `${m}:${s}`;
  };

  const syncPlayUi = () => {
    if (dkimVideo.ended) {
      dkimPlayBtn.textContent = "Replay";
      dkimPlayBtn.setAttribute("aria-label", "Replay video");
    } else if (dkimVideo.paused) {
      dkimPlayBtn.textContent = "Play";
      dkimPlayBtn.setAttribute("aria-label", "Play video");
    } else {
      dkimPlayBtn.textContent = "Pause";
      dkimPlayBtn.setAttribute("aria-label", "Pause video");
    }
  };

  const syncTimeUi = () => {
    const dur = dkimVideo.duration || 0;
    const cur = dkimVideo.currentTime || 0;
    if (dur > 0) {
      dkimSeekBar.value = String((cur / dur) * 100);
    }
    if (dkimTimeLabel) {
      dkimTimeLabel.textContent = `${fmtTime(cur)} / ${fmtTime(dur)}`;
    }
  };

  const collapseVideoPanel = () => {
    dkimVideo.pause();
    dkimVideoPanel.open = false;
  };

  dkimVideoPanel.addEventListener("toggle", () => {
    if (dkimVideoToggleHint) {
      dkimVideoToggleHint.textContent = dkimVideoPanel.open ? "Hide video" : "Watch video";
    }
    if (!dkimVideoPanel.open) {
      dkimVideo.pause();
    }
  });

  dkimPlayBtn.addEventListener("click", () => {
    if (dkimVideo.paused || dkimVideo.ended) {
      if (dkimVideo.ended) dkimVideo.currentTime = 0;
      dkimVideo.play().catch(() => {});
    } else {
      dkimVideo.pause();
    }
  });

  dkimMuteBtn.addEventListener("click", () => {
    dkimVideo.muted = !dkimVideo.muted;
    dkimMuteBtn.textContent = dkimVideo.muted ? "Unmute" : "Mute";
    dkimMuteBtn.setAttribute("aria-label", dkimVideo.muted ? "Unmute video" : "Mute video");
  });

  dkimSeekBar.addEventListener("input", () => {
    if (dkimVideo.duration) {
      dkimVideo.currentTime = (Number(dkimSeekBar.value) / 100) * dkimVideo.duration;
    }
  });

  dkimVideo.addEventListener("play", syncPlayUi);
  dkimVideo.addEventListener("pause", syncPlayUi);
  dkimVideo.addEventListener("ended", syncPlayUi);
  dkimVideo.addEventListener("loadedmetadata", syncTimeUi);
  dkimVideo.addEventListener("timeupdate", syncTimeUi);

  // Collapse automatically when a DKIM lookup is submitted or results are already present
  document.getElementById("dkim-form")?.addEventListener("submit", collapseVideoPanel);
  const dkimOut = document.getElementById("dkim-output");
  if (dkimOut && dkimOut.innerHTML.trim().length > 0) {
    collapseVideoPanel();
  }

  syncPlayUi();
}