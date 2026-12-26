import {
  API_BASE,
  cleanDomain,
  esc,
  copyableValue,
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

    const labels = {published:["Key published","ok"],revoked:["Key revoked","bad"],invalid:["Invalid key","bad"],weak:["Weak key","bad"],unsupported:["Unsupported key","warn"],delegated:["Delegated — unverified","warn"],unavailable:["DNS unavailable","warn"],missing:["Not found","muted"]};
    // Older backend responses cannot prove that a published key is usable.
    const statusOf = r => Object.hasOwn(labels,r.keyStatus) ? r.keyStatus : r.found ? "delegated" : "unavailable";
    const activeList = data.results.filter(r => statusOf(r)==="published");
    const issues = data.results.filter(r => ["revoked","invalid","weak"].includes(statusOf(r)));
    const uncertain = data.results.filter(r => ["delegated","unavailable","unsupported"].includes(statusOf(r)));
    const summary = issues.length ? (issues.every(r=>statusOf(r)==="revoked") ? "DKIM key revoked" : "Key issues detected") : activeList.length ? "Public key published" : uncertain.length ? "Key not verified" : "No DKIM key found";
    const tone = issues.length ? "bad" : activeList.length && !uncertain.length ? "ok" : "warn";
    const rowsHtml = data.results.map(r => {
      const [label, badge] = labels[statusOf(r)];
      return `<tr><th><code>${esc(r.selector)}</code> <span class="badge badge--${badge}">${label}</span><small>${esc(r.fqdn)}</small></th><td>
        <div><strong>Record type:</strong> ${esc(r.recordType || "Unknown")} ${r.keyLengthHint ? `<span class="badge badge--muted">${esc(r.keyLengthHint)}</span>` : ""}</div>
        <p>${esc(r.keyReason || "Key usability has not been verified.")}</p>
        ${r.cnameTarget ? `<div class="mono-line"><strong>CNAME target:</strong> ${esc(r.cnameTarget)}</div>` : ""}
        ${r.publicKey ? `<div><strong>DNS TXT:</strong>${copyableValue(r.publicKey,"Copy DKIM record")}</div>` : ""}
      </td></tr>`;
    }).join("");
    output.innerHTML = `
      <h2 class="res-title">DKIM summary for ${esc(data.domain)}</h2>
      <div class="cards-grid">
        <div class="status-card status-card--${tone}"><div><div class="status-card__label">DKIM status</div><div class="status-card__value status-card__value--${tone}">${summary}</div><p class="status-card__text">DNS publication does not confirm that outgoing messages are signed. Review individual selectors below.</p></div></div>
        <div class="status-card status-card--accent"><div><div class="status-card__label">Provider checked</div><div class="status-card__value">${esc(data.providerName)}</div><div class="callout-code">${data.results.map(r=>esc(r.selector)).join(", ")}</div></div></div>
        <div class="status-card status-card--${tone}"><div><div class="status-card__label">Published keys</div><div class="status-card__value">${activeList.length} of ${data.results.length} verified in DNS</div><p class="status-card__text">${issues.length} revoked / invalid / weak; ${uncertain.length} unverified.</p></div></div>
        <div class="status-card status-card--accent"><div><div class="status-card__label">Next step</div><div class="status-card__value">${issues.length ? "Review affected selectors" : uncertain.length ? "Verify DNS / provider" : activeList.length ? "Verify message signing" : "Check selector"}</div><p class="status-card__text">Confirm the selector used by your sending service. Use the <a href="/tools/email-test">live email test</a> to inspect actual signing. Retired selectors may be intentionally revoked.</p></div></div>
      </div>
      <details class="tech-box" data-admin-gate="1"><summary>Detailed DKIM DNS records (${data.results.length} checked)</summary><div class="table-scroll"><table class="tool-table"><tbody>${rowsHtml}</tbody></table></div></details>`;
    activeDomain = dom;
    setTabCache("dkim-v2", dom, output.innerHTML, {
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
const cached = currentDom ? getTabCache("dkim-v2", currentDom) : null;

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