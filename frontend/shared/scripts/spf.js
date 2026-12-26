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

const form = document.getElementById("spf-form");
const domainInput = document.getElementById("spf-domain-input");
const recordInput = document.getElementById("spf-record-input");
const btn = document.getElementById("spf-btn");
const output = document.getElementById("spf-output");

const chipsContainer = document.getElementById("spf-builder-chips");
const customMechsInput = document.getElementById("spf-custom-mechs");
const allPolicySelect = document.getElementById("spf-all-policy");
const builtPreview = document.getElementById("spf-built-preview");
const copyBtn = document.getElementById("spf-copy-btn");
const testBuiltBtn = document.getElementById("spf-test-built-btn");
const clearBuilderBtn = document.getElementById("spf-clear-builder-btn");
const copyStatus = document.getElementById("spf-copy-status");

let activeDomain = "";
let lastEvaluatedRecord = "";

function buildSpfString() {
  const tokens = ["v=spf1"];
  const seen = new Set(["v=spf1"]);

  chipsContainer?.querySelectorAll('input[type="checkbox"]:checked').forEach((cb) => {
    const val = cb.value.trim();
    const key = val.toLowerCase();
    if (val && !seen.has(key)) {
      seen.add(key);
      tokens.push(val);
    }
  });

  const extraRaw = (customMechsInput?.value || "").trim();
  if (extraRaw) {
    for (const part of extraRaw.split(/\s+/)) {
      const lower = part.toLowerCase();
      if (!part || lower === "v=spf1" || /^[+?~-]?all$/.test(lower)) continue;
      if (!seen.has(lower)) {
        seen.add(lower);
        tokens.push(part);
      }
    }
  }

  const policy = allPolicySelect?.value || "~all";
  if (policy !== "" && policy !== "implicit" && policy !== "redirect") tokens.push(policy);
  return tokens.join(" ");
}

function updateBuilderPreview() {
  if (!builtPreview) return;
  builtPreview.textContent = buildSpfString();
}

function loadRecordIntoBuilder(spfStr) {
  if (!spfStr) return;
  const checkboxes = [...(chipsContainer?.querySelectorAll('input[type="checkbox"]') || [])];
  const chipMap = new Map(checkboxes.map((cb) => [cb.value.toLowerCase(), cb]));
  checkboxes.forEach((cb) => {
    cb.checked = false;
  });

  const extra = [];
  let detectedPolicy = /(?:^|\s)redirect=/i.test(spfStr) ? "redirect" : "implicit";

  for (const tok of spfStr.trim().split(/\s+/)) {
    const lower = tok.toLowerCase();
    if (!tok || lower === "v=spf1") continue;
    if (/^[~?-]all$/.test(lower)) {
      detectedPolicy = lower;
      continue;
    }
    if (lower === "+all" || lower === "all") {
      detectedPolicy = "+all";
      continue;
    }
    const matchedCb = chipMap.get(lower);
    if (matchedCb) {
      matchedCb.checked = true;
    } else {
      extra.push(tok);
    }
  }

  if (customMechsInput) customMechsInput.value = extra.join(" ");
  if (allPolicySelect) allPolicySelect.value = detectedPolicy;
  updateBuilderPreview();

  builtPreview?.scrollIntoView({ behavior: "smooth", block: "center" });
}

function detectAllQualifier(spfStr) {
  if (!spfStr) return { label: "Missing", tone: "bad", text: "No SPF record evaluated." };
  if (/(?:^|\s)\+?all(?:\s|$)/i.test(spfStr)) {
    return {
      label: "+all (Unsafe)",
      tone: "bad",
      text: "Allows any server on the internet to pass SPF. Replace with ~all or -all immediately.",
    };
  }
  if (/-all\b/i.test(spfStr)) {
    return { label: "-all (HardFail)", tone: "ok", text: "Strict policy: unauthorized senders fail SPF." };
  }
  if (/~all\b/i.test(spfStr)) {
    return { label: "~all (SoftFail)", tone: "ok", text: "Recommended policy: unauthorized senders are marked SoftFail." };
  }
  if (/\?all\b/i.test(spfStr)) {
    return { label: "?all (Neutral)", tone: "warn", text: "Testing-only policy; provides no spoofing protection." };
  }
  if (/redirect=/i.test(spfStr)) {
    return { label: "redirect=", tone: "accent", text: "Delegates SPF evaluation to another domain." };
  }
  return { label: "Missing all", tone: "warn", text: "No terminal -all or ~all mechanism found." };
}

function wireOutputActions() {
  const loadBtn = output.querySelector("#spf-load-builder-btn");
  if (loadBtn && lastEvaluatedRecord) {
    loadBtn.addEventListener("click", () => loadRecordIntoBuilder(lastEvaluatedRecord));
  }
}

async function runSpfCheck(rawDomain, rawRecord = "") {
  const dom = cleanDomain(rawDomain);
  const customRec = String(rawRecord || "").trim();

  if (!dom && !customRec) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Enter a domain name or paste a <code>v=spf1</code> record to check.</div>';
    domainInput?.focus();
    return;
  }

  if (dom) {
    domainInput.value = dom;
    rememberDomain(dom);
  }
  if (recordInput) recordInput.value = customRec;

  btn.disabled = true;
  btn.textContent = "Checking...";
  output.innerHTML = "";

  try {
    const params = new URLSearchParams();
    if (dom) params.set("domain", dom);
    if (customRec) params.set("record", customRec);

    const res = await fetch(`${API_BASE}/api/spf?${params.toString()}`);
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      return;
    }

    const published = Array.isArray(data.publishedSpfList) ? data.publishedSpfList : [];
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    const tree = Array.isArray(data.lookupTree) ? data.lookupTree : [];
    const lookups = Number(data.totalDnsLookups || 0);
    const maxLookups = Number(data.maxLookupsAllowed || 10);
    const evaluated = data.evaluatedRecord || "";
    const isCustomTest = Boolean(customRec);

    const hasMultiple = !isCustomTest && published.length > 1;
    const isMissing = !evaluated;
    const overLimit = lookups > maxLookups;
    const nearLimit = !overLimit && lookups >= 8;
    const hasPlusAll = /(?:^|\s)\+?all(?:\s|$)/i.test(evaluated);

    let overallTitle = "Within lookup limit";
    let overallTone = "status-card--ok";
    let overallValCls = "status-card__value--ok";
    let overallText = "Static lookup estimate is within the 10-term limit; actual SPF evaluation depends on the sending IP and DNS responses.";

    if (isMissing) {
      overallTitle = "No SPF found";
      overallTone = "status-card--bad";
      overallValCls = "status-card__value--bad";
      overallText = "No v=spf1 TXT record was found. Use the builder below to create one.";
    } else if (hasMultiple || overLimit || hasPlusAll) {
      overallTitle = hasMultiple ? "Multiple SPF records" : overLimit ? "Potential PermError (>10 lookups)" : "Unsafe (+all)";
      overallTone = "status-card--bad";
      overallValCls = "status-card__value--bad";
      overallText = hasMultiple
        ? `${published.length} separate v=spf1 records published. Merge them into one record.`
        : overLimit
        ? `${lookups}/${maxLookups} estimated lookup terms. Receivers return PermError if evaluation reaches more than 10.`
        : "Record ends with +all, allowing any server to spoof this domain.";
    } else if (warnings.length > 0 || nearLimit) {
      overallTitle = "Review warnings";
      overallTone = "status-card--warn";
      overallValCls = "status-card__value--warn";
      overallText = nearLimit
        ? `Using ${lookups} of ${maxLookups} allowed DNS lookups. Leave headroom for future services.`
        : "Review the lookup warnings below; this is not a message-specific SPF test.";
    }

    const lookupTone = overLimit
      ? "status-card--bad"
      : nearLimit
      ? "status-card--warn"
      : isMissing
      ? "status-card--warn"
      : "status-card--ok";
    const lookupValCls = overLimit
      ? "status-card__value--bad"
      : nearLimit
      ? "status-card__value--warn"
      : "status-card__value--ok";

    const policyInfo = detectAllQualifier(evaluated);
    const policyTone = `status-card--${policyInfo.tone}`;
    const policyValCls =
      policyInfo.tone === "ok"
        ? "status-card__value--ok"
        : policyInfo.tone === "warn"
        ? "status-card__value--warn"
        : policyInfo.tone === "bad"
        ? "status-card__value--bad"
        : "status-card__value--accent";

    const warningsHtml =
      warnings.length > 0
        ? warnings
            .map((w) => {
              const isSevere = /CRITICAL|PermError|Exceeds|Multiple SPF/i.test(w);
              return `<div class="alert-box ${isSevere ? "alert-box--bad" : "alert-box--warn"}">${esc(w)}</div>`;
            })
            .join("")
        : "";

    const treeRowsHtml =
      tree.length > 0
        ? tree
            .map((node) => {
              const indent = Number(node.depth || 0) * 1.25;
              const isProblem = /Missing|Loop|Avoid|Unverified|Multiple/i.test(node.status || "");
              const badgeCls = isProblem ? "badge--bad" : "badge--ok";
              return `
                <tr>
                  <th>
                    <div style="padding-left:${indent}rem;">
                      <code>${esc(node.mechanism)}</code>
                      <small>${esc(node.domain || "")}</small>
                    </div>
                  </th>
                  <td>
                    <div><span class="badge ${badgeCls}">${esc(node.status)}</span></div>
                    ${node.record ? `<div class="mono-line" style="margin-top:0.3rem;">${esc(node.record)}</div>` : ""}
                  </td>
                </tr>
              `;
            })
            .join("")
        : '<tr><th>DNS mechanisms<small>0 lookups counted</small></th><td><span style="color:var(--muted);">No DNS-querying mechanisms (<code>include</code>, <code>a</code>, <code>mx</code>, <code>ptr</code>, <code>exists</code>, <code>redirect</code>) were found.</span></td></tr>';

    const publishedRowHtml =
      !isCustomTest && published.length > 1
        ? `
          <tr>
            <th>All published SPF records<small>${published.length} found (invalid)</small></th>
            <td>${formatList(published)}</td>
          </tr>
        `
        : "";

    output.innerHTML = `
      <h2 class="res-title">
        SPF summary for ${esc(data.domain)}
        ${isCustomTest ? '<span class="badge badge--info">Draft record test</span>' : ""}
      </h2>

      ${warningsHtml}

      <div class="cards-grid">
        <div class="status-card ${overallTone}">
          <div>
            <div class="status-card__label">SPF status</div>
            <div class="status-card__value ${overallValCls}">${esc(overallTitle)}</div>
            <p class="status-card__text">${esc(overallText)}</p>
          </div>
          ${
            evaluated
              ? '<div class="act-row"><button type="button" class="act-btn act-btn--primary" id="spf-load-builder-btn">Load into builder &darr;</button></div>'
              : ""
          }
        </div>

        <div class="status-card ${lookupTone}">
          <div>
            <div class="status-card__label">Recursive DNS lookups</div>
            <div class="status-card__value ${lookupValCls}">${lookups} / ${maxLookups}</div>
            <p class="status-card__text">
              RFC 7208 hard limit is ${maxLookups} total lookups across all nested <code>include</code>, <code>a</code>, <code>mx</code>, <code>ptr</code>, <code>exists</code> and <code>redirect</code> terms.
            </p>
          </div>
        </div>

        <div class="status-card ${policyTone}">
          <div>
            <div class="status-card__label">Terminal policy</div>
            <div class="status-card__value ${policyValCls}">${esc(policyInfo.label)}</div>
            <p class="status-card__text">${esc(policyInfo.text)}</p>
          </div>
        </div>

        <div class="status-card status-card--accent">
          <div>
            <div class="status-card__label">${isCustomTest ? "Tested record" : "Published record"}</div>
            <div class="callout-code spf-summary-record" tabindex="0" aria-label="SPF record (scroll to read)">${evaluated ? esc(evaluated) : '<span class="empty-msg">None published</span>'}</div>
          </div>
        </div>
      </div>

      <details class="tech-box" data-admin-gate="1">
        <summary>Recursive SPF lookup tree (${lookups} / ${maxLookups} lookups)</summary>
        <div class="table-scroll">
          <table class="tool-table">
            <tbody>
              <tr>
                <th>Evaluated SPF record<small>${isCustomTest ? "Custom input" : "Root TXT record"}</small></th>
                <td>${evaluated ? `<div class="mono-line">${esc(evaluated)}</div>` : '<span class="empty-msg">No v=spf1 record found</span>'}</td>
              </tr>
              ${publishedRowHtml}
              ${treeRowsHtml}
            </tbody>
          </table>
        </div>
      </details>
    `;

    activeDomain = dom;
    lastEvaluatedRecord = evaluated;
    wireOutputActions();

    setTabCache("spf", dom || "__custom__", output.innerHTML, {
      record: customRec,
      evaluatedRecord: evaluated,
    });
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the SPF API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Check SPF";
  }
}

// Form & input events
form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runSpfCheck(domainInput.value, recordInput.value);
});

domainInput?.addEventListener("input", () => {
  if (activeDomain && cleanDomain(domainInput.value) !== activeDomain) {
    output.innerHTML = "";
    activeDomain = "";
    lastEvaluatedRecord = "";
  }
});

// Builder events
chipsContainer?.addEventListener("change", updateBuilderPreview);
customMechsInput?.addEventListener("input", updateBuilderPreview);
allPolicySelect?.addEventListener("change", updateBuilderPreview);

copyBtn?.addEventListener("click", async () => {
  const rec = buildSpfString();
  try {
    await navigator.clipboard.writeText(rec);
    if (copyStatus) {
      copyStatus.textContent = "Copied!";
      setTimeout(() => {
        copyStatus.textContent = "";
      }, 1800);
    }
  } catch {
    if (copyStatus) copyStatus.textContent = "Select and copy the text above.";
  }
});

testBuiltBtn?.addEventListener("click", () => {
  const rec = buildSpfString();
  if (recordInput) recordInput.value = rec;
  runSpfCheck(domainInput?.value || "", rec);
  output?.scrollIntoView({ behavior: "smooth", block: "start" });
});

clearBuilderBtn?.addEventListener("click", () => {
  chipsContainer?.querySelectorAll('input[type="checkbox"]').forEach((cb) => {
    cb.checked = false;
  });
  if (customMechsInput) customMechsInput.value = "";
  if (allPolicySelect) allPolicySelect.value = "~all";
  updateBuilderPreview();
});

updateBuilderPreview();

// Restore from URL param, active tab domain, or tab cache
const urlDom = cleanDomain(getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlDom) rememberDomain(urlDom);
const currentDom = urlDom || getSavedDomain();
const cached = getTabCache("spf", currentDom || "");

if (cached && (!currentDom || cached.target === currentDom || cached.target === "__custom__")) {
  if (cached.target !== "__custom__") domainInput.value = cached.target;
  if (cached.meta?.record) recordInput.value = cached.meta.record;
  output.innerHTML = cached.data;
  activeDomain = cached.target !== "__custom__" ? cached.target : "";
  lastEvaluatedRecord = cached.meta?.evaluatedRecord || "";
  wireOutputActions();
} else if (currentDom) {
  domainInput.value = currentDom;
  if (autorun || urlDom) runSpfCheck(currentDom);
}