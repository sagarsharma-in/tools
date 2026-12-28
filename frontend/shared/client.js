// Shared browser helpers for all /tools pages.
export const API_BASE = "/tools";
export const LIVE_TEST_DOMAIN = "tools.sagarsharma.in";

export function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function cleanDomain(raw) {
  let s = String(raw || "").trim().toLowerCase();

  // Extract domain if user pasted an email (e.g. "user@example.com", "mailto:user@example.com", or "Name <user@example.com>")
  if (s.includes("@")) {
    s = s.split("@").pop().replace(/[>\s]+$/g, "");
  }

  return s
    .replace(/^(https?:\/\/)?(www\.)?/, "")
    .split("/")[0]
    .split("?")[0]
    .replace(/\.+$/, "");
}

// Copy is explicit, local, and never sent to an API. Keep the value separate
// from its label and button so the clipboard contains the exact displayed text.
export function copyableValue(value, label = "Copy value") {
  return `<div class="copyable-value"><code class="mono-line copyable-value__text">${esc(value)}</code><button type="button" class="act-btn copyable-value__button" data-copy-value aria-label="${esc(label)}">Copy</button><span class="copyable-value__feedback" role="status"></span></div>`;
}

export function formatList(items, emptyText = "No record found") {
  if (!items || items.length === 0) {
    return `<span class="empty-msg">${esc(emptyText)}</span>`;
  }
  return items.map((i) => copyableValue(i, "Copy DNS record")).join("");
}

export function authBadge(label, status) {
  const s = (status || "none").toLowerCase();
  if (s === "pass") {
    return `<span class="badge badge--ok">${esc(label)}: PASS</span>`;
  }
  if (s === "none") {
    return `<span class="badge badge--bad">${esc(label)}: NONE</span>`;
  }
  return `<span class="badge badge--bad">${esc(label)}: ${esc(s.toUpperCase())}</span>`;
}

// Tab-only state & result cache (cleared on tab close, browser Refresh, or domain change).
const DOMAIN_KEY = "sagar_tab_domain";
const CACHE_PREFIX = "sagar_tab_cache:";

function detectReload() {
  try {
    const nav = performance.getEntriesByType("navigation")[0];
    return Boolean(nav && nav.type === "reload");
  } catch {
    return false;
  }
}

export const WAS_RELOADED = typeof window !== "undefined" && detectReload();

export function clearTabCaches() {
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith(CACHE_PREFIX)) sessionStorage.removeItem(k);
    }
  } catch {}
}

export function clearAllTabState() {
  try {
    sessionStorage.removeItem(DOMAIN_KEY);
  } catch {}
  clearTabCaches();
}

// On browser Refresh: wipe the domain, wipe all cached results, and strip URL params.
if (WAS_RELOADED) {
  clearAllTabState();
  try {
    const url = new URL(window.location.href);
    let changed = false;
    for (const param of ["domain", "target", "autorun"]) {
      if (url.searchParams.has(param)) {
        url.searchParams.delete(param);
        changed = true;
      }
    }
    if (changed) {
      window.history.replaceState({}, "", url.pathname + url.search + url.hash);
    }
  } catch {}
}

export function rememberDomain(domain) {
  const cleaned = cleanDomain(domain);
  try {
    const prev = sessionStorage.getItem(DOMAIN_KEY) || "";
    if (!cleaned) {
      sessionStorage.removeItem(DOMAIN_KEY);
      if (prev) clearTabCaches();
      return;
    }
    if (prev && prev !== cleaned) {
      clearTabCaches();
    }
    sessionStorage.setItem(DOMAIN_KEY, cleaned);
  } catch {}
}

export function getSavedDomain() {
  try {
    return sessionStorage.getItem(DOMAIN_KEY) || "";
  } catch {
    return "";
  }
}

export function getTabCache(toolKey, expectedTarget = "") {
  try {
    const raw = sessionStorage.getItem(CACHE_PREFIX + toolKey);
    if (!raw) return null;
    const entry = JSON.parse(raw);
    if (expectedTarget && entry.target && entry.target !== expectedTarget) return null;
    return entry;
  } catch {
    return null;
  }
}

export function setTabCache(toolKey, target, data, meta = null) {
  const payload = JSON.stringify({ target, data, meta, savedAt: Date.now() });
  try {
    sessionStorage.setItem(CACHE_PREFIX + toolKey, payload);
  } catch {
    clearTabCaches();
    try {
      sessionStorage.setItem(CACHE_PREFIX + toolKey, payload);
    } catch {}
  }
}

export function getQueryParam(name) {
  return new URLSearchParams(window.location.search).get(name) || "";
}

export function setQueryParam(name, value) {
  try {
    const url = new URL(window.location.href);
    if (value) url.searchParams.set(name, value);
    else url.searchParams.delete(name);
    window.history.replaceState({}, "", url.pathname + url.search + url.hash);
  } catch {}
}

// Links stay clean; each tool reads the active tab domain from sessionStorage.
export function wireToolSwitcher() {}

// Once-per-day Admin Quiz gate on <details data-admin-gate="1">
const ADMIN_QUIZZES = [
  {
    q: 'A domain has TWO separate TXT records starting with "v=spf1". What happens when Gmail or Exchange Online evaluates SPF?',
    opts: [
      "They merge both records automatically and check all IPs",
      "They return SPF PermError immediately (RFC 7208 violation)",
      "They only evaluate the first record alphabetically",
      "They fall back to checking the A record",
    ],
    ans: 1,
    why: "RFC 7208 forbids multiple v=spf1 records; receivers fail immediately with PermError.",
  },
  {
    q: 'Users on an old cPanel web host get "550 User Unknown" when emailing coworkers after migrating MX records to Microsoft 365. External mail works fine. What is the real culprit?',
    opts: [
      "DMARC is set to p=reject",
      'cPanel Email Routing is still set to "Local Mail Exchanger" instead of "Remote"',
      "Port 587 is blocked on the recipient firewall",
      "DKIM selector2 is not rotated yet",
    ],
    ans: 1,
    why: "The local cPanel server thinks it still hosts the domain and tries to deliver locally instead of checking MX.",
  },
  {
    q: 'A user says "I sent the email, got no bounce, and the recipient says they never got it." Which SMTP response proves your server handed it off?',
    opts: [
      "250 2.0.0 OK with the remote queue ID and Message-ID",
      "354 Start mail input",
      "220 Ready to start TLS",
      "421 4.7.0 Temporary deferral",
    ],
    ans: 0,
    why: "250 2.0.0 OK means the remote server accepted responsibility; the mail is likely in their quarantine.",
  },
  {
    q: 'A domain publishes DMARC "v=DMARC1; p=none;" and a valid SVG Tiny-PS logo in BIMI, yet Gmail refuses to show the brand logo. Why?',
    opts: [
      "BIMI requires port 993 to be open",
      "BIMI requires DMARC enforcement (p=quarantine pct=100 or p=reject) plus a VMC/CMC for Gmail",
      "Gmail only accepts PNG logos, not SVG",
      "SPF must end with +all",
    ],
    ans: 1,
    why: "p=none is monitoring-only and fails BIMI prerequisites; Gmail also requires a VMC or CMC certificate.",
  },
  {
    q: "An email passes SPF (Return-Path: bounce@mailgun.org) and fails DKIM. The visible From header is ceo@acme.com. What is the DMARC result?",
    opts: [
      "DMARC Pass, because SPF passed",
      "DMARC Fail, because neither SPF nor DKIM aligned with acme.com",
      "DMARC Neutral, because Mailgun is a trusted relay",
      "DMARC SoftFail",
    ],
    ans: 1,
    why: "DMARC requires identifier alignment; SPF passed for mailgun.org, not acme.com.",
  },
  {
    q: "A compromised mailbox was cleaned and the password was reset, yet the user still never sees incoming replies. Where do attackers almost always hide persistence?",
    opts: [
      "In the domain NS records",
      'A hidden Inbox Rule (often named "." or "a") moving mail to Trash/RSS Feeds or auto-forwarding',
      "In the browser favicon cache",
      "In the PTR record",
    ],
    ans: 1,
    why: "Attackers routinely create silent Inbox Rules to hide password-reset or fraud warnings from the user.",
  },
  {
    q: "A client updates their MX record with a TTL of 86400 seconds and asks why emails still go to the old server 2 hours later. Why?",
    opts: [
      "MX records always require a manual registrar reboot",
      "Recursive resolvers can cache the old MX for up to 24 hours (86400s) until the previous TTL expires",
      "Cloudflare blocks MX changes for 48 hours",
      "TCP port 25 caches MX records permanently",
    ],
    ans: 1,
    why: "86400 seconds equals 24 hours; lowering TTL to 300s ahead of a migration avoids this wait.",
  },
  {
    q: "An SPF record has 4 includes, and one of those includes nests 8 more includes inside it. What happens?",
    opts: [
      "Only top-level includes count toward the 10-lookup limit",
      "Total DNS lookups hit 12/10, causing SPF PermError",
      "The receiver ignores the nested includes",
      "It slows down delivery by 12ms with no error",
    ],
    ans: 1,
    why: "RFC 7208 counts all recursive DNS lookups across nested includes against the hard limit of 10.",
  },
];

function getTodayKey() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function hasPassedAdminToday() {
  try {
    return localStorage.getItem("sagar-admin-quiz-day") === getTodayKey();
  } catch {
    return false;
  }
}

function markAdminPassedToday() {
  try {
    localStorage.setItem("sagar-admin-quiz-day", getTodayKey());
  } catch {}
}

export function initAdminQuiz() {
  const modal = document.getElementById("admin-quiz-modal");
  const qEl = document.getElementById("quiz-question");
  const optsEl = document.getElementById("quiz-options");
  const feedbackEl = document.getElementById("quiz-feedback");
  const skipBtn = document.getElementById("quiz-skip-btn");
  if (!modal || !qEl || !optsEl || !feedbackEl || !skipBtn) return;

  let pendingDetails = null;

  function unlock() {
    markAdminPassedToday();
    modal.classList.remove("is-open");
    if (pendingDetails) {
      pendingDetails.open = true;
      pendingDetails = null;
    }
  }

  function openQuiz(detailsEl) {
    pendingDetails = detailsEl;
    const item = ADMIN_QUIZZES[Math.floor(Math.random() * ADMIN_QUIZZES.length)];
    qEl.textContent = item.q;
    feedbackEl.textContent = "";
    optsEl.innerHTML = "";

    item.opts.forEach((optText, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "quiz-opt";
      btn.textContent = optText;
      btn.addEventListener("click", () => {
        if (idx === item.ans) {
          feedbackEl.style.color = "var(--ok)";
          feedbackEl.textContent = `Respect, Admin. ${item.why}`;
          setTimeout(unlock, 750);
        } else {
          feedbackEl.style.color = "var(--bad)";
          feedbackEl.textContent = "Not quite. Try again, or use the tiny skip button.";
        }
      });
      optsEl.appendChild(btn);
    });

    modal.classList.add("is-open");
  }

  skipBtn.addEventListener("click", unlock);
  modal.addEventListener("click", (e) => {
    if (e.target === modal) {
      modal.classList.remove("is-open");
      pendingDetails = null;
    }
  });

  document.addEventListener("click", (e) => {
    const summary = e.target.closest('details[data-admin-gate="1"] > summary');
    if (!summary) return;
    const details = summary.parentElement;
    if (!details.open && !hasPassedAdminToday()) {
      e.preventDefault();
      openQuiz(details);
    }
  });
}

// External navigation is explicit; do not send referrers or give the destination
// access to the opener. Applies to dynamically rendered diagnostic results too.
export function wireExternalLinks(root = document.querySelector('main')) {
  if (!root) return;
  function mark(a) {
    if (!a?.matches?.('main a[href]') || a.closest('header.site-header, nav')) return;
    let u;
    try { u = new URL(a.getAttribute('href'), location.href); } catch { return; }
    if (!['https:', 'http:'].includes(u.protocol) || u.origin === location.origin) { delete a.dataset.externalLink; delete a.dataset.externalMark; return; }
    const rel = new Set((a.getAttribute('rel') || '').split(/\s+/).filter(Boolean));
    rel.delete('opener'); rel.add('noopener'); rel.add('noreferrer');
    a.setAttribute('rel', [...rel].join(' '));
    a.setAttribute('referrerpolicy','no-referrer');
    const label = a.innerText?.trim();
    const textLink = label && !a.matches('.icon-btn');
    if (textLink) a.dataset.externalLink = u.protocol === 'http:' ? 'http' : 'https';
    else delete a.dataset.externalLink;
    if (textLink && !label.endsWith('↗')) a.dataset.externalMark = 'true';
    else delete a.dataset.externalMark;
    if (!a.title) a.title = u.protocol === 'http:' ? 'External website — unencrypted HTTP' : 'External website: '+u.hostname;
  }
  function scan(node) {
    if (node.nodeType !== 1 && node.nodeType !== 9) return;
    mark(node); node.querySelectorAll?.('a[href]').forEach(mark);
  }
  scan(root);
  const observer = new MutationObserver(records => records.forEach(r => {
    if (r.type === 'attributes') mark(r.target);
    else r.addedNodes.forEach(scan);
  }));
  observer.observe(root,{childList:true,subtree:true,attributes:true,attributeFilter:['href']});
  root.addEventListener('click', e=>mark(e.target.closest?.('a[href]')),true);
  root.addEventListener('auxclick', e=>mark(e.target.closest?.('a[href]')),true);
  return observer;
}

export function rblListingScope(check) {
  const name = `${check?.zone || ""} ${check?.name || ""}`;
  if (/dnsbl-3\.uceprotect\.net|UCEPROTECT Level 3/i.test(name)) return "ASN";
  if (/dnsbl-2\.uceprotect\.net|UCEPROTECT Level 2/i.test(name)) return "Network";
  return /dom/i.test(check?.category || check?.scope || "") ? "Domain" : "IP";
}


// Only presentation is enhanced. Keep the original table and its controls,
// and never duplicate results, filters or any saved analysis data.
export function wireResultPresentation(root) {
  function enhance(table) {
    if (!table.matches('.tool-table') || table.dataset.resultPresentation) return;
    const headers = table.tHead?.rows[0];
    const rows = Array.from(table.tBodies).flatMap(body => Array.from(body.rows));
    if (!headers && (!rows.length || !rows.every(row => row.cells.length === 2 && row.cells[0].tagName === 'TH'))) return;
    if (headers && !headers.cells.length) return;
    table.dataset.resultPresentation = headers ? 'cards' : 'pairs';
    // Explicit roles preserve table semantics in browsers that drop native
    // semantics when CSS changes display from table to block/grid.
    table.setAttribute('role', 'table');
    for (const group of [...table.tBodies, ...(table.tHead ? [table.tHead] : [])]) {
      group.setAttribute('role', 'rowgroup');
      for (const row of group.rows) {
        row.setAttribute('role', 'row');
        for (const cell of row.cells) {
          const isHeader = cell.tagName === 'TH';
          cell.setAttribute('role', isHeader ? (group === table.tHead ? 'columnheader' : 'rowheader') : 'cell');
          if (isHeader && group !== table.tHead) cell.scope = 'row';
          if (headers && group !== table.tHead && cell.colSpan === 1) {
            const label = headers.cells[cell.cellIndex]?.textContent.trim();
            if (label) cell.dataset.columnLabel = label;
          }
        }
      }
    }
  }
  function scan(node) {
    if (node.nodeType !== 1 && node.nodeType !== 9) return;
    if (node.matches?.('.tool-table')) enhance(node);
    node.querySelectorAll?.('.tool-table').forEach(enhance);
  }
  scan(root);
  const observer = new MutationObserver(records => records.forEach(record => record.addedNodes.forEach(scan)));
  observer.observe(root, {childList: true, subtree: true});
  root.addEventListener('click', async event => {
    const button = event.target.closest?.('[data-copy-value]');
    if (!button || !root.contains(button)) return;
    const box = button.closest('.copyable-value');
    const value = box?.querySelector('.copyable-value__text');
    const feedback = box?.querySelector('.copyable-value__feedback');
    if (!value || !feedback) return;
    try {
      await navigator.clipboard.writeText(value.textContent);
      feedback.textContent = 'Copied';
    } catch {
      feedback.textContent = 'Copy unavailable. Select the text to copy manually.';
    }
  });
  return observer;
}
