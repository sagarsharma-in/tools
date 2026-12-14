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

const form = document.getElementById("setup-form");
const setupInput = document.getElementById("setup-input");
const clientSelect = document.getElementById("setup-client-select");
const btn = document.getElementById("setup-btn");
const output = document.getElementById("setup-output");

let activeInput = "";
let lastData = null;

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function normalizeInput(raw) {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) return "";
  if (trimmed.includes("@")) {
    const [local, host] = trimmed.split("@");
    const dom = cleanDomain(host);
    return local && dom ? `${local}@${dom}` : dom;
  }
  return cleanDomain(trimmed);
}

function extractDomain(raw) {
  const val = normalizeInput(raw);
  if (!val) return "";
  return val.includes("@") ? val.split("@").pop() : val;
}

function getZohoTld(mxList) {
  const joined = (mxList || []).join(" ").toLowerCase();
  if (joined.includes("zoho.in")) return "in";
  if (joined.includes("zoho.eu")) return "eu";
  if (joined.includes("zoho.com.au")) return "com.au";
  if (joined.includes("zoho.jp")) return "jp";
  return "com";
}

function getIonosTld(mxList) {
  const joined = (mxList || []).join(" ").toLowerCase();
  if (joined.includes(".co.uk")) return "co.uk";
  if (joined.includes(".de")) return "de";
  return "com";
}

function getProviderProfile(data) {
  const dom = data.domain;
  const mxList = data.mx || [];
  const firstMxHost = mxList[0] ? mxList[0].split(/\s+/).pop() : "";

  switch (data.profileKey) {
    case "M365":
      return {
        label: "Microsoft 365 (Exchange Online)",
        recommendedProtocol: "Exchange (OAuth2 / Modern Auth)",
        authNote:
          "Use Microsoft 365 / Exchange sign-in with OAuth2. Basic IMAP/SMTP passwords are disabled on most tenants.",
        imapHost: "outlook.office365.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtp.office365.com",
        smtpPort: "587 (STARTTLS)",
        webmailUrl: "https://outlook.office.com",
        resetUrl: "https://passwordreset.microsoftonline.com",
        mfaUrl: "https://mysignins.microsoft.com/security-info",
        tone: "ok",
      };

    case "GOOGLE":
      return {
        label: "Google Workspace / Gmail",
        recommendedProtocol: "Google OAuth2 (Sign in with Google)",
        authNote:
          "Choose Google / OAuth2 in your mail app. Older apps without OAuth2 require a 16-character Google App Password (with 2-Step Verification turned on).",
        imapHost: "imap.gmail.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtp.gmail.com",
        smtpPort: "465 (SSL/TLS) or 587 (STARTTLS)",
        webmailUrl: "https://mail.google.com",
        resetUrl: "https://accounts.google.com/signin/recovery",
        mfaUrl: "https://myaccount.google.com/security",
        tone: "ok",
      };

    case "ZOHO": {
      const tld = getZohoTld(mxList);
      return {
        label: `Zoho Mail (.${tld})`,
        recommendedProtocol: "IMAP + SMTP (App Password if MFA enabled)",
        authNote:
          "Enable IMAP access inside Zoho Mail settings first. If 2FA is active, generate an App-Specific Password in Zoho Accounts.",
        imapHost: `imappro.zoho.${tld}`,
        imapPort: "993 (SSL/TLS)",
        smtpHost: `smtppro.zoho.${tld}`,
        smtpPort: "465 (SSL/TLS) or 587 (STARTTLS)",
        webmailUrl: `https://mail.zoho.${tld}`,
        resetUrl: `https://accounts.zoho.${tld}/password`,
        mfaUrl: `https://accounts.zoho.${tld}/home#multiTFA/modes`,
        tone: "ok",
      };
    }

    case "PROTON":
      return {
        label: "Proton Mail",
        recommendedProtocol: "Proton Mail App (Mobile) / Proton Bridge (Desktop)",
        authNote:
          "Because Proton Mail is end-to-end encrypted, standard IMAP/SMTP only works on desktop via the local Proton Mail Bridge app (127.0.0.1). On iOS and Android, use the official Proton Mail app.",
        imapHost: "127.0.0.1 (via Proton Mail Bridge)",
        imapPort: "1143 (STARTTLS)",
        smtpHost: "127.0.0.1 (via Proton Mail Bridge)",
        smtpPort: "1025 (STARTTLS)",
        webmailUrl: "https://mail.proton.me",
        resetUrl: "https://account.proton.me/reset-password",
        mfaUrl: "https://account.proton.me/u/0/mail/account-password",
        tone: "accent",
      };

    case "FASTMAIL":
      return {
        label: "Fastmail",
        recommendedProtocol: "IMAP + SMTP (App Password required)",
        authNote:
          "Fastmail requires an App Password (not your main login password) for third-party mail clients.",
        imapHost: "imap.fastmail.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtp.fastmail.com",
        smtpPort: "465 (SSL/TLS)",
        webmailUrl: "https://app.fastmail.com",
        resetUrl: "https://app.fastmail.com/forgot/",
        mfaUrl: "https://app.fastmail.com/settings/security/apps",
        tone: "ok",
      };

    case "TITAN":
      return {
        label: "Titan Email",
        recommendedProtocol: "IMAP + SMTP (TLS)",
        authNote:
          "Enable 'Third-party email access' in Titan Webmail settings before connecting Outlook, Apple Mail, or Thunderbird.",
        imapHost: "imap.titan.email",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtp.titan.email",
        smtpPort: "465 (SSL/TLS)",
        webmailUrl: "https://app.titan.email",
        resetUrl: "https://app.titan.email",
        mfaUrl: "https://app.titan.email",
        tone: "ok",
      };

    case "RACKSPACE":
      return {
        label: "Rackspace Email",
        recommendedProtocol: "IMAP + SMTP (SSL/TLS)",
        authNote:
          "Use your full email address as the username. If this domain uses Rackspace Hosted Exchange, choose Exchange in Outlook/Apple Mail instead of IMAP.",
        imapHost: "secure.emailsrvr.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "secure.emailsrvr.com",
        smtpPort: "465 (SSL/TLS)",
        webmailUrl: "https://apps.rackspace.com",
        resetUrl: "https://emailhelp.rackspace.com",
        mfaUrl: "https://apps.rackspace.com",
        tone: "ok",
      };

    case "GODADDY":
      return {
        label: "GoDaddy Workspace Email",
        recommendedProtocol: "IMAP + SMTP (SSL/TLS)",
        authNote:
          "Applies to legacy GoDaddy Workspace Mail (secureserver.net). If your mailbox was migrated to GoDaddy Microsoft 365, sign in with Exchange instead.",
        imapHost: "imap.secureserver.net",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtpout.secureserver.net",
        smtpPort: "465 (SSL/TLS)",
        webmailUrl: "https://email.godaddy.com",
        resetUrl: "https://sso.godaddy.com/account/reset",
        mfaUrl: "https://account.godaddy.com/security",
        tone: "ok",
      };

    case "NAMECHEAP":
      return {
        label: "Namecheap Private Email",
        recommendedProtocol: "IMAP + SMTP (SSL/TLS)",
        authNote:
          "Use your full email address as the username for both incoming and outgoing servers.",
        imapHost: "mail.privateemail.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "mail.privateemail.com",
        smtpPort: "465 (SSL/TLS) or 587 (STARTTLS)",
        webmailUrl: "https://privateemail.com",
        resetUrl: "https://ap.www.namecheap.com",
        mfaUrl: "https://privateemail.com",
        tone: "ok",
      };

    case "IONOS": {
      const tld = getIonosTld(mxList);
      return {
        label: `IONOS Mail (.${tld})`,
        recommendedProtocol: "IMAP + SMTP (TLS)",
        authNote:
          "Use your full email address as the username and require SMTP authentication for outgoing mail.",
        imapHost: `imap.ionos.${tld}`,
        imapPort: "993 (SSL/TLS)",
        smtpHost: `smtp.ionos.${tld}`,
        smtpPort: "587 (STARTTLS)",
        webmailUrl: `https://mail.ionos.${tld}`,
        resetUrl: `https://my.ionos.${tld}`,
        mfaUrl: `https://my.ionos.${tld}/security`,
        tone: "ok",
      };
    }

    case "HOSTINGER":
      return {
        label: "Hostinger Email",
        recommendedProtocol: "IMAP + SMTP (SSL/TLS)",
        authNote:
          "Use your full email address as the username. Passwords are managed inside Hostinger hPanel.",
        imapHost: "imap.hostinger.com",
        imapPort: "993 (SSL/TLS)",
        smtpHost: "smtp.hostinger.com",
        smtpPort: "465 (SSL/TLS)",
        webmailUrl: "https://mail.hostinger.com",
        resetUrl: "https://hpanel.hostinger.com",
        mfaUrl: "https://hpanel.hostinger.com",
        tone: "ok",
      };

    default: {
      const guessHost = `mail.${dom}`;
      return {
        label: data.detectedProvider || "Custom / Hosted IMAP",
        recommendedProtocol: "IMAP + SMTP (verify host with Ports tool)",
        authNote:
          firstMxHost
            ? `Exact hostnames depend on your mail host (MX points to ${firstMxHost}). Try ${guessHost} or test live TLS ports using the Ports & TLS tool.`
            : "No standard cloud mail provider was detected from MX records. Confirm exact server names with your hosting provider.",
        imapHost: guessHost,
        imapPort: "993 (SSL/TLS)",
        smtpHost: guessHost,
        smtpPort: "465 (SSL/TLS) or 587 (STARTTLS)",
        webmailUrl: `https://webmail.${dom}`,
        resetUrl: null,
        mfaUrl: null,
        tone: "warn",
      };
    }
  }
}

function getClientSteps(clientKey, profile, data) {
  const email = data.emailExample;
  const pk = data.profileKey;

  if (pk === "PROTON") {
    if (clientKey === "apple" || clientKey === "android") {
      return [
        "Download the official Proton Mail app from the App Store or Google Play (native Apple Mail and Gmail apps cannot decrypt Proton Mail).",
        `Sign in with ${email}, your Proton password, and your 2FA code.`,
        "Enable push notifications and Face ID / biometric lock inside Proton Mail settings.",
      ];
    }
    return [
      "Install and open Proton Mail Bridge on your computer (requires a paid Proton plan).",
      `Sign in to Bridge with ${email} to generate your local Bridge password.`,
      `Add an IMAP account in your mail app using ${profile.imapHost} (port ${profile.imapPort}) for incoming and ${profile.smtpHost} (port ${profile.smtpPort}) for outgoing, with the Bridge password.`,
    ];
  }

  if (pk === "M365") {
    const ssoStep =
      data.federationType === "Federated" && data.ssoLoginHost
        ? `When redirected to your company SSO page (${data.ssoLoginHost}), sign in with your corporate credentials and approve MFA.`
        : "Complete the Microsoft sign-in prompt and approve the Microsoft Authenticator / MFA request.";

    if (clientKey === "outlook") {
      return [
        `Open Outlook and select Add Account, then enter ${email}.`,
        "Choose Microsoft 365 / Exchange (do not pick manual IMAP/POP).",
        ssoStep,
      ];
    }
    if (clientKey === "apple") {
      return [
        "Open Settings → Mail (or Apps → Mail) → Mail Accounts → Add Account → Microsoft Exchange.",
        `Enter ${email}, tap Next, and select Sign In (instead of Configure Manually).`,
        ssoStep,
      ];
    }
    if (clientKey === "thunderbird") {
      return [
        `Open Account Settings → Add Mail Account, enter ${email}, and click Configure Manually if needed.`,
        `Set Incoming IMAP to ${profile.imapHost} (port 993, SSL/TLS, Authentication: OAuth2) and Outgoing SMTP to ${profile.smtpHost} (port 587, STARTTLS, Authentication: OAuth2).`,
        "Sign in via the Microsoft OAuth2 popup (IMAP/SMTP AUTH must be enabled for your mailbox by your M365 admin).",
      ];
    }
    if (clientKey === "android") {
      return [
        "Install Microsoft Outlook for Android (recommended) or open Gmail → Add account → Exchange and Office 365.",
        `Enter ${email} and follow the Microsoft sign-in screen.`,
        ssoStep,
      ];
    }
  }

  if (pk === "GOOGLE") {
    if (clientKey === "outlook" || clientKey === "apple" || clientKey === "android") {
      return [
        `Open your mail app's Add Account menu and choose Google.`,
        `Sign in with ${email} through the Google OAuth2 browser prompt and complete 2-Step Verification.`,
        "Grant mail, calendar, and contacts permissions when prompted.",
      ];
    }
    if (clientKey === "thunderbird") {
      return [
        `Open Account Settings → Add Mail Account and enter ${email}.`,
        `Confirm Incoming IMAP is ${profile.imapHost} (993 SSL/TLS) and Outgoing SMTP is ${profile.smtpHost} (465 SSL/TLS), both set to OAuth2.`,
        "Complete the Google sign-in popup to authorize Thunderbird.",
      ];
    }
  }

  // Standard IMAP / SMTP flow across clients
  const clientLabels = {
    outlook: "Outlook (Add Account → Advanced / IMAP)",
    apple: "Apple Mail (Add Account → Other → Add Mail Account)",
    thunderbird: "Thunderbird (Account Settings → Add Mail Account → Configure Manually)",
    android: "Gmail / Android Mail (Add account → Other → IMAP)",
    generic: "your IMAP/SMTP mail client",
  };

  return [
    `Open ${clientLabels[clientKey] || clientLabels.generic} and enter ${email} as both your email address and username.`,
    `Incoming (IMAP): Server ${profile.imapHost}, Port ${profile.imapPort}.`,
    `Outgoing (SMTP): Server ${profile.smtpHost}, Port ${profile.smtpPort}, with SMTP authentication enabled.`,
    profile.authNote,
  ];
}

function buildCopyText(data, profile) {
  return [
    `Provider: ${profile.label}`,
    `Email / Username: ${data.emailExample}`,
    `Protocol: ${profile.recommendedProtocol}`,
    `Incoming (IMAP): ${profile.imapHost} — ${profile.imapPort}`,
    `Outgoing (SMTP): ${profile.smtpHost} — ${profile.smtpPort}`,
    profile.webmailUrl ? `Webmail: ${profile.webmailUrl}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

function renderResults(data) {
  if (!data) return;

  const profile = getProviderProfile(data);
  const clientKey = clientSelect?.value || "outlook";
  const clientLabel =
    clientSelect?.options[clientSelect.selectedIndex]?.text || "Mail app";
  const steps = getClientSteps(clientKey, profile, data);

  const isFederated = data.federationType === "Federated";
  const federationNote = isFederated
    ? `<div class="alert-box alert-box--warn"><strong>Federated SSO detected:</strong> Sign-ins for <code>${esc(data.domain)}</code> redirect to <code>${esc(data.ssoLoginHost || "an external Identity Provider")}</code>. Password resets and MFA may be managed by your company IdP (such as Okta, Duo, or ADFS) instead of standard Microsoft pages.</div>`
    : "";

  const linksHtml = [
    profile.webmailUrl
      ? `<a class="act-btn act-btn--primary" href="${safeHref(profile.webmailUrl)}" target="_blank" rel="noopener">Open webmail &rarr;</a>`
      : "",
    profile.resetUrl
      ? `<a class="act-btn" href="${safeHref(profile.resetUrl)}" target="_blank" rel="noopener">Reset password</a>`
      : "",
    profile.mfaUrl
      ? `<a class="act-btn" href="${safeHref(profile.mfaUrl)}" target="_blank" rel="noopener">MFA / Security</a>`
      : "",
    `<a class="act-btn" href="/tools/ports?domain=${encodeURIComponent(data.domain)}">Test TLS ports</a>`,
  ]
    .filter(Boolean)
    .join("");

  const toneCls =
    profile.tone === "ok"
      ? "status-card--ok"
      : profile.tone === "warn"
      ? "status-card--warn"
      : "status-card--accent";

  output.innerHTML = `
    <h2 class="res-title">
      Setup settings for ${esc(data.emailExample)}
      <span class="badge badge--info">${esc(profile.label)}</span>
    </h2>

    ${federationNote}

    <div class="cards-grid">
      <div class="status-card ${toneCls}">
        <div>
          <div class="status-card__label">Detected provider</div>
          <div class="status-card__value status-card__value--accent">${esc(profile.label)}</div>
          <p class="status-card__text">${esc(profile.recommendedProtocol)}</p>
        </div>
        <div class="act-row">
          <button type="button" class="act-btn act-btn--primary" id="setup-copy-btn">Copy settings</button>
          <span id="setup-copy-status" style="font-size:0.8rem; color:var(--ok); font-weight:600; align-self:center;"></span>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Incoming server (IMAP)</div>
          <div class="status-card__value">${esc(profile.imapHost)}</div>
          <div class="callout-code">Port: ${esc(profile.imapPort)}</div>
          <p class="status-card__text">Username: <code>${esc(data.emailExample)}</code></p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Outgoing server (SMTP)</div>
          <div class="status-card__value">${esc(profile.smtpHost)}</div>
          <div class="callout-code">Port: ${esc(profile.smtpPort)}</div>
          <p class="status-card__text">Requires authentication with your email credentials.</p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Webmail, password &amp; MFA</div>
          <p class="status-card__text" style="margin-top:0;">${esc(profile.authNote)}</p>
        </div>
        <div class="act-row">${linksHtml}</div>
      </div>
    </div>

    <div class="tool-panel">
      <h3 class="res-title" style="margin-top:0; font-size:1.1rem;">
        Step-by-step for ${esc(clientLabel)}
      </h3>
      <ol class="step-list">
        ${steps.map((s) => `<li>${esc(s)}</li>`).join("")}
      </ol>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>Detection signals (MX, Autodiscover &amp; Microsoft realm)</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Domain inspected<small>Extracted from input</small></th>
              <td><strong>${esc(data.domain)}</strong> (Profile: <code>${esc(data.profileKey)}</code>)</td>
            </tr>
            <tr>
              <th>Email provider match<small>MX fingerprint</small></th>
              <td>${esc(data.detectedProvider || "Unknown")}</td>
            </tr>
            <tr>
              <th>MX records<small>Incoming mail exchangers</small></th>
              <td>${formatList(data.mx, "No MX records found")}</td>
            </tr>
            <tr>
              <th>Autodiscover (CNAME / SRV)<small>Automatic client config</small></th>
              <td>${formatList(data.autodiscover, "No Autodiscover CNAME or SRV found")}</td>
            </tr>
            <tr>
              <th>Microsoft GetUserRealm<small>Entra ID / Federation status</small></th>
              <td>
                <div class="mono-line"><strong>Namespace type:</strong> ${esc(data.federationType || "None")}</div>
                ${data.ssoLoginHost ? `<div class="mono-line"><strong>SSO Auth host:</strong> ${esc(data.ssoLoginHost)}</div>` : ""}
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  `;

  const copyBtn = output.querySelector("#setup-copy-btn");
  const copyStatus = output.querySelector("#setup-copy-status");
  copyBtn?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(buildCopyText(data, profile));
      if (copyStatus) {
        copyStatus.textContent = "Copied!";
        setTimeout(() => {
          copyStatus.textContent = "";
        }, 1800);
      }
    } catch {
      if (copyStatus) copyStatus.textContent = "Copy failed";
    }
  });
}

function saveCurrentCache() {
  if (!lastData || !activeInput) return;
  setTabCache("mail-app-setup", lastData.domain, lastData, {
    rawInput: activeInput,
    client: clientSelect?.value || "outlook",
  });
}

async function runSetupLookup(rawVal) {
  const normalized = normalizeInput(rawVal);
  if (!normalized) return;

  const dom = extractDomain(normalized);
  setupInput.value = normalized;
  if (dom) rememberDomain(dom);

  btn.disabled = true;
  btn.textContent = "Detecting...";
  output.innerHTML = "";

  try {
    const res = await fetch(
      `${API_BASE}/api/client-setup?input=${encodeURIComponent(normalized)}`
    );
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      lastData = null;
      activeInput = "";
      return;
    }

    activeInput = normalized;
    lastData = data;
    renderResults(data);
    saveCurrentCache();
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the setup lookup API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Get setup settings";
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  runSetupLookup(setupInput.value);
});

setupInput?.addEventListener("input", () => {
  if (activeInput && normalizeInput(setupInput.value) !== activeInput) {
    output.innerHTML = "";
    activeInput = "";
    lastData = null;
  }
});

clientSelect?.addEventListener("change", () => {
  if (lastData) {
    renderResults(lastData);
    saveCurrentCache();
  }
});

// Restore from URL param, active tab domain, or tab cache
const urlDom = normalizeInput(getQueryParam("domain"));
const autorun = getQueryParam("autorun") === "1";
if (autorun) setQueryParam("autorun", "");

if (urlDom) {
  const dom = extractDomain(urlDom);
  if (dom) rememberDomain(dom);
}

const currentDom = extractDomain(urlDom) || getSavedDomain();
const cached = currentDom ? getTabCache("mail-app-setup", currentDom) : null;

if (cached && cached.data) {
  setupInput.value = cached.meta?.rawInput || cached.target;
  if (cached.meta?.client && clientSelect) clientSelect.value = cached.meta.client;
  activeInput = setupInput.value;
  lastData = cached.data;
  renderResults(lastData);
} else if (urlDom || currentDom) {
  setupInput.value = urlDom || currentDom;
  if (autorun || urlDom) runSetupLookup(setupInput.value);
}