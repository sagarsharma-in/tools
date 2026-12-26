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

import { renderMailRouting } from "./mail-routing-view.js";

const form = document.getElementById("setup-form");
const setupInput = document.getElementById("setup-input");
const clientSelect = document.getElementById("setup-client-select");
const btn = document.getElementById("setup-btn");
const output = document.getElementById("setup-output");

let activeInput = "";
let lastData = null;
let selectedProvider = null;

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
  const mxList = data.mx || [];
  const firstMxHost = data.mailRouting?.nullMx ? "" : mxList[0] ? mxList[0].split(/\s+/).pop() : "";

  switch (data.profileKey) {
    case "OUTLOOK_PERSONAL":
      return {
        label: "Microsoft Outlook.com (Personal)",
        recommendedProtocol: "Outlook.com account / OAuth2 (Modern Authentication)",
        authNote: "Use automatic Outlook.com setup when supported. For manual IMAP or POP, enable access in Outlook.com Settings > Mail > Forwarding and IMAP. OAuth2 is required; basic authentication is not supported.",
        imapHost: "outlook.office365.com", imapPort: "993 (SSL/TLS)",
        popHost: "outlook.office365.com", popPort: "995 (SSL/TLS)",
        smtpHost: "smtp-mail.outlook.com", smtpPort: "587 (STARTTLS)",
        webmailUrl: "https://outlook.live.com/mail/", resetUrl: "https://account.live.com/password/reset",
        mfaUrl: "https://account.microsoft.com/security",
        docsUrl: "https://support.microsoft.com/en-us/outlook/pop-imap-and-smtp-settings-for-outlook-com",
        tone: "ok",
      };

    case "M365":
      return {
        label: "Microsoft 365 (Exchange Online)",
        recommendedProtocol: "Exchange (OAuth2 / Modern Auth)",
        authNote:
          "Use Microsoft 365 / Exchange sign-in with OAuth2. Your app must support Microsoft sign-in. Ask your administrator whether IMAP or SMTP AUTH is allowed if you need manual setup.",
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
          "Choose Google / OAuth2 in your mail app. If an older app cannot use Google sign-in, an app password may be available when 2-Step Verification and your account policy permit it. Prefer an updated app.",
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
      return {
        label: data.detectedProvider || "Unknown mailbox provider",
        recommendedProtocol: "Mailbox settings not verified",
        authNote: firstMxHost
          ? `MX points to ${firstMxHost}. MX records describe incoming delivery, not client login settings. Ask the mailbox provider for the actual server names, ports and authentication method.`
          : "No supported mailbox provider was identified. Ask your provider for the actual server names, ports and authentication method.",
        imapHost: "Not verified", imapPort: "Not verified",
        smtpHost: "Not verified", smtpPort: "Not verified",
        webmailUrl: null,
        resetUrl: null,
        mfaUrl: null,
        tone: "warn",
      };
    }
  }
}

function getClientSteps(clientKey, profile, data) {
  const email = activeInput.includes("@") ? data.emailExample : "your full email address";
  const pk = data.profileKey;

  if (pk === "CUSTOM_IMAP" || profile.imapHost === "Not verified") {
    return ["Ask the person or company that manages your email which email service you use.", "Ask them for the instructions for your particular phone or computer. Do not enter your password into an unfamiliar website.", "If they give you server settings, use those settings. This tool cannot confirm them from your domain alone."];
  }
  if (pk === "OUTLOOK_PERSONAL") {
    if (["outlook", "apple", "android"].includes(clientKey)) return [
      `Add ${email} using the Outlook.com / personal Microsoft account option in your mail app, or use the official Outlook app.`,
      "Complete the Microsoft account sign-in and MFA if prompted. Do not select a work or school account unless that is your actual account type.",
      "If automatic setup is unavailable, use a client supporting OAuth2 and enable IMAP or POP in Outlook.com settings first."
    ];
    return ["Enable IMAP (or POP if needed) in Outlook.com Settings > Mail > Forwarding and IMAP.",
      `Use ${email} as the username, ${profile.imapHost} on port 993 (SSL/TLS), and ${profile.smtpHost} on port 587 (STARTTLS).`,
      "Select OAuth2 for incoming and outgoing authentication, then complete Microsoft account sign-in."];
  }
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
        : "Enter your email password on the Microsoft sign-in page. If asked to confirm it is you, follow the on-screen instructions. Approve only a request you just started.";

    if (clientKey === "outlook") {
      return [
        `Open Outlook and select Add Account, then enter ${email}.`,
        "Choose Microsoft 365 / Exchange (do not pick manual IMAP/POP).",
        ssoStep,
      ];
    }
    if (clientKey === "apple") {
      return [
        "On iPhone or iPad, open Settings, then Apps > Mail > Mail Accounts > Add Account. On older versions, open Settings > Mail > Accounts. On a Mac, open System Settings > Internet Accounts > Add Account. Choose Microsoft Exchange.",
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
        "Review the permissions on the Google sign-in screen. Allow only the access you expect your chosen mail app to need.",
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
    `Email / Username: ${activeInput.includes("@") ? data.emailExample : "Your full email address"}`,
    `Protocol: ${profile.recommendedProtocol}`,
    `Incoming (IMAP): ${profile.imapHost} — ${profile.imapPort}`,
    `Outgoing (SMTP): ${profile.smtpHost} — ${profile.smtpPort}`,
    profile.popHost ? `Incoming (POP): ${profile.popHost} — ${profile.popPort}` : "",
    profile.webmailUrl ? `Webmail: ${profile.webmailUrl}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

function renderResults(data) {
  if (!data) return;
  const original = data;
  const choices = original.mailRouting?.mixed && !original.mailRouting?.nullMx && original.profileKey === "CUSTOM_IMAP" ? original.mailRouting.providers.filter(p => p.profile !== "CUSTOM_IMAP") : [];
  const chosen = choices[selectedProvider];
  if (chosen) data = {...original, profileKey:chosen.profile, detectedProvider:chosen.name, mx:chosen.records.map(r=>`${r.priority} ${r.host}`)};
  const choiceLabel = p => ({M365:'Outlook (work or school)', GOOGLE:'Gmail / Google Workspace', OUTLOOK_PERSONAL:'Outlook.com (personal)', RACKSPACE:'Rackspace Email (not Hosted Exchange)'})[p.profile] || p.name;
  const choicePanel = choices.length ? `<section class="tool-panel setup-choice"><div class="setup-choice__eyebrow">ONE QUICK QUESTION</div><h3>Where do you normally read your email?</h3><p>We found more than one incoming mail service for this domain. Choose the company that provides your email, not just the app you use. If you are not sure, choose the last option.</p><div class="setup-choice__grid">${choices.map((p,i)=>`<button type="button" class="setup-choice__option" data-provider-choice="${i}" aria-pressed="${chosen===p}"><span class="setup-choice__dot" aria-hidden="true"></span><span><strong>${esc(choiceLabel(p))}</strong><small>${esc(p.profile === "M365" ? "Microsoft 365" : p.profile === "GOOGLE" ? "Google email service" : p.name)}</small></span><span aria-hidden="true">›</span></button>`).join('')}<button type="button" class="setup-choice__option" data-provider-choice="none" aria-pressed="${!chosen}"><span class="setup-choice__dot" aria-hidden="true"></span><span><strong>I am not sure</strong><small>Help me find out safely</small></span><span aria-hidden="true">›</span></button></div>${chosen?'<p class="tool-hint">Showing settings for the service you selected, not a verified mailbox match.</p>':''}</section>` : '';
  const profile = getProviderProfile(data);
  const clientKey = clientSelect?.value || "outlook";
  const clientLabel =
    clientSelect?.options[clientSelect.selectedIndex]?.text || "Mail app";
  const steps = getClientSteps(clientKey, profile, data);

  const isFederated = data.profileKey === "M365" && data.federationType === "Federated" && data.ssoLoginHost !== "login.live.com";
  const federationNote = isFederated
    ? `<div class="alert-box alert-box--warn"><strong>Federated SSO detected:</strong> Sign-ins for <code>${esc(data.domain)}</code> redirect to <code>${esc(data.ssoLoginHost || "an external Identity Provider")}</code>. Password resets and MFA may be managed by your company IdP (such as Okta, Duo, or ADFS) instead of standard Microsoft pages.</div>`
    : "";

  const linksHtml = [
    profile.webmailUrl
      ? `<a class="act-btn act-btn--primary" href="${safeHref(profile.webmailUrl)}" target="_blank" rel="noopener noreferrer">Read email in your browser &rarr;</a>`
      : "",
    profile.resetUrl
      ? `<a class="act-btn" href="${safeHref(profile.resetUrl)}" target="_blank" rel="noopener noreferrer">Reset password</a>`
      : "",
    profile.mfaUrl
      ? `<a class="act-btn" href="${safeHref(profile.mfaUrl)}" target="_blank" rel="noopener noreferrer">Sign-in security</a>`
      : "",
    profile.docsUrl ? `<a class="act-btn" href="${safeHref(profile.docsUrl)}" target="_blank" rel="noopener noreferrer">Official settings</a>` : "",
    `<a class="act-btn" href="/tools/ports">Test TLS ports</a>`,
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
      Setup guidance for ${esc(activeInput.includes("@") ? data.emailExample : data.domain)}
      <span class="badge badge--info">${esc(profile.label)}</span>
    </h2>

    ${choicePanel}
    ${federationNote}
    <p class="tool-hint">Provider detection is based on public DNS and known service domains. Confirm mailbox-specific settings and authentication with your provider or administrator.</p>

    <div class="tool-panel">
      <h3 class="res-title" style="margin-top:0; font-size:1.1rem;">
        Step-by-step for ${esc(clientLabel)}
      </h3>
      <ol class="step-list">
        ${steps.map((s) => `<li>${esc(s)}</li>`).join("")}
        <li>When setup is complete, send a short test email and check that you can receive a reply.</li>
      </ol>
      ${profile.webmailUrl ? `<div class="act-row"><a class="act-btn act-btn--primary" href="${safeHref(profile.webmailUrl)}" target="_blank" rel="noopener noreferrer">Read email in your browser &rarr;</a></div>` : ""}
    </div>

    <div class="tool-panel setup-help">
      <h3 class="res-title" style="margin-top:0">Having trouble?</h3>
      <p>Choose the problem that matches what you see on your screen.</p>
      <details><summary>My password is not working</summary><p>${profile.webmailUrl ? `First, try signing in to <a href="${safeHref(profile.webmailUrl)}" target="_blank" rel="noopener noreferrer">your email in a browser</a>.` : "First, ask your email provider for the correct website to read your email."} If that does not work, use the provider's password recovery or contact your administrator. If it works in a browser but not in the app, check that you chose the right account type. Some apps need a separate app password or a newer sign-in method.</p></details>
      <details><summary>I am not receiving a verification code</summary><p>Check whether the sign-in page offers another verification method you have already set up. Check your phone's internet connection and notifications. If you no longer have access to the old phone or method, contact your email provider or administrator. Never share a verification code with anyone.</p></details>
      <details><summary>I can receive email but cannot send</summary><p>Try sending a short test message from your email provider's website. If it works there, check the outgoing server and sign-in settings in your app. If it fails there too, copy the exact error and contact your email provider.</p></details>
      <details><summary>I can send email but cannot receive</summary><p>Send a test message to yourself and check your inbox and junk folder on your provider's website. If it appears there but not in the app, check that the app is connected to the internet and syncing the correct account.</p></details>
      <details><summary>I changed my password or got a new phone</summary><p>Open the email app and follow any new sign-in prompt. If it still does not work, ask your provider for help. Do not remove an old account until you know your messages, contacts and calendars are backed up; some older accounts store messages only on the device.</p></details>
    </div>
    <details class="tech-box setup-manual">
      <summary>Manual server settings and account links (advanced)</summary>
    <div class="cards-grid">
      <div class="status-card ${toneCls}">
        <div>
          <div class="status-card__label">${chosen ? "Selected email service" : "Detected provider"}</div>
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
          ${profile.popHost ? `<p class="status-card__text">POP: ${esc(profile.popHost)} — ${esc(profile.popPort)}</p>` : ""}
          <p class="status-card__text">Username: <code>${esc(activeInput.includes("@") ? data.emailExample : "Your full email address")}</code></p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Outgoing server (SMTP)</div>
          <div class="status-card__value">${esc(profile.smtpHost)}</div>
          <div class="callout-code">Port: ${esc(profile.smtpPort)}</div>
          <p class="status-card__text">${profile.smtpHost === "Not verified" ? "Confirm authentication with your provider." : data.profileKey === "OUTLOOK_PERSONAL" || data.profileKey === "M365" ? "Requires OAuth2 / Modern Authentication." : "Requires provider-supported authentication."}</p>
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

    </details>

    <details class="tech-box" data-admin-gate="1">
      <summary>Detection signals (MX, Autodiscover &amp; Microsoft realm)</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Domain inspected<small>Extracted from input</small></th>
              <td><strong>${esc(data.domain)}</strong> (Detected profile: <code>${esc(original.profileKey)}</code>)</td>
            </tr>
            <tr>
              <th>Email provider match<small>MX fingerprint</small></th>
              <td>${esc(original.detectedProvider || "Unknown")}</td>
            </tr>
            <tr>
              <th>MX records<small>Incoming mail exchangers</small></th>
              <td>${renderMailRouting(original.mailRouting) || formatList(original.mx, "No MX records found")}</td>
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

  output.querySelectorAll('[data-provider-choice]').forEach(button => button.addEventListener('click', () => {
    selectedProvider = button.dataset.providerChoice === 'none' ? null : Number(button.dataset.providerChoice);
    renderResults(original);
    output.querySelector(`[data-provider-choice="${selectedProvider === null ? 'none' : selectedProvider}"]`)?.focus({preventScroll:true});
  }));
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
  setTabCache("mail-app-setup-v2", lastData.domain, lastData, {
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

  selectedProvider = null;
  btn.disabled = true;
  btn.textContent = "Detecting...";
  output.innerHTML = "";

  try {
    const res = await fetch(
      `${API_BASE}/api/client-setup?input=${encodeURIComponent(dom)}`
    );
    const data = await res.json();

    if (data.error) {
      output.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      lastData = null;
      activeInput = "";
      return;
    }

    activeInput = normalized;
    lastData = { ...data, emailExample: normalized.includes("@") ? normalized : `user@${dom}` };
    renderResults(lastData);
    saveCurrentCache();
  } catch {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the setup lookup API. Make sure the tools worker is running.</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = "Show me how to set up email";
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
    selectedProvider = null;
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
  if (dom) {
    rememberDomain(dom);
    if (urlDom.includes("@")) setQueryParam("domain", dom);
  }
}

const currentDom = extractDomain(urlDom) || getSavedDomain();
const cached = currentDom ? getTabCache("mail-app-setup-v2", currentDom) : null;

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
