import { classifyIp } from "./ip-registry-record.js";
import { rblListingScope, API_BASE, esc, getTabCache, setTabCache } from "../client.js";

const form = document.getElementById("bounce-form");
const input = document.getElementById("bounce-input");
const sampleBtn = document.getElementById("bounce-sample-btn");
const clearBtn = document.getElementById("bounce-clear-btn");
const output = document.getElementById("bounce-output");

let activeRaw = "";

const SAMPLE_NDR = `Delivery has failed to these recipients or groups:

billing@client-company.example
Your message wasn't delivered because the recipient's email provider rejected it.

Diagnostic information for administrators:
Generating server: PH0PR12MB5432.namprd12.prod.outlook.com
Receiving server: mx.google.com (142.250.153.27)

billing@client-company.example
Remote server returned '550-5.7.26 This mail has been blocked because the sender is unauthenticated. 550-5.7.26 Gmail requires all senders to authenticate with either SPF or DKIM. 550 5.7.26 Authentication results: DKIM = did not pass SPF [alerts.contoso.example] with ip: [198.51.100.42] = did not pass.'

Original message headers:
Return-Path: <noreply@alerts.contoso.example>
From: "Billing Alerts" <noreply@alerts.contoso.example>
To: billing@client-company.example
Subject: Monthly statement ready`;

function safeHref(url) {
  return /^https?:\/\//i.test(String(url || "")) ? esc(url) : "#";
}

function isPrivateIp(ip) {
  const parsed = classifyIp(ip);
  return !parsed || parsed.local;
}

function extractArtifacts(text) {
  const diagnosticText = text.split(/(?:^|\n)\s*(?:Original message headers|Original message)\s*:/i)[0];
  const smtpMatch = diagnosticText.match(/\b([45]\d{2})(?:[\s-]|$)/);
  const enhancedMatch = diagnosticText.match(/\b([45]\.\d{1,3}\.\d{1,3})\b/);

  const smtpCode = smtpMatch ? smtpMatch[1] : "";
  const enhancedCode = enhancedMatch ? enhancedMatch[1] : "";

  // Extract unique email addresses
  const emailMatches = text.match(/[\w.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
  const emails = [...new Set(emailMatches.map((e) => e.toLowerCase()))];

  // Try to identify sender vs recipient from common NDR headers
  const fromMatch = text.match(/(?:^|\n)\s*(?:From|Return-Path)\s*:\s*[^\n]*?([\w.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/i);
  const toMatch = text.match(/(?:^|\n)\s*(?:Final-Recipient|Original-Recipient|To)\s*:\s*[^\n]*?([\w.+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/i);

  const senderEmail = fromMatch ? fromMatch[1].toLowerCase() : "";
  const recipientEmail = toMatch
    ? toMatch[1].toLowerCase()
    : emails.find((e) => e !== senderEmail) || emails[0] || "";

  const senderDomain = senderEmail ? senderEmail.split("@").pop() : "";
  const recipientDomain = recipientEmail ? recipientEmail.split("@").pop() : "";

  // Extract valid public IPv4 addresses
  const rawIps = text.match(/\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/g) || [];
  const publicIps = [...new Set(rawIps)].filter((ip) => !isPrivateIp(ip));

  // Prefer IP explicitly tied to sender/client/ip: if present
  const senderIpMatch = text.match(/(?:with\s+ip|client-ip|connecting\s+ip|sending\s+ip|ip\s*[:=])\s*\[?((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\]?/i);
  const primaryIp =
    (senderIpMatch && !isPrivateIp(senderIpMatch[1]) ? senderIpMatch[1] : "") ||
    publicIps[0] ||
    "";

  // Extract diagnostic line
  const diagMatch =
    text.match(/Remote server returned\s*'([^']+)'/i) ||
    text.match(/Diagnostic-Code\s*:\s*([^\n]+(?:\n[ \t]+[^\n]+)*)/i) ||
    text.match(/(?:^|\n)([^\n]*\b[45]\d{2}[\s-][45]\.\d{1,3}\.\d{1,3}[^\n]*)/);
  const diagnosticLine = diagMatch ? diagMatch[1].replace(/\s+/g, " ").trim() : "";

  // Identify mail system involved
  let provider = "Generic SMTP Server";
  if (/protection\.outlook\.com|prod\.outlook\.com|namprd\d+|eurprd\d+|exchangelabs|microsoft/i.test(text)) {
    provider = "Microsoft 365 / Exchange Online";
  } else if (/mx\.google\.com|gmail|googlemail|gsmtp/i.test(text)) {
    provider = "Google Workspace / Gmail";
  } else if (/pphosted\.com|proofpoint/i.test(text)) {
    provider = "Proofpoint Email Security";
  } else if (/mimecast/i.test(text)) {
    provider = "Mimecast Email Security";
  } else if (/barracuda/i.test(text)) {
    provider = "Barracuda Email Security";
  } else if (/yahoodns|yahoo\.com|aol\.com/i.test(text)) {
    provider = "Yahoo / AOL Mail";
  } else if (/zoho\.(com|in|eu)/i.test(text)) {
    provider = "Zoho Mail";
  } else if (/amazonses|amazonaws/i.test(text)) {
    provider = "Amazon SES";
  }

  return {
    smtpCode,
    enhancedCode,
    emails,
    senderEmail,
    recipientEmail,
    senderDomain,
    recipientDomain,
    publicIps,
    primaryIp,
    diagnosticLine,
    provider,
  };
}

function classifyBounce(text, info) {
  text = (info.diagnosticLine || text.split(/(?:^|\n)\s*(?:Original message headers|Original message)\s*:/i)[0]);
  const code = info.enhancedCode;
  const smtp = info.smtpCode;
  const isTemp = smtp.startsWith("4") || code.startsWith("4.");
  const severity = isTemp ? "Temporary deferral (4xx)" : smtp.startsWith("5") || code.startsWith("5.") ? "Permanent bounce (5xx)" : "Unclassified error";
  const tone = isTemp ? "warn" : "bad";

  // Exchange Online recipient restrictions take precedence over generic authentication keywords.
  if (["5.7.12", "5.7.124", "5.7.133", "5.7.134", "5.7.135", "5.7.136"].includes(code) && /Microsoft 365|Exchange/i.test(info.provider)) {
    const group = ["5.7.124", "5.7.133"].includes(code);
    return {
      severity, tone, category: "Recipient delivery restrictions",
      title: code === "5.7.124" ? "Sender is not on the group's allowed senders list" : "Recipient does not accept this sender",
      summary: group ? "The recipient group restricts who can send to it. This is a recipient-side permission issue, not proof of an SPF, DKIM or DMARC failure." : "The recipient is configured to reject senders who are not recognized as internal. This does not establish a DNS authentication failure.",
      steps: ["Contact the recipient or their email administrator and provide the exact bounce code.", group ? "Recipient administrator: review the group's Delivery management settings in Exchange admin center > Recipients > Groups. Allow only the senders required by policy." : "Recipient administrator: review the recipient's message delivery restrictions and internal authentication requirement.", "If the sender should be internal, inspect the mail route and connectors before changing recipient restrictions. Do not disable security settings just to make the message pass."]
    };
  }

  // 1. SPF / DKIM / DMARC authentication failure
  if (
    ["5.7.26", "5.7.515", "5.7.23", "5.7.24", "5.7.27"].includes(code) ||
    /(unauthenticated|dmarc|spf\s+fail|dkim\s+fail|failed\s+dmarc|requires\s+all\s+senders\s+to\s+authenticate|compauth|spf\s*\[.*did not pass)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Authentication (SPF / DKIM / DMARC)",
      title: "Blocked due to missing or failing email authentication",
      summary:
        "The receiving mail server rejected this email because it could not verify that your sending server is authorized via SPF, DKIM, or DMARC alignment.",
      steps: [
        "Run the SPF check tool on the sending domain to verify the sending server IP or include: mechanism is authorized and stays within the 10-lookup limit.",
        "Confirm DKIM signing is enabled in your email provider's admin console and verify the selector with the DKIM check tool.",
        "If DMARC failed, check that either SPF (Return-Path domain) or DKIM (d= domain) aligns with the visible From: domain.",
        "Send a quick test message through the Live Email Test tool to inspect real-time SPF, DKIM, and DMARC verdicts.",
      ],
    };
  }

  // 2. IP / Domain Blacklist or Reputation Block
  if (
    ["5.7.606", "5.7.511", "5.7.512", "5.7.708", "5.7.1"].includes(code) &&
    /(blacklist|blocklist|rbl|spamhaus|barracuda|proofpoint|sorbs|banned\s+sending\s+ip|reputation|access\s+denied.*ip|delist|poor\s+reputation|s3150|s3140)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Blacklist / IP Reputation",
      title: "Sending IP or domain is blocked by a reputation list",
      summary:
        "The recipient's mail gateway rejected the message because the sending IP address or domain has a poor reputation or appears on an anti-spam blocklist (RBL).",
      steps: [
        "Click the quick blacklist check button below (or open the full Blacklist tool) to see which RBLs list the sending IP or domain.",
        "Before requesting delisting, check sent logs and compromised accounts to ensure no spam or bulk abuse is still leaving that IP.",
        "For Microsoft 365 blocks (5.7.606 / S3150), submit the sending IP at sender.office.com.",
        "Ensure the sending IP has a valid forward-confirmed reverse DNS (PTR) record matching its HELO/EHLO hostname.",
      ],
    };
  }

  // 3. Reverse DNS / PTR / HELO mismatch
  if (
    ["5.7.25", "4.7.25"].includes(code) ||
    /(ptr\s+record|reverse\s+dns|rdns|helo\s+command\s+rejected|fully-qualified\s+hostname)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Reverse DNS (PTR) / HELO",
      title: "Sending IP is missing valid reverse DNS (PTR)",
      summary:
        "The receiving server requires the sending IP address to have a valid PTR (reverse DNS) record that resolves back to the same IP.",
      steps: [
        "Contact your ISP, VPS host, or hosting provider to publish a PTR record for the sending IP address.",
        "Ensure the PTR hostname has a matching A record pointing back to that exact IP (Forward-Confirmed rDNS).",
        "Confirm your mail server's SMTP HELO/EHLO banner matches that hostname.",
      ],
    };
  }

  // 4. Mailbox not found / User unknown
  if (
    ["5.1.1", "5.1.10", "5.4.1", "5.1.3"].includes(code) ||
    /(user\s+unknown|mailbox\s+unavailable|does\s+not\s+exist|no\s+such\s+user|recipient\s+address\s+rejected|address\s+not\s+found|invalid\s+recipient|resolver\.adr\.recipnotfound)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Invalid Recipient",
      title: "Recipient email address does not exist",
      summary:
        "The destination mail server confirmed there is no active mailbox, alias, or distribution list matching this recipient address.",
      steps: [
        "Double-check the recipient address for typos or extra spaces, and confirm the address is still active.",
        "If you recently migrated DNS/MX away from cPanel or an old web host, ensure Email Routing on the old host is set to 'Remote Mail Exchanger' (not Local).",
        "In Microsoft 365 (5.1.10), verify the mailbox has an active Exchange license and the address exists in ProxyAddresses.",
        "Clear any stale Outlook auto-complete entry (NK2 cache) and re-type the address manually.",
      ],
    };
  }

  // 5. Mailbox full / storage quota
  if (
    ["5.2.2", "4.2.2"].includes(code) ||
    /(mailbox\s+full|over\s+quota|quota\s+exceeded|storage\s+limit|out\s+of\s+storage)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Mailbox Quota Full",
      title: "Recipient's mailbox is out of storage space",
      summary:
        "The recipient's inbox has reached its storage quota and cannot accept new messages until space is freed.",
      steps: [
        "Contact the recipient via another channel (phone, chat) and ask them to delete large emails/attachments or empty Deleted Items.",
        "If you manage the recipient's mailbox, increase the mailbox quota or enable an online archive mailbox.",
        "Re-send the email once space has been cleared.",
      ],
    };
  }

  // 6. Message size / attachment blocked
  if (
    ["5.2.3", "5.3.4", "5.6.0"].includes(code) ||
    /(message\s+size\s+exceeds|exceeds\s+fixed\s+maximum|too\s+large|attachment.*blocked|illegal\s+attachment|executable\s+file)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Message Size / Attachment",
      title: "Email exceeds size limit or contains a blocked attachment",
      summary:
        "Either the total MIME-encoded message size (typically 33% larger than raw attachments) exceeded a server limit, or a security filter blocked the attachment type.",
      steps: [
        "Upload large files to OneDrive, Google Drive, or Proton Drive and send a sharing link instead of attaching them directly.",
        "Avoid sending blocked file types (.exe, .js, .bat, .iso, macro-enabled docs, or password-protected ZIPs).",
        "Remember most mail servers enforce a 25 MB–35 MB message size cap after Base64 encoding.",
      ],
    };
  }

  // 7. Relay access denied
  if (
    /(relay\s+access\s+denied|relaying\s+denied|not\s+permitted\s+to\s+relay|unable\s+to\s+relay)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "SMTP Relay Denied",
      title: "Mail server refused to relay this message",
      summary:
        "The outgoing SMTP server refused to forward mail to an external domain because the client did not authenticate or the sending IP is not authorized to relay.",
      steps: [
        "In your mail client or app, enable 'My outgoing server (SMTP) requires authentication' and sign in with your full email credentials on port 587 or 465.",
        "If sending from a printer, scanner, or application relay, add its public IP to your SMTP relay connector (e.g., Exchange Online Partner/Inbound Connector).",
        "Verify the recipient domain is configured properly if this server is supposed to accept inbound mail for it.",
      ],
    };
  }

  // 8. Mail loop / too many hops
  if (
    ["5.4.14", "5.4.6"].includes(code) ||
    /(hop\s+count\s+exceeded|mail\s+loop|routing\s+loop|too\s+many\s+hops)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Mail Routing Loop",
      title: "Message bounced back and forth in a routing loop",
      summary:
        "Two mail servers kept forwarding the message to each other until the maximum hop count was exceeded.",
      steps: [
        "Inspect MX records and Exchange/gateway connectors to ensure the domain is not pointing back to the same connector.",
        "In Microsoft 365, verify the domain is set to 'Authoritative' (or properly configured 'Internal Relay' if hybrid) under Accepted Domains.",
        "Check for circular auto-forwarding rules between two mailboxes.",
      ],
    };
  }

  // 9. Domain not found / DNS / MX failure
  if (
    ["5.1.2", "5.4.4", "4.4.4", "4.4.1"].includes(code) ||
    /(bad\s+destination\s+mailbox\s+address|host\s+or\s+domain\s+name\s+not\s+found|unable\s+to\s+route|no\s+mx\s+record|dns\s+query\s+failed|connection\s+timed\s+out)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "DNS / MX Routing",
      title: "Recipient domain could not be found or reached",
      summary:
        "The sending server could not resolve valid MX/A records for the recipient domain, or the destination mail server did not respond in time.",
      steps: [
        "Check the recipient domain spelling for typos (e.g. .con instead of .com).",
        "Run the Domain lookup tool on the recipient domain to confirm it is not expired and has active MX records.",
        "If this is a 4.4.x timeout, the recipient's mail server may be temporarily down—your server will usually retry automatically.",
      ],
    };
  }

  // 10. Rate limit / greylisting / temporary deferral (4xx)
  if (
    isTemp ||
    ["4.7.0", "4.7.28", "4.7.500", "4.7.650", "4.2.1"].includes(code) ||
    /(greylist|try\s+again\s+later|rate\s+limit|unusual\s+rate|temporarily\s+deferred|throttl|too\s+many\s+connections)/i.test(text)
  ) {
    return {
      severity: "Temporary deferral (4xx)",
      tone: "warn",
      category: "Rate Limiting / Greylisting",
      title: "Temporarily deferred — receiving server asked to retry later",
      summary:
        "This is a soft/temporary bounce. The recipient's server throttled, greylisted, or temporarily deferred the connection due to sending volume or transient load.",
      steps: [
        "Wait for your sending mail server to automatically retry delivery (most retry for 24–48 hours).",
        "If sending bulk or marketing campaigns, reduce sending concurrency and warm up new IPs/domains gradually.",
        "Verify SPF, DKIM, and DMARC all pass—unauthenticated bulk senders hit Gmail/Yahoo 4.7.28 rate limits much faster.",
      ],
    };
  }

  // 11. Policy / spam filter / content rejection (generic 5.7.1 / 554)
  if (
    code.startsWith("5.7.") ||
    smtp === "554" ||
    /(spam|policy|content\s+rejected|blocked\s+using|access\s+denied|security\s+policies|sender\s+denied|not\s+authorized)/i.test(text)
  ) {
    return {
      severity,
      tone,
      category: "Policy / Spam Filter Block",
      title: "Rejected by the recipient's security or anti-spam policy",
      summary:
        "The receiving mail server or security gateway blocked this message due to content filtering, sender policy, or reputation rules.",
      steps: [
        "Check SPF, DKIM, and DMARC for the sending domain—missing authentication frequently triggers generic 550 5.7.1 blocks.",
        "Run a blacklist check on the sending IP and domain to rule out RBL listings.",
        "Inspect the email body for shortened URLs (bit.ly, tinyurl), suspicious links, or high-spam-score formatting.",
        "If sending to a known business partner, share the exact error line with their IT admin so they can check their gateway quarantine/logs.",
      ],
    };
  }

  // Fallback generic classification
  return {
    severity,
    tone: info.smtpCode || info.enhancedCode ? tone : "warn",
    category: "SMTP Delivery Error",
    title: info.smtpCode
      ? `SMTP ${info.smtpCode}${info.enhancedCode ? ` (${info.enhancedCode})` : ""} delivery failure`
      : "Unrecognized bounce format",
    summary:
      info.smtpCode || info.enhancedCode
        ? "An SMTP error code was detected, though the exact reason is specific to the remote mail server's diagnostic text."
        : "No standard 3-digit SMTP code (like 550 or 451) was found. Paste the full Diagnostic-Code section from the bounce email for a sharper match.",
    steps: [
      "Read the extracted Diagnostic-Code line below for the exact reason returned by the remote server.",
      "Verify the recipient address and check MX, SPF, DKIM, and DMARC records for the sending and receiving domains.",
      "If a sending IP appears in the bounce, run the quick blacklist check below.",
    ],
  };
}

async function runQuickBlacklistCheck(target, resultEl, triggerBtn) {
  if (!target || !resultEl) return;

  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = "Checking RBLs...";
  }
  resultEl.innerHTML =
    '<div class="alert-box">Checking major DNS blocklists for <code>' +
    esc(target) +
    "</code>...</div>";

  try {
    const res = await fetch(`${API_BASE}/api/rbl?target=${encodeURIComponent(target)}`);
    const data = await res.json();

    if (data.error) {
      resultEl.innerHTML = `<div class="alert-box alert-box--bad">${esc(data.error)}</div>`;
      return;
    }

    const checks = Array.isArray(data.checks)
      ? data.checks
      : Array.isArray(data.results)
      ? data.results
      : [];
    const listed = checks.filter(
      (c) => c.listed === true || String(c.status || "").toLowerCase() === "listed"
    );
    const listedCount =
      typeof data.listedCount === "number" ? data.listedCount : listed.length;
    const totalChecked = Number(data.totalChecked || checks.length || 0);
    const cleanCount = checks.filter(c => c.status === "clean").length;
    const broadOnly = listed.length > 0 && listed.every(c=>["ASN","Network"].includes(rblListingScope(c)));
    const incomplete = !totalChecked || cleanCount + listedCount < totalChecked;
    const checkedTarget = data.target || data.scannedIp || target;
    const encTarget = encodeURIComponent(target);

    const listedHtml =
      listed.length > 0
        ? `<ul class="step-list" style="margin-top:0.5rem;">
            ${listed
              .map((c) => {
                const name = c.name || c.zone || "Unknown RBL";
                const reason = c.reason || c.detail || c.returnCode || "";
                const delist = c.delistUrl || c.url || c.infoUrl || "";
                return `<li>
                  <strong>${esc(name)}</strong>${reason ? ` — <code>${esc(reason)}</code>` : ""}
                  ${delist ? ` <a href="${safeHref(delist)}" target="_blank" rel="noopener noreferrer">Delist info &rarr;</a>` : ""}
                </li>`;
              })
              .join("")}
          </ul>`
        : "";

    const metaParts = [
      data.targetType || data.inputType || "",
      data.ipOrg ? `Network: ${data.ipOrg}` : "",
      data.ptrHost ? `PTR: ${data.ptrHost}` : "",
    ].filter(Boolean);

    const metaHtml =
      metaParts.length > 0
        ? `<div style="font-size:0.85rem; color:var(--muted); margin-top:0.25rem;">${esc(metaParts.join(" · "))}</div>`
        : "";

    resultEl.innerHTML = `
      <div class="alert-box ${listedCount > 0 ? (broadOnly ? "alert-box--warn" : "alert-box--bad") : incomplete ? "alert-box--warn" : "alert-box--ok"}">
        <div>
          <strong>Quick RBL check for <code>${esc(checkedTarget)}</code>:</strong>
          ${
            listedCount > 0
              ? `Listed on <strong>${listedCount}</strong>${totalChecked ? ` of ${totalChecked}` : ""} checked blocklist(s). ${broadOnly ? "Only broader network / ASN listings; not evidence that this IP sent spam." : "Review listing scope."}`
              : incomplete ? `No listings found on ${cleanCount} successful checks; scan incomplete.` : `No listings found across ${cleanCount} blocklists.`
          }
        </div>
        ${metaHtml}
        ${listedHtml}
        <div class="act-row" style="margin-top:0.65rem;">
          <a class="act-btn act-btn--primary" href="/tools/blacklist?target=${encTarget}">
            Run full 66-list scan &rarr;
          </a>
        </div>
      </div>
    `;
  } catch {
    resultEl.innerHTML =
      '<div class="alert-box alert-box--bad">Could not reach the quick RBL API. Make sure the tools worker is running.</div>';
  } finally {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = `Quick RBL check (${target})`;
    }
  }
}

function decodeBounce(rawText, { saveCache = true } = {}) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Paste a bounce / NDR message above before clicking Decode.</div>';
    return;
  }

  const info = extractArtifacts(trimmed);
  const diagnosis = classifyBounce(trimmed, info);

  const toneCardCls =
    diagnosis.tone === "ok"
      ? "status-card--ok"
      : diagnosis.tone === "warn"
      ? "status-card--warn"
      : "status-card--bad";
  const toneValCls =
    diagnosis.tone === "ok"
      ? "status-card__value--ok"
      : diagnosis.tone === "warn"
      ? "status-card__value--warn"
      : "status-card__value--bad";

  const codeDisplay = [info.smtpCode, info.enhancedCode].filter(Boolean).join(" / ") || "Not found";
  const checkTarget = info.primaryIp || info.senderDomain || info.recipientDomain || "";
  const domainForTools = info.senderDomain || info.recipientDomain || "";

  const quickActions = [];
  if (checkTarget) {
    quickActions.push(
      `<button type="button" class="act-btn act-btn--primary" id="bounce-rbl-btn" data-target="${esc(checkTarget)}">Quick RBL check (${esc(checkTarget)})</button>`
    );
  }
  if (domainForTools) {
    const encDom = encodeURIComponent(domainForTools);
    quickActions.push(`<a class="act-btn" href="/tools/domain?domain=${encDom}">Domain lookup</a>`);
    quickActions.push(`<a class="act-btn" href="/tools/spf?domain=${encDom}">Check SPF</a>`);
    quickActions.push(`<a class="act-btn" href="/tools/dkim?domain=${encDom}">Check DKIM</a>`);
  }

  output.innerHTML = `
    <h2 class="res-title">
      Bounce diagnosis
      <span class="badge ${diagnosis.tone === "warn" ? "badge--warn" : "badge--bad"}">${esc(diagnosis.severity)}</span>
      <span class="badge badge--info">${esc(diagnosis.category)}</span>
    </h2>

    <div class="cards-grid">
      <div class="status-card ${toneCardCls}">
        <div>
          <div class="status-card__label">Plain-English cause</div>
          <div class="status-card__value ${toneValCls}">${esc(diagnosis.title)}</div>
          <p class="status-card__text">${esc(diagnosis.summary)}</p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">SMTP &amp; status code</div>
          <div class="status-card__value">${esc(codeDisplay)}</div>
          <p class="status-card__text">
            ${
              info.smtpCode.startsWith("4") || info.enhancedCode.startsWith("4.")
                ? "4xx codes mean temporary failure; the sending server will normally retry."
                : info.smtpCode.startsWith("5") || info.enhancedCode.startsWith("5.")
                ? "5xx codes mean permanent failure; the message will not be retried automatically."
                : "No standard 3-digit SMTP code was found in the pasted text."
            }
          </p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Reporting mail system</div>
          <div class="status-card__value">${esc(info.provider)}</div>
          <p class="status-card__text">
            ${info.recipientEmail ? `Recipient: <code>${esc(info.recipientEmail)}</code>` : "No recipient email detected in text."}
          </p>
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Extracted IPs &amp; domains</div>
          <div class="mono-line"><strong>Public IP:</strong> ${info.primaryIp ? esc(info.primaryIp) : "None detected"}</div>
          <div class="mono-line"><strong>Sender domain:</strong> ${info.senderDomain ? esc(info.senderDomain) : "—"}</div>
          <div class="mono-line"><strong>Recipient domain:</strong> ${info.recipientDomain ? esc(info.recipientDomain) : "—"}</div>
        </div>
        ${quickActions.length > 0 ? `<div class="act-row">${quickActions.join("")}</div>` : ""}
      </div>
    </div>

    <div id="bounce-rbl-output" aria-live="polite"></div>

    <div class="tool-panel">
      <h3 class="res-title" style="margin-top:0; font-size:1.1rem;">Recommended fix steps</h3>
      <ol class="step-list">
        ${diagnosis.steps.map((s) => `<li>${esc(s)}</li>`).join("")}
      </ol>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>Extracted diagnostic details &amp; entities</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>
            <tr>
              <th>Diagnostic line<small>Key error snippet</small></th>
              <td>${info.diagnosticLine ? `<div class="mono-line">${esc(info.diagnosticLine)}</div>` : '<span style="color:var(--muted);">No single Diagnostic-Code line isolated.</span>'}</td>
            </tr>
            <tr>
              <th>SMTP / Enhanced codes<small>RFC 5321 &amp; RFC 3463</small></th>
              <td><div class="mono-line">SMTP: ${esc(info.smtpCode || "None")} · Enhanced: ${esc(info.enhancedCode || "None")}</div></td>
            </tr>
            <tr>
              <th>Emails found<small>${info.emails.length} unique address(es)</small></th>
              <td>${info.emails.length > 0 ? info.emails.map((e) => `<div class="mono-line">${esc(e)}</div>`).join("") : '<span style="color:var(--muted);">None found</span>'}</td>
            </tr>
            <tr>
              <th>Public IPv4 addresses<small>${info.publicIps.length} unique IP(s)</small></th>
              <td>${
                info.publicIps.length > 0
                  ? info.publicIps
                      .map(
                        (ip) =>
                          `<div class="mono-line">${esc(ip)} <a href="/tools/blacklist?target=${encodeURIComponent(ip)}">Check blacklist &rarr;</a></div>`
                      )
                      .join("")
                  : '<span style="color:var(--muted);">No public IPv4 addresses found</span>'
              }</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  `;

  const rblBtn = output.querySelector("#bounce-rbl-btn");
  const rblOutput = output.querySelector("#bounce-rbl-output");
  rblBtn?.addEventListener("click", () => {
    const target = rblBtn.getAttribute("data-target");
    runQuickBlacklistCheck(target, rblOutput, rblBtn);
  });

  activeRaw = trimmed;
  if (saveCache) {
    setTabCache("bounce", "local", { raw: trimmed });
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  decodeBounce(input.value);
});

input?.addEventListener("input", () => {
  if (activeRaw && input.value.trim() !== activeRaw) {
    output.innerHTML = "";
    activeRaw = "";
  }
});

sampleBtn?.addEventListener("click", () => {
  input.value = SAMPLE_NDR;
  decodeBounce(SAMPLE_NDR);
});

clearBtn?.addEventListener("click", () => {
  input.value = "";
  output.innerHTML = "";
  activeRaw = "";
  setTabCache("bounce", "local", null);
  input.focus();
});

// Restore from tab cache if present
const cached = getTabCache("bounce");
if (cached?.data?.raw) {
  input.value = cached.data.raw;
  decodeBounce(cached.data.raw, { saveCache: false });
}
