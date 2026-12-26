import { authBadge, esc, copyableValue, getTabCache, setTabCache } from "../client.js";

const form = document.getElementById("headers-form");
const input = document.getElementById("headers-input");
const sampleBtn = document.getElementById("headers-sample-btn");
const clearBtn = document.getElementById("headers-clear-btn");
const output = document.getElementById("headers-output");

let activeRaw = "";

const SAMPLE_HEADERS = `Delivered-To: admin@contoso.example
Received: by 2002:a05:7022:120a:b0:8a:44c1:9012 with SMTP id k10csp184920dlk;
        Fri, 11 Dec 2026 09:14:28 -0800 (PST)
X-Received: by 2002:a17:902:ec88:b0:215:8e41:3f20 with SMTP id d9443c01a7336-2158e413f20mr4910225ad.18.1765473267510;
        Fri, 11 Dec 2026 09:14:27 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1765473267; cv=none; d=google.com; s=arc-20240605; b=ExampleSealSignature==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@billing-alerts.example header.s=selector1 header.b=AbCdEf12;
       spf=pass (google.com: domain of bounces@billing-alerts.example designates 40.107.22.84 as permitted sender) smtp.mailfrom=bounces@billing-alerts.example;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=billing-alerts.example
Return-Path: <bounces@billing-alerts.example>
Received: from mail-bn8nam11on2084.outbound.protection.outlook.com (mail-bn8nam11on2084.outbound.protection.outlook.com. [40.107.22.84])
        by mx.google.com with ESMTPS id d9443c01a7336-2158e09112si1042185ad.112.2026.12.11.09.14.26
        for <admin@contoso.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Fri, 11 Dec 2026 09:14:27 -0800 (PST)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@billing-alerts.example header.s=selector1 header.b=AbCdEf12;
       spf=pass (google.com: domain of bounces@billing-alerts.example designates 40.107.22.84 as permitted sender) smtp.mailfrom=bounces@billing-alerts.example;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=billing-alerts.example
Received: from BN8PR05MB6211.namprd05.prod.outlook.com (2603:10b6:408:112::14) by
 BN8PR05MB6904.namprd05.prod.outlook.com with HTTPS; Fri, 11 Dec 2026 17:14:19 +0000
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=billing-alerts.example;
 s=selector1; h=From:Date:Subject:Message-ID:Content-Type:MIME-Version;
 bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AbCdEf12ExampleSignature==
X-Forefront-Antispam-Report: CIP:40.107.22.84;CTRY:US;LANG:en;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:BN8PR05MB6211.namprd05.prod.outlook.com;PTR:mail-bn8nam11on2084.outbound.protection.outlook.com;CAT:NONE;
X-Microsoft-Antispam: BCL:0;PCL:0;
From: "Billing Team" <invoices@billing-alerts.example>
To: admin@contoso.example
Reply-To: support@billing-alerts.example
Subject: Invoice #48219 ready for review
Date: Fri, 11 Dec 2026 17:14:18 +0000
Message-ID: <bn8pr05mb6211-48219@billing-alerts.example>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="000000000000a1b2c3"`;

const HEADER_NOTES = {
  "delivered-to": "Final mailbox address that received the message.",
  "return-path": "Envelope sender (MAIL FROM) used for bounces and SPF verification.",
  received: "Server-by-server delivery trail added by each mail relay from bottom (origin) to top (recipient).",
  "x-received": "Internal hop added inside Google / Gmail infrastructure.",
  "authentication-results": "Summary of SPF, DKIM, DMARC, and ARC checks recorded by the receiving mail server.",
  "arc-authentication-results": "Authentication snapshot preserved by an intermediate forwarding server (ARC).",
  "arc-seal": "Cryptographic seal protecting the ARC chain during mailing-list or forwarding hops.",
  "arc-message-signature": "DKIM-like signature added by an ARC-enabled forwarder.",
  "received-spf": "Detailed SPF pass/fail verdict and sending IP recorded by the receiving server.",
  "dkim-signature": "Cryptographic signature proving the listed headers and body were not altered in transit.",
  from: "Visible sender address shown to the recipient (used for DMARC alignment).",
  to: "Primary recipient address(es).",
  cc: "Carbon-copy recipient address(es).",
  "reply-to": "Address replies go to instead of the From address—watch for unexpected domains in phishing.",
  subject: "Message subject line.",
  date: "Timestamp reported by the sender's mail client or server.",
  "message-id": "Globally unique identifier assigned to this message for threading and mail-trace lookups.",
  "in-reply-to": "Message-ID of the parent email this message replies to.",
  references: "Chain of Message-IDs linking an email conversation thread.",
  "mime-version": "MIME formatting version (normally 1.0).",
  "content-type": "Media format and character encoding of the email body or attachments.",
  "x-forefront-antispam-report": "Microsoft 365 Defender spam diagnostics (SCL, SFV, connecting IP, country, category).",
  "x-microsoft-antispam": "Microsoft bulk complaint level (BCL) and phishing confidence level (PCL).",
  "x-ms-exchange-organization-scl": "Microsoft Exchange Spam Confidence Level (-1 bypass, 0–1 clean, 5–6 spam, 9 high-confidence spam).",
  "x-spam-status": "SpamAssassin / gateway spam verdict and rule score breakdown.",
  "x-spam-score": "Numeric spam score assigned by the receiving filter.",
  "x-spam-level": "Visual bar (asterisks) representing spam filter score.",
  "x-originating-ip": "Client IP address that originally submitted the message.",
  "list-unsubscribe": "One-click or mailto unsubscribe link used by bulk and marketing senders.",
  "auto-submitted": "Indicates an automated reply, out-of-office notice, or system bounce.",
};

function unfoldHeaders(rawText) {
  const normalized = String(rawText || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  const entries = [];
  let current = null;

  for (const line of lines) {
    // Stop at the first blank line after headers have started (in case a full .eml body was pasted)
    if (line.trim() === "") {
      if (entries.length > 0) break;
      continue;
    }

    if (/^[ \t]+/.test(line) && current) {
      current.value += " " + line.trim();
    } else {
      const colonIdx = line.indexOf(":");
      if (colonIdx > 0 && /^[A-Za-z0-9-]+$/.test(line.slice(0, colonIdx).trim())) {
        const name = line.slice(0, colonIdx).trim();
        const value = line.slice(colonIdx + 1).trim();
        current = { name, lower: name.toLowerCase(), value };
        entries.push(current);
      } else if (current) {
        current.value += " " + line.trim();
      }
    }
  }
  return entries;
}

function getFirst(headers, name) {
  const lower = name.toLowerCase();
  return headers.find((h) => h.lower === lower)?.value || "";
}

function getAll(headers, name) {
  const lower = name.toLowerCase();
  return headers.filter((h) => h.lower === lower).map((h) => h.value);
}

function extractEmail(str) {
  const m = String(str || "").match(/[\w.+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
  return m ? { email: m[0].toLowerCase(), domain: m[1].toLowerCase() } : null;
}

function extractFirstIpv4(str) {
  const m = String(str || "").match(/\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/);
  return m ? m[1] : "";
}

function isPrivateIp(ip) {
  return (
    !ip ||
    /^10\./.test(ip) ||
    /^127\./.test(ip) ||
    /^192\.168\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
  );
}

function parseAuth(headers) {
  const authHeaders = [
    ...getAll(headers, "authentication-results"),
    ...getAll(headers, "arc-authentication-results"),
  ];
  const joined = authHeaders.join(" ; ");
  const receivedSpf = getFirst(headers, "received-spf");
  const dkimSig = getFirst(headers, "dkim-signature");

  const matchStatus = (regex, src) => {
    const m = src.match(regex);
    return m ? m[1].toLowerCase() : null;
  };

  let spf = matchStatus(/\bspf=([a-z]+)/i, joined);
  if (!spf && receivedSpf) {
    spf = matchStatus(/^([a-z]+)/i, receivedSpf.trim());
  }

  const dkim = matchStatus(/\bdkim=([a-z]+)/i, joined);
  const dmarc = matchStatus(/\bdmarc=([a-z]+)/i, joined);
  const compAuth = matchStatus(/\bcompauth=([a-z]+)/i, joined);
  const dmarcPolicy = matchStatus(/\bdmarc=[a-z]+[^;]*\bp=([a-z]+)/i, joined);

  // DKIM domain & selector from Authentication-Results or DKIM-Signature
  const dkimDomainMatch =
    joined.match(/\bheader\.d=([A-Za-z0-9.-]+)/i) ||
    joined.match(/\bheader\.i=@?([A-Za-z0-9.-]+)/i) ||
    dkimSig.match(/\bd=([A-Za-z0-9.-]+)/i);
  const dkimSelectorMatch =
    joined.match(/\bheader\.s=([A-Za-z0-9._-]+)/i) ||
    dkimSig.match(/\bs=([A-Za-z0-9._-]+)/i);

  const spfIpMatch =
    joined.match(/designates\s+([0-9a-fA-F.:]+)\s+as/i) ||
    joined.match(/client-ip=([0-9a-fA-F.:]+)/i) ||
    receivedSpf.match(/client-ip=([0-9a-fA-F.:]+)/i);

  return {
    spf: spf || "none",
    dkim: dkim || "none",
    dmarc: dmarc || "none",
    compAuth,
    dmarcPolicy,
    dkimDomain: dkimDomainMatch ? dkimDomainMatch[1].replace(/^@/, "").toLowerCase() : "",
    dkimSelector: dkimSelectorMatch ? dkimSelectorMatch[1] : "",
    spfIp: spfIpMatch ? spfIpMatch[1] : "",
    hasDkimSignature: Boolean(dkimSig),
  };
}

function parseReceivedDate(rawVal) {
  const semiIdx = rawVal.lastIndexOf(";");
  if (semiIdx === -1) return { date: null, rawDate: "" };
  const rawDate = rawVal.slice(semiIdx + 1).trim();
  const cleaned = rawDate.replace(/\s*\([^)]*\)\s*$/, "").trim();
  const ts = Date.parse(cleaned);
  return { date: Number.isNaN(ts) ? null : new Date(ts), rawDate };
}

function parseHops(headers) {
  const rawReceived = getAll(headers, "received").reverse(); // Bottom-to-top = chronological
  const hops = rawReceived.map((raw) => {
    const { date, rawDate } = parseReceivedDate(raw);
    const body = raw.lastIndexOf(";") !== -1 ? raw.slice(0, raw.lastIndexOf(";")) : raw;

    const fromMatch = body.match(/\bfrom\s+([^\s(]+(?:\s*\([^)]*\))?)/i);
    const byMatch = body.match(/\bby\s+([^\s(]+(?:\s*\([^)]*\))?)/i);
    const withMatch = body.match(/\bwith\s+([A-Za-z0-9_/-]+)/i);
    const tlsVersionMatch = raw.match(/\bversion=(TLS[0-9._]+)\b/i);

    const protocol = withMatch ? withMatch[1] : "";
    const isEncrypted =
      /tls|ssl|https|esmtps|smtps|cipher=/i.test(raw) || Boolean(tlsVersionMatch);
    const ip = extractFirstIpv4(fromMatch ? fromMatch[1] : body);

    return {
      from: fromMatch ? fromMatch[1].trim() : "—",
      by: byMatch ? byMatch[1].trim() : "—",
      protocol: tlsVersionMatch
        ? `${protocol || "SMTP"} (${tlsVersionMatch[1].replace("_", ".")})`
        : protocol || "—",
      isEncrypted,
      ip,
      date,
      rawDate,
      delaySec: null,
    };
  });

  for (let i = 1; i < hops.length; i++) {
    if (hops[i].date && hops[i - 1].date) {
      hops[i].delaySec = Math.round((hops[i].date.getTime() - hops[i - 1].date.getTime()) / 1000);
    }
  }

  let totalSec = null;
  const datedHops = hops.filter((h) => h.date);
  if (datedHops.length >= 2) {
    totalSec = Math.round(
      (datedHops[datedHops.length - 1].date.getTime() - datedHops[0].date.getTime()) / 1000
    );
  }

  return { hops, totalSec };
}

function parseSpamSignals(headers) {
  const signals = [];
  let verdict = "No spam score headers";
  let tone = "accent";

  const forefront = getFirst(headers, "x-forefront-antispam-report");
  const msAntispam = getFirst(headers, "x-microsoft-antispam");
  const sclDirect = getFirst(headers, "x-ms-exchange-organization-scl");
  const spamStatus = getFirst(headers, "x-spam-status");
  const spamScore = getFirst(headers, "x-spam-score");

  const sclMatch = forefront.match(/\bSCL:(-?\d+)/i);
  const sclVal = sclMatch ? Number(sclMatch[1]) : sclDirect !== "" ? Number(sclDirect) : null;
  const sfvMatch = forefront.match(/\bSFV:([A-Z]+)/i);
  const cipMatch = forefront.match(/\bCIP:([0-9a-fA-F.:]+)/i);
  const ctryMatch = forefront.match(/\bCTRY:([A-Z]{2})/i);
  const bclMatch = msAntispam.match(/\bBCL:(\d+)/i);
  const pclMatch = msAntispam.match(/\bPCL:(\d+)/i);

  if (sclVal !== null && !Number.isNaN(sclVal)) {
    const sclMeaning =
      sclVal < 0
        ? "Bypassed filtering"
        : sclVal <= 1
        ? "Not spam"
        : sclVal <= 6
        ? "Spam"
        : "High-confidence spam";
    signals.push(`Microsoft SCL: ${sclVal} (${sclMeaning})`);
    if (sclVal >= 5) {
      verdict = `Flagged as spam (SCL ${sclVal})`;
      tone = "bad";
    } else {
      verdict = `Clean (SCL ${sclVal})`;
      tone = "ok";
    }
  }

  if (sfvMatch) {
    const sfvMap = {
      NSPM: "Not spam",
      SPM: "Marked as spam",
      SKS: "Skipped (safe sender/policy)",
      SKA: "Skipped (allowed list)",
      BLK: "Blocked by sender/policy",
      SKN: "Skipped (intra-org)",
    };
    const code = sfvMatch[1].toUpperCase();
    signals.push(`SFV: ${code}${sfvMap[code] ? ` (${sfvMap[code]})` : ""}`);
  }
  if (bclMatch) signals.push(`Bulk Complaint Level (BCL): ${bclMatch[1]}/9`);
  if (pclMatch && Number(pclMatch[1]) > 0) signals.push(`Phishing Confidence (PCL): ${pclMatch[1]}`);
  if (cipMatch) signals.push(`Connecting IP: ${cipMatch[1]}${ctryMatch ? ` (${ctryMatch[1]})` : ""}`);

  if (spamStatus) {
    const isSpam = /^yes\b/i.test(spamStatus.trim());
    const scoreM = spamStatus.match(/score=([-0-9.]+)/i);
    signals.push(`X-Spam-Status: ${isSpam ? "Yes" : "No"}${scoreM ? ` (score ${scoreM[1]})` : ""}`);
    if (tone === "accent") {
      verdict = isSpam ? "Flagged by SpamAssassin" : "Passed SpamAssassin";
      tone = isSpam ? "bad" : "ok";
    }
  } else if (spamScore) {
    signals.push(`X-Spam-Score: ${spamScore}`);
    const num = parseFloat(spamScore);
    if (!Number.isNaN(num) && tone === "accent") {
      verdict = num >= 5 ? `High spam score (${num})` : `Low spam score (${num})`;
      tone = num >= 5 ? "bad" : "ok";
    }
  }

  return { verdict, tone, signals, connectingIp: cipMatch ? cipMatch[1] : "" };
}

function formatDelay(sec) {
  if (sec === null || sec === undefined) return "—";
  if (sec < 0) return `${sec}s (clock skew)`;
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  const rem = sec % 60;
  if (mins < 60) return `${mins}m ${rem}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function delayBadge(sec) {
  if (sec === null || sec === undefined) return '<span class="badge badge--muted">Origin</span>';
  if (sec < 0) return `<span class="badge badge--muted">${esc(formatDelay(sec))}</span>`;
  if (sec <= 10) return `<span class="badge badge--ok">+${esc(formatDelay(sec))}</span>`;
  if (sec <= 120) return `<span class="badge badge--warn">+${esc(formatDelay(sec))}</span>`;
  return `<span class="badge badge--bad">+${esc(formatDelay(sec))}</span>`;
}

function formatUtc(date, fallback) {
  if (!date) return fallback || "—";
  return date.toISOString().replace("T", " ").replace(".000Z", " UTC");
}

function analyzeHeaders(rawText, { saveCache = true } = {}) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">Paste raw email headers above before clicking Analyze.</div>';
    return;
  }

  const headers = unfoldHeaders(trimmed);
  if (headers.length === 0) {
    output.innerHTML =
      '<div class="alert-box alert-box--bad">No valid RFC 5322 email headers (<code>Name: Value</code>) were found in the pasted text.</div>';
    return;
  }

  const fromRaw = getFirst(headers, "from");
  const toRaw = getFirst(headers, "to") || getFirst(headers, "delivered-to");
  const replyToRaw = getFirst(headers, "reply-to");
  const returnPathRaw = getFirst(headers, "return-path");
  const subjectRaw = getFirst(headers, "subject");
  const dateRaw = getFirst(headers, "date");
  const messageIdRaw = getFirst(headers, "message-id");

  const fromInfo = extractEmail(fromRaw);
  const replyToInfo = extractEmail(replyToRaw);
  const returnPathInfo = extractEmail(returnPathRaw);

  const auth = parseAuth(headers);
  const { hops, totalSec } = parseHops(headers);
  const spam = parseSpamSignals(headers);

  // Identify most likely originating public IP
  const firstPublicHopIp = hops.map((h) => h.ip).find((ip) => ip && !isPrivateIp(ip)) || "";
  const originIp =
    (spam.connectingIp && !isPrivateIp(spam.connectingIp) ? spam.connectingIp : "") ||
    (auth.spfIp && !isPrivateIp(auth.spfIp) ? auth.spfIp : "") ||
    firstPublicHopIp;

  // Warnings & anomalies
  const warnings = [];
  if (fromInfo && replyToInfo && fromInfo.domain !== replyToInfo.domain) {
    warnings.push(
      `Reply-To domain mismatch: From uses ${fromInfo.domain}, but replies go to ${replyToInfo.email}. Verify this is not a phishing or BEC attempt.`
    );
  }
  if (auth.spf !== "pass" && auth.spf !== "none") {
    warnings.push(`SPF did not pass (result: ${auth.spf.toUpperCase()}).`);
  }
  if (auth.dkim !== "pass" && auth.dkim !== "none") {
    warnings.push(`DKIM verification failed (result: ${auth.dkim.toUpperCase()}).`);
  }
  if (auth.dmarc !== "pass" && auth.dmarc !== "none") {
    warnings.push(`DMARC did not pass (result: ${auth.dmarc.toUpperCase()}).`);
  }
  const slowHop = hops.find((h) => typeof h.delaySec === "number" && h.delaySec > 120);
  if (slowHop) {
    warnings.push(
      `Delivery delay detected: one hop took ${formatDelay(slowHop.delaySec)} before reaching ${slowHop.by}.`
    );
  }

  // Overall auth tone
  const allPass = auth.spf === "pass" && auth.dkim === "pass" && auth.dmarc === "pass";
  const anyFail = [auth.spf, auth.dkim, auth.dmarc].some((s) =>
    ["fail", "softfail", "permerror", "temperror"].includes(s)
  );
  const authTone = allPass ? "status-card--ok" : anyFail ? "status-card--bad" : "status-card--warn";
  const authValCls = allPass
    ? "status-card__value--ok"
    : anyFail
    ? "status-card__value--bad"
    : "status-card__value--warn";
  const authHeadline = allPass
    ? "All checks passed"
    : anyFail
    ? "Authentication issues"
    : "Partial / missing results";

  const delayTone =
    totalSec === null
      ? "status-card--accent"
      : totalSec > 120
      ? "status-card--bad"
      : totalSec > 15
      ? "status-card--warn"
      : "status-card--ok";
  const delayValCls =
    totalSec === null
      ? ""
      : totalSec > 120
      ? "status-card__value--bad"
      : totalSec > 15
      ? "status-card__value--warn"
      : "status-card__value--ok";

  const spamToneCls = `status-card--${spam.tone}`;
  const spamValCls =
    spam.tone === "ok"
      ? "status-card__value--ok"
      : spam.tone === "bad"
      ? "status-card__value--bad"
      : "";

  const quickLinks = [];
  if (fromInfo?.domain) {
    const enc = encodeURIComponent(fromInfo.domain);
    quickLinks.push(`<a class="act-btn" href="/tools/domain?domain=${enc}">Inspect ${esc(fromInfo.domain)}</a>`);
    quickLinks.push(`<a class="act-btn" href="/tools/spf?domain=${enc}">Check SPF</a>`);
    quickLinks.push(`<a class="act-btn" href="/tools/dkim?domain=${enc}">Check DKIM</a>`);
  }
  if (originIp) {
    quickLinks.push(
      `<a class="act-btn act-btn--primary" href="/tools/blacklist?target=${encodeURIComponent(originIp)}">Blacklist check (${esc(originIp)})</a>`
    );
  }

  const warningsHtml = warnings
    .map((w) => `<div class="alert-box alert-box--warn">${esc(w)}</div>`)
    .join("");

  const hopsRowsHtml =
    hops.length > 0
      ? hops
          .map(
            (h, idx) => `
              <tr>
                <td><strong>#${idx + 1}</strong></td>
                <td>${delayBadge(h.delaySec)}</td>
                <td><div class="mono-line">${esc(h.from)}</div></td>
                <td><div class="mono-line">${esc(h.by)}</div></td>
                <td>
                  <span class="badge ${h.isEncrypted ? "badge--ok" : "badge--muted"}">${esc(h.protocol)}</span>
                </td>
                <td><div class="mono-line">${esc(formatUtc(h.date, h.rawDate))}</div></td>
              </tr>
            `
          )
          .join("")
      : '<tr><td colspan="6"><span style="color:var(--muted);">No <code>Received</code> hop headers found.</span></td></tr>';

  const allHeadersHtml = headers
    .map((h) => {
      const note = HEADER_NOTES[h.lower] || "Custom or application-specific header.";
      return `
        <tr>
          <th>
            <code>${esc(h.name)}</code>
            <small>${esc(note)}</small>
          </th>
          <td>${copyableValue(h.value, "Copy header value")}</td>
        </tr>
      `;
    })
    .join("");

  output.innerHTML = `
    <h2 class="res-title">
      Header analysis
      <span class="badge badge--info">${headers.length} headers · ${hops.length} hop${hops.length === 1 ? "" : "s"}</span>
    </h2>

    ${warningsHtml}

    <div class="cards-grid">
      <div class="status-card ${authTone}">
        <div>
          <div class="status-card__label">Email authentication</div>
          <div class="status-card__value ${authValCls}">${esc(authHeadline)}</div>
          <div style="display:flex; flex-wrap:wrap; gap:0.35rem; margin-top:0.55rem;">
            ${authBadge("SPF", auth.spf)}
            ${authBadge("DKIM", auth.dkim)}
            ${authBadge("DMARC", auth.dmarc)}
          </div>
          ${
            auth.dkimDomain || auth.dkimSelector
              ? `<p class="status-card__text">DKIM signer: <code>${esc(auth.dkimSelector || "?")}</code>._domainkey.<code>${esc(auth.dkimDomain || "?")}</code></p>`
              : ""
          }
          ${auth.dmarcPolicy ? `<p class="status-card__text">DMARC policy: <code>p=${esc(auth.dmarcPolicy)}</code>${auth.compAuth ? ` · CompAuth: <code>${esc(auth.compAuth)}</code>` : ""}</p>` : ""}
        </div>
      </div>

      <div class="status-card ${delayTone}">
        <div>
          <div class="status-card__label">Delivery transit time</div>
          <div class="status-card__value ${delayValCls}">
            ${totalSec !== null ? esc(formatDelay(totalSec)) : `${hops.length} hop(s)`}
          </div>
          <p class="status-card__text">
            Measured across ${hops.length} <code>Received</code> server hop${hops.length === 1 ? "" : "s"} in chronological order.
          </p>
        </div>
      </div>

      <div class="status-card ${spamToneCls}">
        <div>
          <div class="status-card__label">Spam &amp; security signals</div>
          <div class="status-card__value ${spamValCls}">${esc(spam.verdict)}</div>
          ${
            spam.signals.length > 0
              ? `<div class="callout-code">${spam.signals.map(esc).join("<br>")}</div>`
              : '<p class="status-card__text">No Microsoft SCL or SpamAssassin score headers present.</p>'
          }
        </div>
      </div>

      <div class="status-card status-card--accent">
        <div>
          <div class="status-card__label">Envelope &amp; message info</div>
          <div class="mono-line"><strong>From:</strong> ${esc(fromRaw || "—")}</div>
          <div class="mono-line"><strong>To:</strong> ${esc(toRaw || "—")}</div>
          ${returnPathRaw ? `<div class="mono-line"><strong>Return-Path:</strong> ${esc(returnPathRaw)}</div>` : ""}
          ${replyToRaw ? `<div class="mono-line"><strong>Reply-To:</strong> ${esc(replyToRaw)}</div>` : ""}
        </div>
        ${quickLinks.length > 0 ? `<div class="act-row">${quickLinks.join("")}</div>` : ""}
      </div>
    </div>

    <div class="table-scroll" style="margin-bottom: 1.5rem;">
      <table class="tool-table">
        <tbody>
          <tr>
            <th>Subject<small>Message title</small></th>
            <td><strong>${esc(subjectRaw || "(No subject header)")}</strong></td>
          </tr>
          <tr>
            <th>Date<small>Sender timestamp</small></th>
            <td><div class="mono-line">${esc(dateRaw || "—")}</div></td>
          </tr>
          <tr>
            <th>Message-ID<small>Use this in Exchange / Google mail trace</small></th>
            <td>${messageIdRaw ? copyableValue(messageIdRaw, "Copy message ID") : "—"}</td>
          </tr>
          ${
            returnPathInfo && fromInfo && returnPathInfo.domain !== fromInfo.domain
              ? `<tr>
                  <th>Alignment note<small>From vs. Return-Path</small></th>
                  <td>Envelope sender is <code>${esc(returnPathInfo.domain)}</code> while visible From is <code>${esc(fromInfo.domain)}</code> (common for third-party ESPs; DMARC relies on DKIM alignment in this case).</td>
                </tr>`
              : ""
          }
        </tbody>
      </table>
    </div>

    <h3 class="res-title" style="font-size:1.1rem;">Delivery hop timeline (origin &rarr; inbox)</h3>
    <div class="table-scroll">
      <table class="tool-table">
        <thead>
          <tr>
            <th>Hop</th>
            <th>Delay</th>
            <th>From server</th>
            <th>Received by</th>
            <th>Protocol / TLS</th>
            <th>Timestamp (UTC)</th>
          </tr>
        </thead>
        <tbody>${hopsRowsHtml}</tbody>
      </table>
    </div>

    <details class="tech-box" data-admin-gate="1">
      <summary>All ${headers.length} parsed headers with plain-English notes</summary>
      <div class="table-scroll">
        <table class="tool-table">
          <tbody>${allHeadersHtml}</tbody>
        </table>
      </div>
    </details>
  `;

  activeRaw = trimmed;
  if (saveCache) {
    setTabCache("headers", "local", { raw: trimmed });
  }
}

form?.addEventListener("submit", (e) => {
  e.preventDefault();
  analyzeHeaders(input.value);
});

input?.addEventListener("input", () => {
  if (activeRaw && input.value.trim() !== activeRaw) {
    output.innerHTML = "";
    activeRaw = "";
  }
});

sampleBtn?.addEventListener("click", () => {
  input.value = SAMPLE_HEADERS;
  analyzeHeaders(SAMPLE_HEADERS);
});

clearBtn?.addEventListener("click", () => {
  input.value = "";
  output.innerHTML = "";
  activeRaw = "";
  setTabCache("headers", "local", null);
  input.focus();
});

// Restore from tab cache if present
const cached = getTabCache("headers");
if (cached?.data?.raw) {
  input.value = cached.data.raw;
  analyzeHeaders(cached.data.raw, { saveCache: false });
}