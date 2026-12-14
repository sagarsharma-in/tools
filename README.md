# Kitcat Tools

Free email, DNS, and sign-in diagnostic tools for IT admins, live at [sagarsharma.in/tools](https://www.sagarsharma.in/tools).

This repository is public so anyone can inspect exactly what happens to the domains, headers, IPs, and log files they enter. Nothing you look up is stored on the server, with one exception: the **Live email test** keeps incoming test messages in Cloudflare KV for 1 hour so you can read them, after which they expire automatically.

## How it's organised

| Path | What it is |
|---|---|
| `worker/index.js` | Routes `/tools/api/...` requests to their handler in `worker/api/` |
| `worker/api/*.js` | One file per diagnostic check (see table below) |
| `worker/lib/helpers.js` | Shared DNS, IP, RDAP, and blacklist helpers |
| `worker/email.js` | Receives temporary test emails for the Live email test |
| `worker/config.js` | Worker configuration (e.g., test email domain) |
| `frontend/` | Shared client scripts synced into the main Astro website via `npm run sync` |

| Address | File | Used by |
|---|---|---|
| `/tools/api?domain=` | `domain.js` | Domain lookup |
| `/tools/api/dkim` | `dkim.js` | DKIM check |
| `/tools/api/propagation` | `propagation.js` | DNS propagation (worldwide & country-scoped) |
| `/tools/api/spf` | `spf.js` | SPF check & builder |
| `/tools/api/client-setup` | `client-setup.js` | Mail app setup |
| `/tools/api/port-test` | `port-test.js` | Mail server ports |
| `/tools/api/rbl` | `rbl.js` | Bounce message helper |
| `/tools/api/blacklist` | `blacklist.js` | Blacklist check (IPv4 & IPv6 RBLs) |
| `/tools/api/ip-intel` | `ip-intel.js` | Sign-in log & IP intelligence check |
| `/tools/api/email-test` | `email-test.js` | Live email test |
| `/tools/api/bimi` | `bimi.js` | BIMI check |

## Outside services the checks use

Only the specific target value you enter for a check is sent—usernames and uploaded sign-in log files (CSV, TSV, JSON, TXT) are parsed **100% offline in your browser** and never leave your device.

- **DNS lookups:** Cloudflare and Google public DNS. The propagation check also queries regional/global resolvers (including Quad9, OpenDNS, and AliDNS).
- **Domain registration details:** Official domain registries via RDAP.
- **Microsoft 365 detection:** Microsoft's public sign-in discovery endpoint.
- **IP & sign-in checks:** Multi-provider fallback (`ip-api.com` → `ipapi.is` → `ipwho.is`), regional internet registries (IANA/RIR RDAP), and reverse DNS (PTR). Optional 60-day AbuseIPDB checks run only when you enter your own API key (Bring Your Own Key, saved only in your browser's `localStorage`).
- **Blacklist checks:** Public IPv4 and IPv6 DNSBLs directly via DNS, plus Spamhaus DQS when configured.

## Optional Worker secrets

No API keys are committed to this repository. Optional keys are stored as encrypted Cloudflare Worker secrets:

```bash
npx wrangler secret put IPAPI_IS_KEY        # optional
npx wrangler secret put SPAMHAUS_DQS_KEY    # optional

## Run locally

Requires Node.js 22 or newer.

```bash
npm install
npm run dev