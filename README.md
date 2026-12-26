# Kitcat Tools

Free email, DNS and sign-in diagnostic tools for IT administrators, available at [sagarsharma.in/tools](https://www.sagarsharma.in/tools). The frontend and backend source are public so anyone can inspect the implementation. Official hosted tools remain free to use for personal and business purposes.

## Privacy and security

The tools are designed not to maintain a persistent application query-history database. The live email test is a deliberate exception: the Worker extracts a diagnostic report from an incoming message and stores one copy in Cloudflare KV for one hour. Reports include headers, sender, subject and authentication information; message bodies and attachments are not intentionally retained. The temporary test identifier is access information; do not share it. Send synthetic test messages only.

Sign-in logs are parsed in the browser. Online checks send selected public IP addresses and lookup options, not the original files, usernames or full events. Private and special-purpose IPs are excluded from external IP intelligence checks. Analysis and the optional AbuseIPDB key are memory-only by default; explicit opt-in can save an analysis for up to 24 hours or remember the key until removed. Other tools may retain inputs in tab session storage. Cloudflare and upstream providers have independent processing and retention practices. See the [privacy policy](https://www.sagarsharma.in/privacy) for detailed disclosures.

## Source map

| Path | Purpose |
|---|---|
| `worker/index.js` | API dispatch and email entry point |
| `worker/api/` | Domain, DKIM, SPF, DNS propagation, mail setup, ports, blacklist, BIMI, bounce, IP intelligence and live email checks |
| `worker/lib/` | Shared validation, DNS, RDAP, IP intelligence, mail routing and authentication helpers |
| `worker/email.js` | Temporary email report processing |
| `worker/config.js` | Public service settings |
| `frontend/` | Tool pages and scripts synced into the Astro website |
| `tests/` | Automated regression and browser checks |
| `wrangler.jsonc` | Worker bindings, routing and preview configuration (no secret values) |

## External services

- DNS: Cloudflare, Google and selected regional/public resolvers.
- Domain and IP registration: IANA, official registries and validated referrals; some lookups offer an explicit direct browser fallback or manual link.
- IP intelligence: ipapi.is, IPinfo Lite, ipwho.is and optional Proxycheck.io (requires user consent and operator privacy configuration). Optional AbuseIPDB uses the user's own key. Incomplete results remain unverified.
- Blacklists: public DNSBLs and optional Spamhaus DQS.
- Mail discovery: DNS and Microsoft public discovery endpoints.

## Local development (evaluation or authorized maintenance)

Use Node.js 22 or newer, preferably the recorded development version. Run `npm ci`, then `npm run dev` for the Worker. The Astro frontend is built from the sibling website checkout by its sync script. Run the `.mjs` tests with Node; Python browser tests need Playwright and its browser binaries. Some tests require the sibling website. Use synthetic data and a separate local/preview KV namespace; never attach production email storage to preview.

Optional Worker secrets (names only): `IPAPI_IS_KEY`, `IPINFO_LITE_TOKEN`, `PROXYCHECK_API_KEY`, `SPAMHAUS_DQS_KEY`. Set secrets in Cloudflare for the intended environment; never put their values in Git or frontend code. `PROXYCHECK_LOGGING_DISABLED` is an operator setting, not a secret; enable only after confirming the provider configuration. Production has no direct public Worker route; the website Worker calls it through a service binding. Email routing invokes the Worker separately.

## License

Current original source is offered under the [Kitcat Source-Available License 1.0](LICENSE). Official use is free; independent inspection and local evaluation are permitted. Unauthorized production reuse, redistribution and commercialization of newly licensed material require permission. Earlier MIT-licensed releases and previously licensed portions retain their original permissions; see [LICENSE-MIT-LEGACY.txt](LICENSE-MIT-LEGACY.txt) and the historical revisions. Third-party material retains its own terms.

The project is source-available, not OSI open source. For security reports, contact the maintainer privately at contact@sagarsharma.in; do not include credentials or real customer data.
