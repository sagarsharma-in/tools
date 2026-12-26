// BACKEND API ENDPOINT #5: /api/client-setup (Used by Tool #5 - App Setup & MFA)
// Answers /api/client-setup (served as /tools/api/client-setup).
import { classifyMailProvider, isMicrosoftPersonal } from "../lib/mail-providers.js";
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS } = makeHelpers(env, request);
  const rawInput = (url.searchParams.get('input') || '').trim().toLowerCase();
  const isEmail = rawInput.includes('@');
  const domain = (isEmail ? rawInput.split('@').pop() : rawInput)
    .replace(/^(https?:\/\/)?(www\.)?/, '')
    .split('/')[0];
  const emailExample = `user@${domain}`; // Never echo a supplied mailbox local part.

  if (!domain || !domain.includes('.')) {
    return new Response(JSON.stringify({ error: 'Please enter a valid email address or domain name (e.g. user@example.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const [mxRecords, autodiscoverRecords, srvRecords, realmData] = await Promise.all([
    queryDNS(domain, 'MX'),
    queryDNS(`autodiscover.${domain}`, 'CNAME'),
    queryDNS(`_autodiscover._tcp.${domain}`, 'SRV'),
    (async () => {
      try {
        const r = await fetch(`https://login.microsoftonline.com/getuserrealm.srf?login=user@${encodeURIComponent(domain)}&json=1`);
        if (r.ok) return await r.json();
      } catch {}
      return null;
    })()
  ]);

  const detected = classifyMailProvider(mxRecords.filter(r => r.type === 15).map(r => r.data), domain);
  const cleanMx = detected.routing.records.map(r => `${r.priority} ${r.host}`);
  const autoCnames = autodiscoverRecords.filter(r => r.type === 5).map(r => r.data.replace(/\.$/, '').toLowerCase());
  const autoSrv = srvRecords.filter(r => r.type === 33).map(r => r.data.replace(/\.$/, '').toLowerCase());
  const personal = isMicrosoftPersonal(domain);
  // Known consumer domains have documented settings. A realm alone does not
  // establish a mailbox provider, especially when an inbound gateway is used.
  const profileKey = personal ? 'OUTLOOK_PERSONAL' : detected.profile;
  const detectedProvider = personal ? 'Microsoft Outlook.com (Personal)' : detected.name;
  let ssoLoginHost = null;
  try { ssoLoginHost = new URL(realmData?.AuthURL).hostname.toLowerCase(); } catch {}
  const consumerAuth = ssoLoginHost === 'login.live.com';
  const federationType = personal || consumerAuth ? 'Personal Microsoft account' : realmData?.NameSpaceType || 'None';

  return new Response(JSON.stringify({
    domain,
    emailExample,
    detectedProvider,
    profileKey,
    mx: cleanMx,
    mailRouting: detected.routing,
    autodiscover: [...autoCnames, ...autoSrv],
    federationType,
    ssoLoginHost
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
