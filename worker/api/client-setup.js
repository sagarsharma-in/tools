// BACKEND API ENDPOINT #5: /api/client-setup (Used by Tool #5 - App Setup & MFA)
// Answers /api/client-setup (served as /tools/api/client-setup).
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, identifyEmailProvider } = makeHelpers(env, request);
  const rawInput = (url.searchParams.get('input') || '').trim().toLowerCase();
  const isEmail = rawInput.includes('@');
  const domain = (isEmail ? rawInput.split('@').pop() : rawInput)
    .replace(/^(https?:\/\/)?(www\.)?/, '')
    .split('/')[0];
  const emailExample = isEmail ? rawInput : `user@${domain}`;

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

  const cleanMx = mxRecords.filter(r => r.type === 15).map(r => r.data.replace(/\.$/, ''));
  const mxJoined = cleanMx.join(' ').toLowerCase();
  const autoCnames = autodiscoverRecords.filter(r => r.type === 5).map(r => r.data.replace(/\.$/, '').toLowerCase());
  const autoSrv = srvRecords.filter(r => r.type === 33).map(r => r.data.replace(/\.$/, '').toLowerCase());
  const autoJoined = [...autoCnames, ...autoSrv].join(' ');
  const detectedProvider = identifyEmailProvider(cleanMx, domain);

  let profileKey = 'CUSTOM_IMAP';
  if (mxJoined.includes('google.com') || mxJoined.includes('googlemail.com')) {
    profileKey = 'GOOGLE';
  } else if (
    mxJoined.includes('mail.protection.outlook.com') ||
    autoJoined.includes('autodiscover.outlook.com') ||
    (realmData && realmData.NameSpaceType && realmData.NameSpaceType !== 'Unknown' && cleanMx.length === 0)
  ) {
    profileKey = 'M365';
  } else if (mxJoined.includes('zoho.')) {
    profileKey = 'ZOHO';
  } else if (mxJoined.includes('protonmail.ch') || mxJoined.includes('proton.me')) {
    profileKey = 'PROTON';
  } else if (mxJoined.includes('messagingengine.com')) {
    profileKey = 'FASTMAIL';
  } else if (mxJoined.includes('titan.email') || mxJoined.includes('flockmail.com')) {
    profileKey = 'TITAN';
  } else if (mxJoined.includes('emailsrvr.com') || autoJoined.includes('emailsrvr.com')) {
    profileKey = 'RACKSPACE';
  } else if (mxJoined.includes('secureserver.net')) {
    profileKey = 'GODADDY';
  } else if (mxJoined.includes('privateemail.com')) {
    profileKey = 'NAMECHEAP';
  } else if (mxJoined.includes('ionos.') || mxJoined.includes('1and1.')) {
    profileKey = 'IONOS';
  } else if (mxJoined.includes('hostinger.')) {
    profileKey = 'HOSTINGER';
  }

  const federationType = realmData?.NameSpaceType || 'None';
  const ssoLoginHost = realmData?.AuthURL ? realmData.AuthURL.split('/')[2] : null;

  return new Response(JSON.stringify({
    domain,
    emailExample,
    detectedProvider,
    profileKey,
    mx: cleanMx,
    autodiscover: [...autoCnames, ...autoSrv],
    federationType,
    ssoLoginHost
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
