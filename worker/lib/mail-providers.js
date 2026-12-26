// Shared MX classification for all tools. A gateway is not proof of the mailbox provider.
const PERSONAL = new Set(['outlook.com','hotmail.com','live.com','msn.com']);
export const isMicrosoftPersonal = domain => PERSONAL.has(String(domain || '').toLowerCase().replace(/\.$/,''));
const matches = (host,suffix) => host === suffix || host.endsWith('.'+suffix);
    const emailProviders = [
      { match: 'google.com', name: 'Google Workspace (Gmail for Business)', profile: 'GOOGLE' },
      { match: 'googlemail.com', name: 'Google Workspace (Gmail for Business)', profile: 'GOOGLE' },
      { match: 'olc.protection.outlook.com', name: 'Microsoft Outlook.com (Personal)', profile: 'OUTLOOK_PERSONAL' },
      { match: 'mail.protection.outlook.com', name: 'Microsoft 365 (Exchange Online)', profile: 'M365' },
      { match: 'zoho.com', name: 'Zoho Mail (Global)', profile: 'ZOHO' },
      { match: 'zoho.in', name: 'Zoho Mail (India)', profile: 'ZOHO' },
      { match: 'zoho.eu', name: 'Zoho Mail (Europe)', profile: 'ZOHO' },
      { match: 'zoho.jp', name: 'Zoho Mail (Japan)', profile: 'ZOHO' },
      { match: 'zoho.com.au', name: 'Zoho Mail (Australia)', profile: 'ZOHO' },
      { match: 'protonmail.ch', name: 'Proton Mail', profile: 'PROTON' },
      { match: 'proton.me', name: 'Proton Mail', profile: 'PROTON' },
      { match: 'messagingengine.com', name: 'Fastmail', profile: 'FASTMAIL' },
      { match: 'tutanota.de', name: 'Tuta Mail' },
      { match: 'titan.email', name: 'Titan Email', profile: 'TITAN' },
      { match: 'flockmail.com', name: 'Titan / FlockMail', profile: 'TITAN' },
      { match: 'emailsrvr.com', name: 'Rackspace Email / Hosted Exchange', profile: 'RACKSPACE' },
      { match: 'secureserver.net', name: 'GoDaddy Workspace Email', profile: 'GODADDY' },
      { match: 'mimecast.com', name: 'Mimecast Email Security Gateway' },
      { match: 'pphosted.com', name: 'Proofpoint Email Security' },
      { match: 'ppe-hosted.com', name: 'Proofpoint Essentials' },
      { match: 'barracudanetworks.com', name: 'Barracuda Email Security Gateway' },
      { match: 'iphmx.com', name: 'Cisco Secure Email (IronPort)' },
      { match: 'icloud.com', name: 'Apple iCloud+ Custom Domain Mail' },
      { match: 'yahoodns.net', name: 'Yahoo Business Mail' },
      { match: 'privateemail.com', name: 'Namecheap Private Email', profile: 'NAMECHEAP' },
      { match: 'registrar-servers.com', name: 'Namecheap Basic Email / Forwarding' },
      { match: 'forwardemail.net', name: 'ForwardEmail.net' },
      { match: 'improvmx.com', name: 'ImprovMX Email Forwarding' },
      { match: 'cloudflare.net', name: 'Cloudflare Email Routing' },
      { match: 'amazonses.com', name: 'Amazon SES / WorkMail' },
      { match: 'awsapps.com', name: 'Amazon WorkMail' },
      { match: 'mailgun.org', name: 'Mailgun' },
      { match: 'sendgrid.net', name: 'SendGrid' },
      { match: 'ovh.net', name: 'OVHcloud Mail' },
      { match: 'ionos.de', name: 'IONOS Mail', profile: 'IONOS' },
      { match: 'ionos.co.uk', name: 'IONOS Mail', profile: 'IONOS' },
      { match: '1and1.de', name: 'IONOS Mail', profile: 'IONOS' },
      { match: '1and1.co.uk', name: 'IONOS Mail', profile: 'IONOS' },
      { match: 'ionos.com', name: 'IONOS Mail', profile: 'IONOS' },
      { match: '1and1.com', name: 'IONOS (1&1) Mail', profile: 'IONOS' },
      { match: 'hostinger.com', name: 'Hostinger Business Email', profile: 'HOSTINGER' },
      { match: 'hostedemail.com', name: 'Tucows / Hover / OpenSRS Hosted Email' },
      { match: 'rediffmailpro.com', name: 'Rediffmail Pro' },
      { match: 'yandex.net', name: 'Yandex 360 Mail' }
    ];
// MX preference is a routing order, not a mailbox identity or a traffic percentage.
export function parseMxRecords(mxList) {
  const unique = new Map();
  for (const value of mxList || []) {
    const m = String(value).trim().toLowerCase().match(/^(\d{1,5})\s+(\S+)$/);
    if (!m || Number(m[1]) > 65535) continue;
    const host = m[2] === '.' ? '.' : m[2].replace(/\.$/, '');
    if (host !== '.' && !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) continue;
    const priority = Number(m[1]);
    unique.set(`${priority} ${host}`, {priority, host});
  }
  return [...unique.values()].sort((a,b)=>a.priority-b.priority || a.host.localeCompare(b.host));
}
export function classifyMailProvider(mxList, domainName) {
  const records = parseMxRecords(mxList);
  const nullMx = records.some(r=>r.host === '.');
  const hosts = records.filter(r=>r.host !== '.');
  const domain = String(domainName || '').toLowerCase().replace(/\.$/,'');
  const groups = new Map();
  for (const record of hosts) {
    const p = emailProviders.find(p=>matches(record.host,p.match));
    const name = p?.name || (domain && matches(record.host,domain) ? 'Self-hosted / custom mail server' : 'Unknown mail service');
    // Keep regional settings separate, but group multiple hostnames of one provider.
    const key = p ? `${p.profile || 'unknown'}:${name}` : `unknown:${name}`;
    if (!groups.has(key)) groups.set(key,{name,profile:p?.profile || 'CUSTOM_IMAP',records:[]});
    groups.get(key).records.push(record);
  }
  const providers = [...groups.values()];
  const routing = {records,providers,primaryPriority:hosts[0]?.priority ?? null, nullMx, mixed:providers.length>1};
  if (nullMx) return {name:hosts.length || records[0].priority!==0 ? 'Conflicting or invalid null MX configuration' : 'Domain does not accept incoming mail (null MX)',profile:'CUSTOM_IMAP',routing};
  if (!hosts.length) return {name:'No MX records returned',profile:'CUSTOM_IMAP',routing};
  if (providers.length>1) return {name:'Mixed MX providers — verify mailbox host',profile:'CUSTOM_IMAP',routing};
  const group = providers[0];
  return {name:group.name === 'Unknown mail service' ? `Custom Mail Server (${hosts[0].host})` : group.name,profile:group.profile,routing};
}
