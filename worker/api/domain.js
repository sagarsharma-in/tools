// BACKEND API ENDPOINT #1: /api (Used by Tool #1 - Domain & Email Diagnostic)
// Answers /api (served as /tools/api).
import { connect } from "cloudflare:sockets";
import { classifyMailProvider } from "../lib/mail-providers.js";
import { makeHelpers } from "../lib/helpers.js";
import { normalizeRegistryDomain, httpsRegistryUrl, registryLinks, rdapBases, isMatchingRdap, validWhoisHost, parseWhoisDate } from "../lib/domain-registry.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal, lookupIpOrg } = makeHelpers(env, request);
  let rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  if (rawDomain.includes('@')) {
    rawDomain = rawDomain.split('@').pop().replace(/[>\s]+$/g, '');
  }
  const domain = normalizeRegistryDomain(rawDomain
    .replace(/^(https?:\/\/)?(www\.)?/, '')
    .split('/')[0]
    .split('?')[0]
    .replace(/\.+$/, ''));

  if (!domain) {
    return new Response(JSON.stringify({ error: 'Please enter a valid domain name (e.g. example.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  // Helper: Raw TCP Port 43 WHOIS query via Cloudflare Workers sockets
  async function queryWhoisServer(host, query, timeoutMs = 3000) {
    if (!validWhoisHost(host)) return '';
    let socket;
    let timer;
    try {
      socket = connect({ hostname: host, port: 43 });
      timer = setTimeout(() => {
        try { socket.close(); } catch {}
      }, timeoutMs);

      const writer = socket.writable.getWriter();
      await writer.write(new TextEncoder().encode(`${query}\r\n`));
      writer.releaseLock();

      const reader = socket.readable.getReader();
      const decoder = new TextDecoder();
      let text = '';
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        text += decoder.decode(value, { stream: true });
        if (text.length > 65536) break;
      }
      reader.releaseLock();
      clearTimeout(timer);
      try { socket.close(); } catch {}
      return text;
    } catch {
      if (timer) clearTimeout(timer);
      if (socket) {
        try { socket.close(); } catch {}
      }
      return '';
    }
  }

  // Helper: Parse raw Port 43 WHOIS text into our standard WHOIS/RDAP structure
  function parseRawWhois(raw, whoisHost) {
    const pick = (regex) => {
      const m = raw.match(regex);
      return m ? m[1].trim() : null;
    };

    // Registry-specific labels (JPRS and Nominet) normalized before parsing.
    raw = raw.replace(/^\s*\[(Name Server|Registered Date|Creation Date|Expiration Date|Last Updated|Status)\]\s*/gim,'$1: ')
      .replace(/^\s*\[登録年月日\]\s*/gm,'Creation Date: ')
      .replace(/^\s*\[有効期限\]\s*/gm,'Expiration Date: ')
      .replace(/^\s*\[最終更新\]\s*/gm,'Updated Date: ')
      .replace(/^\s*Registered on:\s*/gim,'Creation Date: ');
    const registrar = pick(/^\s*(?:Registrar|Sponsoring Registrar|Registrar Name|registrar_name):\s*(.+)$/im);
    const registered = parseWhoisDate(
      pick(/^\s*(?:Creation Date|Registered Date|Created On|Created Date|Created|Registered On|Registration Date|Domain Registration Date|registered):\s*(.+)$/im)
    );
    const expires = parseWhoisDate(
      pick(/^\s*(?:Registry Expiry Date|Expiration Date|Expiry Date|Expiry date|Expires On|Registrar Registration Expiration Date|Paid-till|Expire Date|expires|renewal date|valid until):\s*(.+)$/im)
    );
    const updated = parseWhoisDate(
      pick(/^\s*(?:Updated Date|Last Updated On|Last Updated|Last Modified|Changed|modified):\s*(.+)$/im)
    );

    let daysUntilExpiry = null;
    if (expires) {
      const expMs = Date.parse(`${expires}T00:00:00Z`);
      if (!isNaN(expMs)) {
        daysUntilExpiry = Math.ceil((expMs - Date.now()) / 86400000);
      }
    }

    const nsMatches = [
      ...raw.matchAll(/^\s*(?:Name Server|DNS|nserver|Nameserver):\s*([^\s]+)/gim)
    ].map(m => m[1].toLowerCase().replace(/\.$/, ''));

    const statusMatches = [
      ...raw.matchAll(/^\s*(?:Domain Status|Status):\s*(.+)$/gim)
    ].map(m => m[1].trim().split(/\s+https?:\/\//i)[0].trim());

    return {
      available: true,
      registrar: registrar || null,
      ianaId: pick(/^\s*Registrar IANA ID:\s*(\d+)/im),
      referralUrl: pick(/^\s*(?:Registrar URL|URL):\s*(https?:\/\/\S+)/im),
      registrarEmail: pick(/^\s*Registrar Email:\s*(\S+)/im),
      abuseEmail: pick(/^\s*Registrar Abuse Contact Email:\s*(\S+)/im),
      abusePhone: pick(/^\s*Registrar Abuse Contact Phone:\s*(.+)$/im),
      dates: { registered, expires, updated },
      daysUntilExpiry,
      statuses: [...new Set(statusMatches.filter(Boolean))],
      hasCriticalStatus: statusMatches.some(s => /hold|redemption|pending\s*delete|inactive/i.test(s)),
      contacts: [],
      rdapNameservers: [...new Set(nsMatches.filter(Boolean))],
      whoisServer: whoisHost
    };
  }

  // Helper: Universal Port 43 WHOIS fallback for any TLD without RDAP (e.g. .mx, .de, .jp, .au, etc.)
  async function getDomainWhoisFallback(d) {
    const tld = d.split('.').pop().toLowerCase();

    // Fast-path map for common WHOIS-only ccTLDs (skips the IANA round-trip)
    const knownWhois = {
      mx: 'whois.mx',
      de: 'whois.denic.de',
      jp: 'whois.jprs.jp',
      it: 'whois.nic.it',
      ru: 'whois.tcinet.ru',
      cn: 'whois.cnnic.cn',
      au: 'whois.auda.org.au',
      uk: 'whois.nic.uk',
      eu: 'whois.eu',
      nl: 'whois.domain-registry.nl',
      be: 'whois.dns.be',
      ch: 'whois.nic.ch',
      se: 'whois.iis.se',
      no: 'whois.norid.no',
      dk: 'whois.punktum.dk',
      es: 'whois.nic.es',
      co: 'whois.registry.co',
      nz: 'whois.irs.net.nz',
      sg: 'whois.sgnic.sg',
      hk: 'whois.hkirc.hk',
      kr: 'whois.kr',
      tw: 'whois.twnic.net.tw',
      za: 'whois.registry.net.za'
    };

    let whoisHost = knownWhois[tld] || null;

    // Dynamically discover the authoritative WHOIS server via IANA for any other TLD
    if (!whoisHost) {
      const ianaText = await queryWhoisServer('whois.iana.org', tld, 2500);
      const m = ianaText.match(/^[ \t]*(?:whois|refer):[ \t]*([a-z0-9.-]+)[ \t]*$/im);
      if (m) whoisHost = m[1].trim();
    }
    if (!validWhoisHost(whoisHost)) return null;

    // Special query flags required by a few registries (e.g. .jp English output, .de full output)
    const queryStr = whoisHost === 'whois.jprs.jp'
      ? `${d}/e`
      : whoisHost === 'whois.denic.de'
      ? `-T dn,ace ${d}`
      : d;

    const raw = await queryWhoisServer(whoisHost, queryStr, 3000);
    if (!raw || /no_object_found|no match for|not found|status:\s*free|no entries found|rate limit exceeded|query limit exceeded/i.test(raw)) {
      return null;
    }

    // Require a matching domain record, not registry help text or a quota notice.
    if (!raw.split(/\r?\n/).some(line => {
      const m = line.match(/^\s*(?:Domain(?: Name)?\s*:|\[Domain Name\]|\[ドメイン名\]|domain\s*:|\[Domain\])\s*(\S+)/i);
      return m && normalizeRegistryDomain(m[1]) === d;
    }) && !raw.split(/\r?\n/).some((line,i,all)=>/^\s*Domain name:\s*$/i.test(line)&&normalizeRegistryDomain(all[i+1]?.trim())===d)) return null;
    let parsed = parseRawWhois(raw, whoisHost);

    // Follow thin-registry referral (e.g. "Registrar WHOIS Server: whois.godaddy.com")
    const refMatch = raw.match(/^\s*(?:Registrar WHOIS Server|Whois Server):\s*([a-z0-9.-]+)/im);
    const refHost = refMatch ? refMatch[1].trim().toLowerCase() : null;
    if (validWhoisHost(refHost) && refHost !== whoisHost.toLowerCase() && !parsed.dates.expires) {
      const refRaw = await queryWhoisServer(refHost, d, 2500);
      if (refRaw && refRaw.split(/\r?\n/).some(line=>{const m=line.match(/^\s*Domain(?: Name)?:\s*(\S+)/i);return m&&normalizeRegistryDomain(m[1])===d;})) {
        parsed = mergeRdap(parsed, parseRawWhois(refRaw, refHost));
      }
    }

    if (!parsed.registrar && !parsed.dates.expires && !parsed.dates.registered && parsed.rdapNameservers.length === 0) {
      return null;
    }

    return {
      ...parsed,
      registrar: parsed.registrar || 'Not published by registry'
    };
  }

  // Helper: Parse jCard (vCardArray) contact details from an RDAP entity
  function parseVcard(entity) {
    const out = { name: null, org: null, street: null, city: null, state: null, postalCode: null, country: null, phone: null, email: null, url: null };
    const entries = entity?.vcardArray?.[1];
    if (!Array.isArray(entries)) return out;

    for (const item of entries) {
      const field = (item[0] || '').toLowerCase();
      const params = item[1] || {};
      const val = item[3];
      if (!val) continue;

      if (field === 'fn' && !out.name) {
        out.name = Array.isArray(val) ? val.join(' ') : String(val);
      } else if (field === 'org' && !out.org) {
        out.org = Array.isArray(val) ? val.filter(Boolean).join(' ') : String(val);
      } else if (field === 'email' && !out.email) {
        out.email = String(val);
      } else if (field === 'tel' && !out.phone) {
        out.phone = String(val).replace(/^tel:/i, '');
      } else if (field === 'url' && !out.url) {
        out.url = String(val);
      } else if (field === 'adr') {
        if (Array.isArray(val)) {
          const streetPart = [val[0], val[1], val[2]].flat().filter(Boolean).join(', ');
          if (streetPart) out.street = streetPart;
          if (val[3]) out.city = String(val[3]);
          if (val[4]) out.state = String(val[4]);
          if (val[5]) out.postalCode = String(val[5]);
          if (val[6]) out.country = String(val[6]);
        }
        if (!out.street && params.label) {
          out.street = String(params.label).replace(/\r?\n/g, ', ');
        }
      }
    }
    return out;
  }

  // Helper: Extract full WHOIS/RDAP structure from RDAP JSON
  function parseFullRdap(data) {
    const result = {
      registrar: null,
      ianaId: null,
      referralUrl: null,
      registrarEmail: null,
      abuseEmail: null,
      abusePhone: null,
      dates: { registered: null, expires: null, updated: null },
      daysUntilExpiry: null,
      statuses: [],
      hasCriticalStatus: false,
      contacts: [],
      rdapNameservers: [],
      whoisServer: data?.port43 || null
    };
    if (!data || typeof data !== 'object') return result;

    // 1. Important Dates (registration, expiration, last changed)
    const fmtDate = (iso) => {
      if (!iso) return null;
      const m = String(iso).match(/^(\d{4}-\d{2}-\d{2})/);
      return m ? m[1] : String(iso);
    };
    for (const ev of data.events || []) {
      const action = (ev.eventAction || '').toLowerCase();
      if (action === 'registration' && !result.dates.registered) result.dates.registered = fmtDate(ev.eventDate);
      if (action === 'expiration' && !result.dates.expires) result.dates.expires = fmtDate(ev.eventDate);
      if ((action === 'last changed' || action === 'last update of rdap database') && !result.dates.updated) {
        if (action === 'last changed') result.dates.updated = fmtDate(ev.eventDate);
      }
    }
    if (result.dates.expires) {
      const expMs = Date.parse(result.dates.expires + 'T00:00:00Z');
      if (!isNaN(expMs)) {
        result.daysUntilExpiry = Math.ceil((expMs - Date.now()) / 86400000);
      }
    }

    // 2. EPP Domain Statuses
    if (Array.isArray(data.status)) {
      result.statuses = [...new Set(data.status.map(s => String(s).trim()).filter(Boolean))];
      result.hasCriticalStatus = result.statuses.some(s => /hold|redemption|pending\s*delete|inactive/i.test(s));
    }

    // 3. RDAP Nameservers
    if (Array.isArray(data.nameservers)) {
      result.rdapNameservers = data.nameservers
        .map(n => (n.ldhName || '').toLowerCase().replace(/\.$/, ''))
        .filter(Boolean);
    }

    // 4. Walk Entities (Registrar, Abuse, Registrant, Admin, Tech)
    const seenRoles = new Set();
    const walkEntities = (entities) => {
      if (!Array.isArray(entities)) return;
      for (const ent of entities) {
        const roles = (ent.roles || []).map(r => r.toLowerCase());
        const vc = parseVcard(ent);

        if (roles.includes('registrar')) {
          if (!result.registrar) result.registrar = vc.name || vc.org || (ent.handle ? `Registrar Handle: ${ent.handle}` : null);
          if (!result.registrarEmail && vc.email) result.registrarEmail = vc.email;
          if (!result.referralUrl && vc.url) result.referralUrl = vc.url;
          if (!result.referralUrl && Array.isArray(ent.links)) {
            const aboutLink = ent.links.find(l => l.href && /^https?:\/\//i.test(l.href) && l.rel !== 'self');
            if (aboutLink) result.referralUrl = aboutLink.href;
          }
          if (!result.ianaId && Array.isArray(ent.publicIds)) {
            const iana = ent.publicIds.find(p => /iana/i.test(p.type || ''));
            if (iana?.identifier) result.ianaId = String(iana.identifier);
          }
        }

        if (roles.includes('abuse')) {
          if (!result.abuseEmail && vc.email) result.abuseEmail = vc.email;
          if (!result.abusePhone && vc.phone) result.abusePhone = vc.phone;
        }

        for (const contactRole of ['registrant', 'administrative', 'technical']) {
          if (roles.includes(contactRole) && !seenRoles.has(contactRole)) {
            const hasData = vc.name || vc.org || vc.street || vc.city || vc.country || vc.phone || vc.email;
            if (hasData) {
              seenRoles.add(contactRole);
              result.contacts.push({
                role: contactRole === 'administrative' ? 'Admin Contact' : contactRole === 'technical' ? 'Technical Contact' : 'Registrant Contact',
                ...vc
              });
            }
          }
        }

        if (Array.isArray(ent.entities)) walkEntities(ent.entities);
      }
    };
    walkEntities(data.entities);
    return result;
  }

  // Helper: Merge thin-registry RDAP/WHOIS + registrar RDAP/WHOIS so we never lose fields
  function mergeRdap(primary, secondary) {
    if (!secondary) return primary;
    const m = { ...primary };
    m.registrar = primary.registrar || secondary.registrar;
    m.ianaId = primary.ianaId || secondary.ianaId;
    m.referralUrl = primary.referralUrl || secondary.referralUrl;
    m.registrarEmail = primary.registrarEmail || secondary.registrarEmail;
    m.abuseEmail = primary.abuseEmail || secondary.abuseEmail;
    m.abusePhone = primary.abusePhone || secondary.abusePhone;
    m.whoisServer = primary.whoisServer || secondary.whoisServer;
    m.dates = {
      registered: primary.dates.registered || secondary.dates.registered,
      expires: primary.dates.expires || secondary.dates.expires,
      updated: primary.dates.updated || secondary.dates.updated
    };
    m.daysUntilExpiry = primary.daysUntilExpiry !== null ? primary.daysUntilExpiry : secondary.daysUntilExpiry;
    m.statuses = primary.statuses.length ? primary.statuses : secondary.statuses;
    m.hasCriticalStatus = primary.hasCriticalStatus || secondary.hasCriticalStatus;
    m.contacts = secondary.contacts.length > primary.contacts.length ? secondary.contacts : primary.contacts;
    m.rdapNameservers = primary.rdapNameservers.length ? primary.rdapNameservers : secondary.rdapNameservers;
    return m;
  }

  /**
   * [EXTERNAL API #3]: IANA RDAP Bootstrap + Thin-Registry Follow-Through + Universal Port 43 WHOIS Fallback
   */
  async function getDomainRdap(d) {
    const tld = d.split('.').pop().toLowerCase();
    const headers = { Accept: 'application/rdap+json, application/json' };
    const links = registryLinks(tld);
    const allowWhois = url.searchParams.get('legacyWhois') === '1';
    let bootstrap = null, attempts = [], rawRdap = null, fetchedOrigin = '';
    // No HTTP downgrade or credential forwarding. Registry redirects are limited
    // to HTTPS domain records; never follow arbitrary URLs from error bodies.
    async function getJson(target, {metadata=false}={}) {
      const c = new AbortController();
      const timer = setTimeout(()=>c.abort(), 3000);
      try {
        let u=httpsRegistryUrl(target);
        for(let hop=0;u && hop<=1;hop++) {
          if(!metadata && !u.pathname.toLowerCase().endsWith('/domain/'+encodeURIComponent(d).toLowerCase())) return {status:'invalid_endpoint'};
          const r=await fetch(u.href,{headers,signal:c.signal,redirect:'manual',...(metadata?{cf:{cacheTtl:86400,cacheEverything:true}}:{cache:'no-store'})});
          if([301,302,303,307,308].includes(r.status) && !metadata && hop===0) {
            const loc=r.headers.get('Location');
            if(r.body) await r.body.cancel();
            u=loc?httpsRegistryUrl(new URL(loc,u).href):null; continue;
          }
          if(!r.ok) { if(r.body) await r.body.cancel(); return {status:`HTTP ${r.status}`}; }
          return {status:'ok',data:await r.json(),origin:u.origin};
        }
        return {status:'redirect_unavailable'};
      } catch { return {status:'unavailable'}; }
      finally { clearTimeout(timer); }
    }
    const discovery=await getJson('https://data.iana.org/rdap/dns.json',{metadata:true});
    bootstrap=discovery.data;
    const bases=rdapBases(bootstrap,tld);
    for(const base of bases) {
      const r=await getJson(`${base}domain/${encodeURIComponent(d)}`);
      const valid=isMatchingRdap(r.data,d);
      attempts.push({source:new URL(base).hostname,status:valid?'ok':r.status==='ok'?'no_matching_record':r.status});
      if(valid) {rawRdap=r.data;fetchedOrigin=r.origin;break;}
    }
    if(rawRdap) {
      let parsed=parseFullRdap(rawRdap);
      // Only an explicit related domain record from the authoritative response.
      const related=Array.isArray(rawRdap.links)&&rawRdap.links.find(l=>l.rel==='related'&&httpsRegistryUrl(l.href)&&new URL(l.href).origin!==fetchedOrigin&&new URL(l.href).pathname.toLowerCase().endsWith('/domain/'+encodeURIComponent(d).toLowerCase()));
      if(related && (!parsed.registrar || !parsed.dates.expires)) {
        const r=await getJson(related.href);
        if(isMatchingRdap(r.data,d)) parsed=mergeRdap(parsed,parseFullRdap(r.data));
      }
      return {...parsed,available:true,registrar:parsed.registrar||'Not published by registry',registrationSource:'RDAP (HTTPS)',registrationDomain:d,registryLinks:links,registrationAttempts:attempts};
    }
    if(allowWhois && tld!=='sv') {
      const whois=await getDomainWhoisFallback(d);
      if(whois) return {...whois,registrationSource:'WHOIS (unencrypted TCP)',registrationDomain:d,registryLinks:links,registrationAttempts:attempts};
      attempts.push({source:'Registry WHOIS',status:'no_usable_record'});
    }
    const reason=tld==='sv'?'SVNet does not advertise a standard public RDAP or WHOIS endpoint. Contact the registry for registration information.':bases.length?'The registry did not return a matching public RDAP record. This does not prove the domain is unregistered.':bootstrap?'No HTTPS RDAP endpoint was found in the registry directory.':'The registry directory could not be reached.';
    return {available:false,registrar:'Registration data unavailable',ianaId:null,referralUrl:null,registrarEmail:null,abuseEmail:null,abusePhone:null,dates:{registered:null,expires:null,updated:null},daysUntilExpiry:null,statuses:[],hasCriticalStatus:false,contacts:[],rdapNameservers:[],whoisServer:null,registrationSource:null,registrationDomain:d,registryLinks:links,registrationAttempts:attempts,registrationReason:reason,legacyWhoisAllowed:allowWhois};
  }

  // Known Portal URLs for 1-Click Login Buttons
  const portalPortals = [
    { match: 'namecheap', label: 'Namecheap', url: 'https://ap.www.namecheap.com/domains/list/' },
    { match: 'godaddy', label: 'GoDaddy', url: 'https://dcc.godaddy.com/control/portfolio' },
    { match: 'wild west', label: 'GoDaddy / Wild West', url: 'https://dcc.godaddy.com/control/portfolio' },
    { match: 'secureserver', label: 'GoDaddy', url: 'https://dcc.godaddy.com/control/portfolio' },
    { match: 'cloudflare', label: 'Cloudflare', url: 'https://dash.cloudflare.com/' },
    { match: 'network solutions', label: 'Network Solutions', url: 'https://my.networksolutions.com/' },
    { match: 'web.com', label: 'Web.com', url: 'https://www.web.com/my-account/login' },
    { match: 'register.com', label: 'Register.com', url: 'https://my.register.com/' },
    { match: 'squarespace', label: 'Squarespace', url: 'https://account.squarespace.com/domains' },
    { match: 'google', label: 'Google / Squarespace', url: 'https://account.squarespace.com/domains' },
    { match: 'amazon', label: 'AWS Route 53', url: 'https://console.aws.amazon.com/route53/v2/hostedzones' },
    { match: 'route 53', label: 'AWS Route 53', url: 'https://console.aws.amazon.com/route53/v2/hostedzones' },
    { match: 'azure', label: 'Microsoft Azure', url: 'https://portal.azure.com/' },
    { match: 'microsoft 365', label: 'Microsoft 365 Admin', url: 'https://admin.microsoft.com/#/Domains' },
    { match: 'hostinger', label: 'Hostinger', url: 'https://hpanel.hostinger.com/domains' },
    { match: 'bluehost', label: 'Bluehost', url: 'https://www.bluehost.com/my-account/login' },
    { match: 'unified layer', label: 'Bluehost / HostGator', url: 'https://www.bluehost.com/my-account/login' },
    { match: 'hostgator', label: 'HostGator', url: 'https://portal.hostgator.com/domain/manage' },
    { match: 'ionos', label: 'IONOS', url: 'https://my.ionos.com/domains' },
    { match: '1&1', label: 'IONOS (1&1)', url: 'https://my.ionos.com/domains' },
    { match: 'wix', label: 'Wix', url: 'https://www.wix.com/my-account/domains' },
    { match: 'shopify', label: 'Shopify Admin', url: 'https://admin.shopify.com/' },
    { match: 'wordpress.com', label: 'WordPress.com', url: 'https://wordpress.com/domains/manage' },
    { match: 'automattic', label: 'WordPress.com', url: 'https://wordpress.com/domains/manage' },
    { match: 'siteground', label: 'SiteGround', url: 'https://my.siteground.com/' },
    { match: 'dreamhost', label: 'DreamHost', url: 'https://panel.dreamhost.com/' },
    { match: 'hover', label: 'Hover', url: 'https://www.hover.com/control_panel' },
    { match: 'porkbun', label: 'Porkbun', url: 'https://porkbun.com/account/domainsSpeedy' },
    { match: 'name.com', label: 'Name.com', url: 'https://www.name.com/account/domain' },
    { match: 'dynadot', label: 'Dynadot', url: 'https://www.dynadot.com/account/domain/name/list.html' },
    { match: 'gandi', label: 'Gandi.net', url: 'https://admin.gandi.net/domain' },
    { match: 'ovh', label: 'OVHcloud', url: 'https://www.ovh.com/manager/' },
    { match: 'digitalocean', label: 'DigitalOcean', url: 'https://cloud.digitalocean.com/networking/domains' },
    { match: 'bigrock', label: 'BigRock', url: 'https://manage.bigrock.in/' },
    { match: 'enom', label: 'Enom', url: 'https://www.enom.com/login.asp' },
    { match: 'tucows', label: 'Tucows / Hover', url: 'https://www.hover.com/control_panel' },
    { match: 'wp engine', label: 'WP Engine', url: 'https://my.wpengine.com/' }
  ];

  function findPortalLink(providerName) {
    if (!providerName) return null;
    const lower = providerName.toLowerCase();
    for (const p of portalPortals) {
      if (lower.includes(p.match)) return p;
    }
    return null;
  }

  // Helper: Identify DNS Hosting Provider from Name Servers (NS)
  async function identifyNsProvider(nsList) {
    if (!nsList || nsList.length === 0) return 'None (No NS records found)';
    const ns = nsList[0].toLowerCase().replace(/\.$/, '');

    const knownProviders = [
      { match: 'domaincontrol.com', name: 'GoDaddy' },
      { match: 'secureserver.net', name: 'GoDaddy' },
      { match: 'cloudflare.com', name: 'Cloudflare' },
      { match: 'worldnic.com', name: 'Network Solutions (Web.com)' },
      { match: 'netsolhost.com', name: 'Network Solutions' },
      { match: 'register.com', name: 'Register.com (Web.com)' },
      { match: 'awsdns', name: 'Amazon Route 53 (AWS)' },
      { match: 'azure-dns', name: 'Microsoft Azure DNS' },
      { match: 'bdm.microsoftonline.com', name: 'Microsoft 365 (Microsoft-managed DNS)' },
      { match: 'googledomains.com', name: 'Google Cloud DNS / Squarespace' },
      { match: 'google.com', name: 'Google Cloud DNS' },
      { match: 'registrar-servers.com', name: 'Namecheap' },
      { match: 'namecheaphosting.com', name: 'Namecheap Web Hosting' },
      { match: 'hostgator', name: 'HostGator' },
      { match: 'websitewelcome.com', name: 'HostGator (cPanel)' },
      { match: 'bluehost.com', name: 'Bluehost' },
      { match: 'unifiedlayer.com', name: 'Bluehost / Endurance International' },
      { match: 'dns-parking.com', name: 'Hostinger' },
      { match: 'hostinger', name: 'Hostinger' },
      { match: 'siteground', name: 'SiteGround' },
      { match: 'sgvps.net', name: 'SiteGround' },
      { match: 'wixdns.net', name: 'Wix' },
      { match: 'squarespacedns.com', name: 'Squarespace' },
      { match: 'wordpress.com', name: 'WordPress.com' },
      { match: 'dreamhost.com', name: 'DreamHost' },
      { match: 'ui-dns', name: 'IONOS (1&1)' },
      { match: '1and1', name: 'IONOS (1&1)' },
      { match: 'ovh.net', name: 'OVHcloud' },
      { match: 'anycast.me', name: 'OVHcloud' },
      { match: 'hetzner', name: 'Hetzner' },
      { match: 'digitalocean.com', name: 'DigitalOcean' },
      { match: 'linode.com', name: 'Akamai / Linode' },
      { match: 'dnsmadeeasy.com', name: 'DNS Made Easy' },
      { match: 'nsone.net', name: 'NS1 (IBM)' },
      { match: 'ultradns', name: 'UltraDNS' },
      { match: 'hover.com', name: 'Hover (Tucows)' },
      { match: 'name-services.com', name: 'Enom' },
      { match: 'name.com', name: 'Name.com' },
      { match: 'porkbun.com', name: 'Porkbun' },
      { match: 'dynadot.com', name: 'Dynadot' },
      { match: 'gandi.net', name: 'Gandi.net' },
      { match: 'inmotionhosting.com', name: 'InMotion Hosting' },
      { match: 'a2hosting.com', name: 'A2 Hosting' },
      { match: 'wpengine.com', name: 'WP Engine' },
      { match: 'bigrock', name: 'BigRock' },
      { match: 'orderbox-dns.com', name: 'BigRock / ResellerClub' }
    ];

    for (const provider of knownProviders) {
      if (ns.includes(provider.match)) return provider.name;
    }

    const aRecords = await queryDNS(ns, 'A');
    const ipRecord = aRecords.find(r => r.type === 1);
    if (ipRecord?.data) {
      const org = await lookupIpOrg(ipRecord.data);
      if (org) return `${org} (Custom NS: ${ns})`;
    }

    return `Custom / Unrecognized (${ns})`;
  }

  // Helper: Check Website Status (Online/Offline) & Identify Website Hosting Provider
  async function checkWebsiteAndHost(domainName, aRecords, wwwRecords) {
    const ips = aRecords.filter(r => r.type === 1).map(r => r.data);
    const wwwCnames = wwwRecords.filter(r => r.type === 5).map(r => r.data.toLowerCase().replace(/\.$/, ''));
    const wwwIps = wwwRecords.filter(r => r.type === 1).map(r => r.data);
    const primaryIp = ips[0] || wwwIps[0] || null;

    if (!primaryIp && wwwCnames.length === 0) {
      return {
        hasWebsite: false,
        statusText: 'No (No Website IP / A-Record Configured)',
        hostProvider: 'None',
        ip: null
      };
    }

    let isReachable = false;
    let serverHeader = '';
    const probeWeb = async (proto) => {
      const c = new AbortController();
      const t = setTimeout(() => c.abort(), 1600);
      try {
        const r = await fetch(`${proto}://${domainName}`, {
          method: 'HEAD',
          redirect: 'follow',
          signal: c.signal,
          headers: { 'User-Agent': 'Mozilla/5.0 (compatible; UniversalWebsiteChecker/1.0)' }
        });
        clearTimeout(t);
        return r;
      } catch {
        clearTimeout(t);
        return null;
      }
    };

    const [httpsRes, httpRes] = await Promise.all([probeWeb('https'), probeWeb('http')]);
    const activeWebRes = httpsRes || httpRes;
    if (activeWebRes) {
      isReachable = true;
      serverHeader = (activeWebRes.headers.get('server') || '').toLowerCase();
    }

    let hostProvider = null;
    const cnameJoined = wwwCnames.join(' ');

    const cnameMatchers = [
      { match: 'wixdns.net', name: 'Wix Website Builder' },
      { match: 'wix.com', name: 'Wix Website Builder' },
      { match: 'squarespace.com', name: 'Squarespace' },
      { match: 'myshopify.com', name: 'Shopify' },
      { match: 'shopify.com', name: 'Shopify' },
      { match: 'webflow.io', name: 'Webflow' },
      { match: 'wpengine.com', name: 'WP Engine' },
      { match: 'kinsta.cloud', name: 'Kinsta WordPress Hosting' },
      { match: 'github.io', name: 'GitHub Pages' },
      { match: 'pages.dev', name: 'Cloudflare Pages' },
      { match: 'vercel-dns.com', name: 'Vercel' },
      { match: 'netlify.app', name: 'Netlify' },
      { match: 'wordpress.com', name: 'WordPress.com' }
    ];

    for (const cm of cnameMatchers) {
      if (cnameJoined.includes(cm.match)) {
        hostProvider = cm.name;
        break;
      }
    }

    if (!hostProvider && primaryIp) {
      const rawOrg = await lookupIpOrg(primaryIp);
      if (rawOrg) {
        const lowerOrg = rawOrg.toLowerCase();
        if (lowerOrg.includes('cloudflare')) {
          hostProvider = 'Cloudflare (CDN Proxy Active — hides origin web host IP, or hosted on Cloudflare Pages)';
        } else if (lowerOrg.includes('wix')) {
          hostProvider = 'Wix Website Builder';
        } else if (lowerOrg.includes('squarespace')) {
          hostProvider = 'Squarespace';
        } else if (lowerOrg.includes('shopify')) {
          hostProvider = 'Shopify';
        } else if (lowerOrg.includes('godaddy') || lowerOrg.includes('secureserver')) {
          hostProvider = 'GoDaddy Web Hosting';
        } else if (lowerOrg.includes('unified layer') || lowerOrg.includes('bluehost')) {
          hostProvider = 'Bluehost / HostGator (Newfold Digital)';
        } else if (lowerOrg.includes('hostinger')) {
          hostProvider = 'Hostinger Web Hosting';
        } else if (lowerOrg.includes('siteground')) {
          hostProvider = 'SiteGround Web Hosting';
        } else if (lowerOrg.includes('automattic')) {
          hostProvider = 'WordPress.com / WP Cloud (Automattic)';
        } else if (lowerOrg.includes('wp engine')) {
          hostProvider = 'WP Engine';
        } else if (lowerOrg.includes('amazon') || lowerOrg.includes('aws')) {
          hostProvider = 'Amazon Web Services (AWS)';
        } else if (lowerOrg.includes('google')) {
          hostProvider = 'Google Cloud Hosting';
        } else if (lowerOrg.includes('digitalocean')) {
          hostProvider = 'DigitalOcean';
        } else if (lowerOrg.includes('hetzner')) {
          hostProvider = 'Hetzner Online';
        } else if (lowerOrg.includes('ovh')) {
          hostProvider = 'OVHcloud';
        } else if (lowerOrg.includes('ionos') || lowerOrg.includes('1&1')) {
          hostProvider = 'IONOS (1&1) Web Hosting';
        } else if (lowerOrg.includes('namecheap')) {
          hostProvider = 'Namecheap Web Hosting';
        } else if (lowerOrg.includes('fastly')) {
          hostProvider = 'Fastly CDN (Squarespace / GitHub Pages / Shopify)';
        } else {
          hostProvider = rawOrg;
        }
      }
    }

    if (!hostProvider) {
      hostProvider = serverHeader ? `Web Server (${serverHeader})` : 'Unrecognized Web Host';
    }

    return {
      hasWebsite: isReachable,
      statusText: isReachable
        ? 'Yes — Website is Online'
        : 'No — DNS has an IP address, but no website responded (Parked or Offline)',
      hostProvider,
      ip: primaryIp
    };
  }

  /**
   * [EXTERNAL API #4]: Microsoft OpenID Configuration, GetUserRealm & Autodiscover SOAP APIs
   * Endpoints:
   *  - https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration
   *  - https://login.microsoftonline.com/getuserrealm.srf?login=user@{domain}&json=1
   *  - https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc
   * Purpose: Detects if a domain is bound to a Microsoft 365 / Entra ID cloud tenant,
   *          extracting Tenant ID, broad data-center scope, SSO federation status, and tenant domains.
   */
  async function getM365TenantInfo(d) {
    const result = {
      hasTenant: false,
      tenantId: null,
      regionCode: null,
      partnerRegionHint: null,
      initialDomain: null,
      federationStatus: null,
      federationBrand: null,
      tenantDomains: []
    };

    // Uses broad data-center scopes returned directly by Microsoft's OpenID endpoint
    const regionMap = {
      'NA': 'North America (NA)',
      'US': 'United States (US)',
      'USGOV': 'US Government Community Cloud (GCC)',
      'CAN': 'Canada (CAN)',
      'EU': 'Europe (EU)',
      'GBR': 'United Kingdom (GBR)',
      'UK': 'United Kingdom (UK)',
      'APAC': 'Asia-Pacific (APAC)',
      'APC': 'Asia-Pacific (APC)',
      'AUS': 'Australia (AUS)',
      'IND': 'India (IND)',
      'JPN': 'Japan (JPN)',
      'SAM': 'South America / LATAM (SAM)',
      'AF': 'Africa (AF)',
      'ME': 'Middle East (ME)'
    };

    const openIdTask = (async () => {
      try {
        const res = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(d)}/v2.0/.well-known/openid-configuration`);
        if (res.ok) {
          const data = await res.json();
          const m = (data.issuer || '').match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i);
          if (m) {
            result.hasTenant = true;
            result.tenantId = m[1];
          }
          if (data.tenant_region_scope) {
            const rc = data.tenant_region_scope.toUpperCase();
            const sub = data.tenant_region_sub_scope ? ` (${data.tenant_region_sub_scope})` : '';
            result.regionCode = `${rc}${sub}`;
            result.partnerRegionHint = (regionMap[rc] || `Data Center Scope: ${rc}`) + sub;
          }
        }
      } catch {}
    })();

    const realmTask = (async () => {
      try {
        const res = await fetch(`https://login.microsoftonline.com/getuserrealm.srf?login=user@${encodeURIComponent(d)}&json=1`);
        if (res.ok) {
          const data = await res.json();
          if (data.NameSpaceType && data.NameSpaceType !== 'Unknown') {
            result.hasTenant = true;
            result.federationStatus = data.NameSpaceType === 'Managed'
              ? 'Managed (Standard Cloud Password Auth)'
              : data.NameSpaceType === 'Federated'
              ? `Federated SSO (External Identity Provider${data.AuthURL ? ': ' + data.AuthURL.split('/')[2] : ''})`
              : data.NameSpaceType;
            result.federationBrand = data.FederationBrandName || data.DomainName || null;
          }
        }
      } catch {}
    })();

    const soapTask = (async () => {
      try {
        const soapXml = `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:exm="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:ext="http://schemas.microsoft.com/exchange/services/2006/types" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
<soap:Header>
<a:Action soap:mustUnderstand="1">http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation</a:Action>
<a:To soap:mustUnderstand="1">https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc</a:To>
<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
</soap:Header>
<soap:Body>
<GetFederationInformationRequestMessage xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
  <Request><Domain>${d}</Domain></Request>
</GetFederationInformationRequestMessage>
</soap:Body>
</soap:Envelope>`;

        const res = await fetch('https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc', {
          method: 'POST',
          headers: {
            'Content-Type': 'text/xml; charset=utf-8',
            'SOAPAction': '"http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation"',
            'User-Agent': 'AutodiscoverClient'
          },
          body: soapXml
        });

        if (res.ok) {
          const xml = await res.text();
          const matches = [...xml.matchAll(/<Domain>([^<]+)<\/Domain>/gi)].map(m => m[1].toLowerCase());
          if (matches.length > 0) {
            result.tenantDomains = [...new Set(matches)];
            const initial = result.tenantDomains.find(
              dom => dom.endsWith('.onmicrosoft.com') && !dom.endsWith('.mail.onmicrosoft.com')
            );
            if (initial) result.initialDomain = initial;
          }
        }
      } catch {}
    })();

    await Promise.all([openIdTask, realmTask, soapTask]);

    if (!result.initialDomain && result.tenantDomains.length > 0) {
      const mailOnMs = result.tenantDomains.find(dom => dom.endsWith('.mail.onmicrosoft.com'));
      if (mailOnMs) result.initialDomain = mailOnMs.replace('.mail.onmicrosoft.com', '.onmicrosoft.com');
    }

    return result;
  }

  const [
    whois,
    aRecords,
    wwwRecords,
    nsRecords,
    mxRecords,
    txtRecords,
    autodiscoverRecords,
    dmarcRecords,
    m365Tenant
  ] = await Promise.all([
    getDomainRdap(domain),
    queryDNS(domain, 'A'),
    queryDNS(`www.${domain}`, 'A'),
    queryDNS(domain, 'NS'),
    queryDNS(domain, 'MX'),
    queryDNS(domain, 'TXT'),
    queryDNS(`autodiscover.${domain}`, 'CNAME'),
    queryDNS(`_dmarc.${domain}`, 'TXT'),
    getM365TenantInfo(domain)
  ]);

  const registrar = whois.registrar;
  const cleanNs = nsRecords.filter(r => r.type === 2).map(r => r.data.replace(/\.$/, ''));
  const nsListForIps = cleanNs.length ? cleanNs : (whois.rdapNameservers || []);

  const [nsProvider, websiteInfo, nsWithIps] = await Promise.all([
    identifyNsProvider(cleanNs),
    checkWebsiteAndHost(domain, aRecords, wwwRecords),
    Promise.all(
      nsListForIps.slice(0, 4).map(async (host) => {
        const recs = await queryDNS(host, 'A');
        const ip = recs.find(r => r.type === 1)?.data || null;
        return { host, ip };
      })
    )
  ]);

  const mail = classifyMailProvider(mxRecords.filter(r => r.type === 15).map(r => r.data), domain);
  const cleanMx = mail.routing.records.map(r => `${r.priority} ${r.host}`);
  const emailProvider = mail.name;

  const allTxt = txtRecords.filter(r => r.type === 16).map(cleanTxtVal);
  const spf = allTxt.filter(t => t.toLowerCase().startsWith('v=spf1'));

  const cloudVerifications = [];
  for (const t of allTxt) {
    if (/google-site-verification=/i.test(t)) cloudVerifications.push('Google Workspace / Search Console Verified');
    if (/MS=ms\d+/i.test(t)) cloudVerifications.push('Microsoft 365 Domain Verification TXT');
    if (/zoho-verification=/i.test(t)) cloudVerifications.push('Zoho Domain Verified');
    if (/protonmail-verification=/i.test(t)) cloudVerifications.push('Proton Mail Domain Verified');
    if (/apple-domain-verification=/i.test(t)) cloudVerifications.push('Apple Business / iCloud Domain Verified');
    if (/atlassian-domain-verification=/i.test(t)) cloudVerifications.push('Atlassian Cloud Verified');
  }

  const payload = {
    domain,
    emailProvider,
    mailRouting: mail.routing,
    registrar,
    whois: { ...whois, nsWithIps },
    registrarPortal: findPortalLink(registrar),
    nsProvider,
    nsPortal: findPortalLink(nsProvider),
    website: {
      ...websiteInfo,
      portal: findPortalLink(websiteInfo.hostProvider)
    },
    m365Tenant,
    cloudVerifications: [...new Set(cloudVerifications)],
    ns: cleanNs,
    mx: cleanMx,
    spf,
    autodiscover: autodiscoverRecords.map(r => `${r.name.replace(/\.$/, '')} -> ${r.data.replace(/\.$/, '')}`),
    dmarc: dmarcRecords.filter(r => r.type === 16).map(cleanTxtVal),
    txt: allTxt
  };

  return new Response(JSON.stringify(payload), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });
}
