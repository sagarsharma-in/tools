// Public registry discovery. No domain or credentials are sent to IANA bootstrap.
// Official references: https://www.iana.org/domains/root/db
// https://www.denic.de/en/rdap-master/ ; https://www.auda.org.au/news-insights/statements/auda-implements-rdap-protocol-to-access-public-au-registry-data/
const EXTRA_RDAP = { de: 'https://rdap.denic.de/', au: 'https://rdap.cctld.au/rdap/' };
const MANUAL = {
  br: {label:"Registro.br — WHOIS",url:"https://registro.br/tecnologia/ferramentas/whois/"},
  uk: {label:"Nominet — domain lookup",url:"https://nominet.uk/lookup/"},
  jp: {label:"JPRS — WHOIS",url:"https://whois.jprs.jp/"},
  sv: {label:'SVNet — registry assistance',url:'https://svnet.sv/'},
  mx: {label:'Registry .MX — WHOIS',url:'https://whois.registry.mx/index.jsf?lng=en'},
  de: {label:'DENIC — domain query',url:'https://webwhois.denic.de/?lang=en'},
  au: {label:'auDA — WHOIS',url:'https://www.auda.org.au/au-domain-names/au-tools/au-whois/'},
};
export function normalizeRegistryDomain(value) {
  try {
    const raw=String(value||'').trim().replace(/\.+$/,'');
    if (!raw || /[\s/@?#:\\%]/u.test(raw)) return null;
    const d=new URL('https://'+raw).hostname.toLowerCase();
    const labels=d.split('.');
    if (d.length>253 || labels.length<2 || !/[a-z]/.test(labels.at(-1)) || labels.some(x=>! /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))) return null;
    return d;
  } catch { return null; }
}
export function httpsRegistryUrl(value) {
  try {
    const u=new URL(value);
    if(u.protocol!=='https:' || u.username || u.password || u.port || !normalizeRegistryDomain(u.hostname) || /(?:^|\.)(?:localhost|local|internal|test|invalid|onion)$/.test(u.hostname)) return null;
    return u;
  } catch {return null;}
}
export function registryLinks(tld) {
  const links=[];
  if(Object.hasOwn(MANUAL,tld)) links.push(MANUAL[tld]);
  links.push({label:'IANA — official registry directory',url:`https://www.iana.org/domains/root/db/${encodeURIComponent(tld)}.html`}, {label:'ICANN — registration lookup (where supported)',url:'https://lookup.icann.org/en'});
  return links;
}
export function rdapBases(bootstrap,tld) {
  const bases=[];
  for(const entry of bootstrap?.services||[]) {
    if(!Array.isArray(entry)||!Array.isArray(entry[0])||!Array.isArray(entry[1])||!entry[0].some(x=>String(x).toLowerCase()===tld))continue;
    bases.push(...entry[1]);
  }
  if(Object.hasOwn(EXTRA_RDAP,tld))bases.push(EXTRA_RDAP[tld]);
  return [...new Set(bases.map(x=>httpsRegistryUrl(x)).filter(x=>x&&!x.search&&!x.hash).map(x=>x.href.replace(/\/?$/,'/')))].slice(0,2);
}
export function isMatchingRdap(data,domain) {
  return data?.objectClassName==='domain' && [data.ldhName,data.unicodeName].some(n=>normalizeRegistryDomain(n)===domain) && !data.errorCode;
}
export function validWhoisHost(host) {
  return typeof host==='string' && normalizeRegistryDomain(host)===host.toLowerCase() && !/(?:^|\.)(?:localhost|local|internal|test|invalid|onion)$/.test(host);
}

// Compact registry dates may include a separate registration reference (e.g. .br).
export function parseWhoisDate(value) {
  const text = String(value || '').trim();
  if (!text) return null;
  const ymd = text.match(/^(\d{4})[-/.]?(\d{2})[-/.]?(\d{2})(?=$|[T\s])/);
  const dmy = text.match(/^(\d{2})[-/.](\d{2})[-/.](\d{4})(?=$|\s)/);
  const candidate = ymd ? `${ymd[1]}-${ymd[2]}-${ymd[3]}` : dmy ? `${dmy[3]}-${dmy[2]}-${dmy[1]}` : null;
  if (candidate) {
    const ms = Date.parse(candidate + 'T00:00:00Z');
    return Number.isFinite(ms) && new Date(ms).toISOString().slice(0,10) === candidate ? candidate : null;
  }
  // Do not guess ambiguous numeric dates or interpret registry identifiers as dates.
  if (!/[a-z]{3}/i.test(text) || !/\d{4}/.test(text)) return null;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? new Date(ms).toISOString().slice(0,10) : null;
}
