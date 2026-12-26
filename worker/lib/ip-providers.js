// Shared IP provider adapters. No IP results or credentials are persisted.
import { classifyIp } from "../../frontend/shared/scripts/ip-registry-record.js";
export { classifyIp };
const fields = ['tor','vpn','proxy','datacenter','abuser','mobile','compromised'];
const emptyFlags = () => Object.fromEntries(fields.map(k => [k, null]));
const bool = v => typeof v === 'boolean' ? v : null;
const str = v => typeof v === 'string' ? v.trim() : '';
const num = v => typeof v === 'number' && Number.isFinite(v) ? v : null;
const asn = v => { const m = String(v ?? '').match(/^(?:AS)?(\d+)(?:\s|$)/i); return m ? `AS${m[1]}` : null; };
const fullThreat = f => fields.slice(0,5).every(k => typeof f[k] === 'boolean');
const present = v => v !== null && v !== undefined && v !== '';

// Best-effort per-isolate cooldown; not a global quota counter. No target or key stored.
const cooldown = new Map();
async function fetchProvider(name, url, opts, timeout) {
  if ((cooldown.get(name) || 0) > Date.now()) return { status: 'cooldown', data: null };
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeout);
  try {
    const r = await fetch(url, { ...opts, cache:'no-store', redirect: 'error', signal: c.signal });
    if (r.status === 429) {
      const retry = r.headers.get('Retry-After');
      const seconds = retry && /^\d+$/.test(retry) ? Number(retry) : null;
      const delay = seconds !== null ? seconds * 1000 : retry ? Date.parse(retry) - Date.now() : NaN;
      cooldown.set(name, Date.now() + (Number.isFinite(delay) ? Math.max(1000, Math.min(delay, 86400000)) : 60000));
    }
    if ([401,403].includes(r.status)) cooldown.set(name, Date.now()+60000);
    if (!r.ok) { await r.body?.cancel(); return {status: r.status === 429 ? 'rate_limited' : [401,403].includes(r.status) ? 'auth_or_access_error' : 'http_error', data: null}; }
    const d = await r.json();
    return {status: 'ok', data: d};
  } catch { return {status: 'unavailable', data: null}; }
  finally { clearTimeout(t); }
}
export function normalizeIpapi(d) {
  if (!d || typeof d !== 'object' || d.error || d.is_bogon === true) return null;
  const loc = d.location || {}, company = Array.isArray(d.company) ? d.company[0] : d.company;
  const as = d.asn;
  const geo = {city: str(loc.city) || str(d.city), region: str(loc.state) || str(d.region), country: str(loc.country) || str(d.country), countryCode: str(loc.country_code) || str(d.cc), lat: num(loc.latitude) ?? num(d.lat), lon: num(loc.longitude) ?? num(d.lon), timezone: str(loc.timezone) || str(d.timezone)};
  const network = {org: str(company?.name) || str(company) || str(d.company_name) || str(as?.org) || str(d.asn_org) || str(as).replace(/^AS\d+\s*/i,'') || str(d.datacenter?.datacenter), asn: asn(as?.asn ?? as ?? d.asn_num), asname: str(as?.org) || str(d.asn_org) || str(as).replace(/^AS\d+\s*/i,''), type: str(company?.type) || str(as?.type) || (d.is_datacenter === true ? 'hosting' : ''), domain: str(company?.domain) || str(as?.domain) || null};
  const flags = Object.fromEntries(fields.map(k => [k, bool(d[`is_${k}`])]));
  flags.vpnService = str(d.vpn?.service) || null;
  if (!network.org && !network.asn && !geo.country && !geo.city && !fields.some(k => flags[k] !== null)) return null;
  return {source: 'ipapi.is', geo, network, flags, anonymous: Boolean(d.docs && typeof d.docs === 'string' && d.docs.includes('free-tier.html')) || typeof d.company === 'string' || typeof d.asn === 'string'};
}
export function normalizeIpwho(d) {
  if (!d || d.success !== true) return null;
  const c = d.connection || {}, s = d.security || {};
  const flags = {...emptyFlags(), tor: bool(s.tor), vpn: bool(s.vpn), proxy: bool(s.proxy), datacenter: bool(s.hosting), mobile: bool(s.mobile), vpnService: null};
  // A network type is useful positive evidence, not proof that other types are absent.
  if (flags.datacenter === null && /^(hosting|datacenter)$/i.test(str(c.type))) flags.datacenter = true;
  if (flags.mobile === null && /^(mobile|cellular)$/i.test(str(c.type))) flags.mobile = true;
  return {source:'ipwho.is', geo:{city:str(d.city), region:str(d.region), country:str(d.country), countryCode:str(d.country_code), lat:num(d.latitude), lon:num(d.longitude), timezone:str(d.timezone?.id)}, network:{org:str(c.org)||str(c.isp), asn:asn(c.asn), asname:str(c.isp), type:str(c.type), domain:str(c.domain)||null}, flags};
}
export function normalizeIpinfo(d) {
  if (!d || typeof d !== 'object' || d.error || !asn(d.asn) || !str(d.as_name)) return null;
  return {source:'IPinfo Lite', geo:{country:str(d.country),countryCode:str(d.country_code)}, network:{org:str(d.as_name),asn:asn(d.asn),asname:str(d.as_name),domain:str(d.as_domain)||null}, flags:emptyFlags()};
}
export function normalizeProxycheck(d, ip) {
  if (!d || !['ok','warning'].includes(d.status)) return null;
  const key = Object.keys(d).find(k => classifyIp(k)?.ip === ip);
  const v = key && d[key];
  if (!v || !v.detections || typeof v.detections !== 'object') return null;
  const t=v.detections, n=v.network||{}, l=v.location||{};
  const flags={...emptyFlags(),tor:bool(t.tor),vpn:bool(t.vpn),proxy:bool(t.proxy),datacenter:bool(t.hosting),compromised:bool(t.compromised),vpnService:t.vpn===true ? str(v.operator?.name)||null : null};
  // Compromised host and known abuser are different signals. Never equate them.
  if (!fields.some(k=>typeof flags[k]==='boolean')) return null;
  const percent = v => typeof v==='number' && Number.isFinite(v) && v>=0 && v<=100 ? v : null;
  return {source:'proxycheck.io',geo:{city:str(l.city_name),region:str(l.region_name),country:str(l.country_name),countryCode:str(l.country_code),lat:num(l.latitude),lon:num(l.longitude),timezone:str(l.timezone)},network:{org:str(n.provider)||str(n.organisation),asn:asn(n.asn),asname:str(n.provider),type:str(n.type)},flags,proxycheck:{risk:percent(t.risk),confidence:percent(t.confidence),compromised:flags.compromised}};
}
function merge(a,b) {
  if (!a) return b;
  if (!b) return a;
  const combine = (x,y) => Object.fromEntries([...new Set([...Object.keys(x),...Object.keys(y)])].map(k=>[k,present(x[k]) ? x[k] : y[k] ?? x[k]]));
  const flags = combine(a.flags,b.flags);
  for (const k of fields) if (a.flags[k] === true || b.flags[k] === true) flags[k] = true;
  // Do not combine coordinates from different countries or cities.
  const countryConflict = a.geo.countryCode && b.geo.countryCode && a.geo.countryCode.toUpperCase() !== b.geo.countryCode.toUpperCase();
  const cityConflict = a.geo.city && b.geo.city && a.geo.city.toLowerCase() !== b.geo.city.toLowerCase();
  const geo = countryConflict ? a.geo : cityConflict ? combine(a.geo,{country:b.geo.country,countryCode:b.geo.countryCode}) : combine(a.geo,b.geo);
  if (!countryConflict && !cityConflict && !(num(a.geo.lat)!==null && num(a.geo.lon)!==null)) {
    geo.lat = num(b.geo.lat)!==null && num(b.geo.lon)!==null ? b.geo.lat : null;
    geo.lon = num(b.geo.lat)!==null && num(b.geo.lon)!==null ? b.geo.lon : null;
  }
  return {...a, geo, network:combine(a.network,b.network), flags, proxycheck:a.proxycheck||b.proxycheck};
}
export async function lookupIpProviders(ip, env, {purpose='threat', allowProxycheck=false}={}) {
  const target=classifyIp(ip);
  if (!target || target.local) return {source:'local',geo:{},network:{},flags:emptyFlags(),threatVerified:false,attempts:[],evidence:{},conflicts:[]};
  ip=target.ip;
  const key = String(env?.IPAPI_IS_KEY || '').trim();
  const liteKey=String(env?.IPINFO_LITE_TOKEN||'').trim();
  const proxyKey=String(env?.PROXYCHECK_API_KEY||'').trim();
  const proxyReady=Boolean(proxyKey && String(env?.PROXYCHECK_LOGGING_DISABLED||'').toLowerCase()==='true');
  const headers = {Accept:'application/json','Content-Type':'application/json'};
  const attempts = [], evidence={}, conflicts=[];
  let result = null;
  function record(provider,r,d,status) {
    attempts.push({provider,status:d ? status||'ok' : r.status==='ok'?'invalid_response':r.status});
    if (!d) return;
    for (const k of fields) if (typeof d.flags[k]==='boolean') {
      const entries=evidence[k]??=[];
      if (entries.some(e=>e.value!==d.flags[k]) && !conflicts.includes(k)) conflicts.push(k);
      entries.push({provider,value:d.flags[k]});
    }
    if (result?.geo.countryCode && d.geo.countryCode && result.geo.countryCode.toUpperCase()!==d.geo.countryCode.toUpperCase() && !conflicts.includes('country')) conflicts.push('country');
    if (result?.geo.city && d.geo.city && result.geo.city.toLowerCase()!==d.geo.city.toLowerCase() && !conflicts.includes('city')) conflicts.push('city');
    if (result?.network.asn && d.network.asn && result.network.asn!==d.network.asn && !conflicts.includes('ASN')) conflicts.push('ASN');
    result=merge(result,d);
  }
  const runIpapi = async () => {
    const r = await fetchProvider('ipapi.is', 'https://api.ipapi.is/', {method:'POST',headers,body:JSON.stringify({q:ip,...(key ? {key} : {})})}, 5500);
    const d = r.data?.ip && classifyIp(r.data.ip)?.ip!==ip ? null : normalizeIpapi(r.data);
    record('ipapi.is',r,d,d?.anonymous ? (key ? 'anonymous_with_key' : 'anonymous') : 'ok');
  };
  const runIpwho = async () => {
    const r = await fetchProvider('ipwho.is', `https://ipwho.is/${encodeURIComponent(ip)}`, {headers:{Accept:'application/json'}}, 4500);
    record('ipwho.is',r,r.data?.ip && classifyIp(r.data.ip)?.ip!==ip ? null : normalizeIpwho(r.data));
  };
  const runLite = async () => {
    const r=await fetchProvider('IPinfo Lite',`https://api.ipinfo.io/lite/${encodeURIComponent(ip)}`,{headers:{Accept:'application/json',Authorization:`Bearer ${liteKey}`}},3500);
    record('IPinfo Lite',r,classifyIp(r.data?.ip)?.ip===ip ? normalizeIpinfo(r.data) : null);
  };
  const runProxy = async () => {
    // Documented key in upstream HTTPS URL; never log, return or redirect it.
    // POST body contains ONLY the checked IP. tag=0 is a second safeguard.
    const url=new URL('https://proxycheck.io/v3/');
    url.searchParams.set('key',proxyKey); url.searchParams.set('tag','0'); url.searchParams.set('ver','24-June-2026');
    const r=await fetchProvider('proxycheck.io',url.href,{method:'POST',headers:{Accept:'application/json','Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({ips:ip}).toString()},4500);
    record('proxycheck.io',r,normalizeProxycheck(r.data,ip),r.data?.status==='warning'?'provider_warning':'ok');
  };
  if (purpose === 'org') {
    // At most two attempts; never use proxycheck for ordinary ownership lookups.
    if (liteKey) { await runLite(); if (!result?.network.org) await runIpwho(); }
    else { await runIpwho(); if (!result?.network.org) await runIpapi(); }
  } else {
    await runIpapi();
    if (!fullThreat(result?.flags||{})) {
      if (allowProxycheck && proxyReady) await runProxy();
      else attempts.push({provider:'proxycheck.io',status:allowProxycheck?'not_configured':'not_requested'});
    }
    if (!result?.geo.city || !result?.geo.country || !result?.geo.countryCode || !result?.network.org || !result?.network.asn) await runIpwho();
    if (liteKey && (!result?.network.org || !result?.network.asn || !result?.geo.country)) await runLite();
  }
  return {...(result || {source:'none',geo:{},network:{},flags:emptyFlags()}), threatVerified:fullThreat(result?.flags || {}), attempts,evidence,conflicts};
}
