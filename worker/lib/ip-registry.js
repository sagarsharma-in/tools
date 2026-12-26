// IP registration discovery (RFC 9224). No lookup results or credentials are stored.
import { classifyIp, ipNumber, prefix, parseRecord } from '../../frontend/shared/scripts/ip-registry-record.js';

const REGISTRIES = Object.freeze({
  'rdap.arin.net': 'ARIN',
  'rdap.db.ripe.net': 'RIPE NCC',
  'rdap.apnic.net': 'APNIC',
  'rdap.lacnic.net': 'LACNIC',
  'rdap.afrinic.net': 'AFRINIC',
  'rdap.registro.br': 'Registro.br', // Official Brazilian national registry (LACNIC referral).
  // Other referral hosts require review before automatic lookup.
});
const REDIRECT = new Set([301, 302, 303, 307, 308]);
const registryName = url => REGISTRIES[url.hostname] || null;
async function boundedJson(response, limit = 2 * 1024 * 1024) {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('missing_body');
  const decoder = new TextDecoder();
  let size = 0, text = '';
  try {
    while (true) {
      const {done,value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { await reader.cancel(); throw new Error('response_too_large'); }
      text += decoder.decode(value,{stream:true});
    }
    return JSON.parse(text+decoder.decode());
  } finally { reader.releaseLock(); }
}

function safeUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === 'https:' && !u.username && !u.password && !u.port && !u.search && !u.hash && Object.hasOwn(REGISTRIES,u.hostname) ? u : null;
  } catch { return null; }
}
export function registryBases(bootstrap, ip) {
  const target = ipNumber(ip);
  if (!target || !Array.isArray(bootstrap?.services)) return [];
  let best = -1, bases = [];
  for (const service of bootstrap.services) {
    if (!Array.isArray(service) || !Array.isArray(service[0]) || !Array.isArray(service[1])) continue;
    for (const raw of service[0]) {
      const p = prefix(raw);
      if (!p || p.bits !== target.bits || target.value < p.start || target.value > p.end || p.length < best) continue;
      if (p.length > best) { best = p.length; bases = []; }
      for (const value of service[1]) {
        const u = safeUrl(value);
        if (u) bases.push(u.href.endsWith('/') ? u.href : u.href+'/');
      }
    }
  }
  return [...new Set(bases)];
}
// No raw URLs, response bodies, exception strings or credentials in diagnostics.
export async function lookupIpRegistry(ip, { fetcher = fetch, timeoutMs = 9500 } = {}) {
  const target = classifyIp(ip), attempts = [];
  const finish = (status, rdap=null) => ({rdap, rdapStatus:{status,attempts}});
  if (!target || target.local) return finish('not_applicable');
  ip = target.ip;
  const controller = new AbortController();
  const timer = setTimeout(()=>controller.abort(),timeoutMs);
  const headers = {Accept:'application/rdap+json, application/json','User-Agent':'SagarSharmaTools/2.0 (+https://sagarsharma.in/tools)'};
  let budget = 4;
  const failStatus = e => controller.signal.aborted || e?.name === 'AbortError' ? 'timeout' : 'unavailable';
  const httpStatus = s => s===429?'rate_limited':s===403||s===401?'access_denied':s===404?'not_found':'http_error';
  async function discard(r) { try { await r.body?.cancel(); } catch {} }
  try {
    let boot;
    try {
      const r = await fetcher(`https://data.iana.org/rdap/ipv${target.version}.json`, {headers:{Accept:'application/json'},redirect:'error',signal:controller.signal,cf:{cacheTtl:86400,cacheEverything:true}});
      if (!r.ok) { attempts.push({registry:'IANA',status:httpStatus(r.status),httpStatus:r.status}); await discard(r); return finish('bootstrap_unavailable'); }
      try { boot=await boundedJson(r); } catch(e) { attempts.push({registry:'IANA',status:controller.signal.aborted?'timeout':e?.message==='response_too_large'?'response_too_large':'invalid_response'}); return finish('bootstrap_unavailable'); }
      if (!Array.isArray(boot?.services)) { attempts.push({registry:'IANA',status:'invalid_response'}); return finish('bootstrap_unavailable'); }
      attempts.push({registry:'IANA',status:'ok'});
    } catch(e) { attempts.push({registry:'IANA',status:failStatus(e)}); return finish('bootstrap_unavailable'); }
    const bases=registryBases(boot,ip);
    if (!bases.length) return finish('no_registry');
    const seen=new Set();
    for (const base of bases) {
      // IPv6 colons are valid path characters; use canonical unescaped IP.
      let u=safeUrl(base+'ip/'+ip);
      while (u && budget>0 && !controller.signal.aborted) {
        const registry=registryName(u);
        if (seen.has(u.href)) { attempts.push({registry,status:'redirect_loop'}); break; }
        seen.add(u.href); budget--;
        try {
          const r=await fetcher(u.href,{headers,redirect:'manual',cache:'no-store',signal:controller.signal});
          if (REDIRECT.has(r.status)) {
            const location=r.headers.get('Location'); await discard(r);
            let next=null;
            try { if(location) next=safeUrl(new URL(location,u).href); } catch {}
            // Only follow referrals to known HTTPS registry hosts for this exact IP.
            let referred=null;
            try { if(next && /\/ip\/[^/]+\/?$/.test(next.pathname)) referred=classifyIp(decodeURIComponent(next.pathname.replace(/\/$/,'').split('/').at(-1))); } catch {}
            if (!next || referred?.ip!==ip || (next.hostname==='rdap.registro.br' && (registry!=='LACNIC' || !/^\/ip\/[^/]+\/?$/.test(next.pathname)))) { attempts.push({registry,status:'unsafe_redirect',httpStatus:r.status}); break; }
            attempts.push({registry,status:'redirect',httpStatus:r.status}); u=next; continue;
          }
          if (!r.ok) { attempts.push({registry,status:httpStatus(r.status),httpStatus:r.status}); await discard(r); break; }
          let data;
          try { data=await boundedJson(r); } catch(e) { attempts.push({registry,status:controller.signal.aborted?'timeout':e?.message==='response_too_large'?'response_too_large':'invalid_response'}); break; }
          const rdap=parseRecord(data,ip,registry);
          if (!rdap) { attempts.push({registry,status:'invalid_response'}); break; }
          attempts.push({registry,status:'ok'}); return finish('ok',rdap);
        } catch(e) { attempts.push({registry,status:failStatus(e)}); break; }
      }
      if (budget<=0 || controller.signal.aborted) break;
    }
    return finish(controller.signal.aborted?'timeout':attempts.at(-1)?.status==='redirect'?'redirect_limit':attempts.at(-1)?.status || 'unavailable');
  } finally { clearTimeout(timer); }
}
