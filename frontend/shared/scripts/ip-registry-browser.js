// Explicit, per-address direct registry fallback. Never used for authentication/rate-limit failures.
import { classifyIp, parseRecord } from './ip-registry-record.js';

export const DIRECT_REGISTRY_BASES = Object.freeze({
  ARIN: 'https://rdap.arin.net/registry/ip/',
  'Registro.br': 'https://rdap.registro.br/ip/',
});

export function directRegistryFor(intel, ip) {
  const target = classifyIp(ip);
  if (!target || target.local || intel?.isPrivate !== false || intel.rdap || intel.rdapBrowser?.rdap || ["rate_limited","access_denied","not_found"].includes(intel.rdapBrowser?.status) || classifyIp(intel.ip)?.ip !== target.ip) return null;
  const status = intel.rdapStatus;
  const last = Array.isArray(status?.attempts) ? status.attempts.at(-1) : null;
  if (!last || !Object.hasOwn(DIRECT_REGISTRY_BASES, last.registry) || status.status !== last.status) return null;
  // Connectivity errors only. Do not circumvent rate limits, denied access or unsafe referrals.
  if (last.status === 'timeout' || last.status === 'unavailable' ||
      (last.status === 'http_error' && [500,502,503,504,520,521,522,523,524,525,526].includes(last.httpStatus))) return last.registry;
  return null;
}

export async function lookupRegistryInBrowser(ip, registry, { signal, fetcher = fetch, timeoutMs = 10000 } = {}) {
  const target = classifyIp(ip);
  const finish = (status, rdap = null, httpStatus = null) => ({ registry, status, rdap, ...(httpStatus !== null ? {httpStatus} : {}) });
  if (!target || target.local || !Object.hasOwn(DIRECT_REGISTRY_BASES, registry)) return finish('not_applicable');
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal?.aborted) return finish('cancelled');
  signal?.addEventListener('abort', abort, {once:true});
  const timer = setTimeout(abort, timeoutMs);
  let reader;
  try {
    const response = await fetcher(DIRECT_REGISTRY_BASES[registry] + target.ip, {
      method:'GET', mode:'cors', credentials:'omit', redirect:'error', cache:'no-store',
      referrerPolicy:'no-referrer', headers:{Accept:'application/rdap+json, application/json'}, signal:controller.signal,
    });
    if (!response.ok) {
      try { await response.body?.cancel(); } catch {}
      return finish(response.status===429?'rate_limited':[401,403].includes(response.status)?'access_denied':response.status===404?'not_found':'http_error',null,response.status);
    }
    reader = response.body?.getReader();
    if (!reader) return finish('invalid_response');
    const decoder = new TextDecoder();
    let size=0, text='';
    while (true) {
      const {done,value}=await reader.read();
      if (done) break;
      size+=value.byteLength;
      if (size>2*1024*1024) { await reader.cancel(); return finish('response_too_large'); }
      text+=decoder.decode(value,{stream:true});
    }
    let record;
    try { record=parseRecord(JSON.parse(text+decoder.decode()),target.ip,registry); } catch { return finish('invalid_response'); }
    return record ? finish('ok',record) : finish('invalid_response');
  } catch {
    return finish(signal?.aborted?'cancelled':controller.signal.aborted?'timeout':'unavailable');
  } finally {
    reader?.releaseLock(); clearTimeout(timer); signal?.removeEventListener('abort',abort);
  }
}
