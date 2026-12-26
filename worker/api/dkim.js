// DKIM DNS inspection. Distinguish key publication from signing, and DNS errors from absence.
import { makeHelpers } from '../lib/helpers.js';
import { normalizeRegistryDomain } from '../lib/domain-registry.js';
import { inspectDkimRecord } from '../lib/dkim-record.js';
const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
const dnsName=value=>String(value||'').toLowerCase().replace(/\.$/,'');
const validName=value=>value.length<=253 && value.split('.').every(x=>/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(x));
export async function handle({request,env,url}) {
  const {cleanTxtVal,runWithConcurrency}=makeHelpers(env,request);
  const domain=normalizeRegistryDomain(url.searchParams.get('domain'));
  const providerName=(url.searchParams.get('provider')||'Selected Provider').trim().slice(0,200);
  if(!domain) return json({error:'Please enter a valid domain name.'},400);
  const selectorList=[...new Set((url.searchParams.get('selectors')||'').split(',').map(s=>s.replace(/\._domainkey.*$/i,'').trim().toLowerCase()).filter(Boolean))].slice(0,10);
  if(!selectorList.length || selectorList.some(s=>!validName(s)||!validName(`${s}._domainkey.${domain}`))) return json({error:'Please enter valid DKIM selectors.'},400);
  const results=await runWithConcurrency(selectorList,3,async selector=>{
    const fqdn=`${selector}._domainkey.${domain}`;
    let target=fqdn, chain=[], txtValues=[], budget=4, status='missing', reason='No DKIM record was returned by DNS.', hint=null;
    const seen=new Set();
    async function query(name) {
      for(const base of ['https://cloudflare-dns.com/dns-query','https://dns.google/resolve']) {
        if(budget--<=0) break;
        const u=new URL(base);u.searchParams.set('name',name);u.searchParams.set('type','TXT');
        const c=new AbortController(),timer=setTimeout(()=>c.abort(),2500);
        try {
          const r=await fetch(u,{headers:{Accept:'application/dns-json'},redirect:'error',signal:c.signal});
          if(!r.ok) continue;
          const d=await r.json();
          if(d.Status===0||d.Status===3) return d;
        } catch {} finally {clearTimeout(timer);}
      }
      return null;
    }
    while(budget>0 && !seen.has(target)) {
      const data=await query(target);
      if(!data){status='unavailable';reason='DNS lookup failed or timed out; key status is unknown.';break;}
      const answers=Array.isArray(data.Answer)?data.Answer:[];
      // Follow only owner-matching CNAMEs and accept TXT only for the resolved owner.
      let next=target;
      while(true){
        if(seen.has(next)){status='invalid';reason='CNAME loop detected.';break;}
        seen.add(next);
        const aliases=answers.filter(r=>r.type===5&&dnsName(r.name)===next).map(r=>dnsName(r.data));
        const txt=answers.filter(r=>r.type===16&&dnsName(r.name)===next).map(cleanTxtVal);
        if(aliases.length>1 || (aliases.length&&txt.length)){status='invalid';reason='Conflicting DNS records at selector.';break;}
        if(aliases.length){if(!validName(aliases[0])||chain.length>=4){status='unavailable';reason='CNAME chain could not be safely resolved.';break;}next=aliases[0];chain.push(next);continue;}
        if(txt.length){txtValues=txt;const key=await inspectDkimRecord(txt);status=key.keyStatus;reason=key.keyReason;hint=key.keyLengthHint;break;}
        if(next!==target && data.Status===0){seen.delete(next);target=next;status='delegated';reason='CNAME published; target public key not confirmed.';break;}
        status=chain.length?'delegated':'missing';reason=chain.length?'CNAME published; no target key returned.':'No DKIM record was returned by DNS.';break;
      }
      if(status!=='delegated'||seen.has(target))break;
    }
    const found=Boolean(chain.length||txtValues.length);
    return {selector,fqdn,found,recordType:chain.length?(txtValues.length?'CNAME -> TXT':'CNAME (Delegated)'):(txtValues.length?'TXT (Direct Key)':'Missing'),cnameTarget:chain.join(' -> ')||null,publicKey:txtValues.join('\n')||null,keyLengthHint:hint,keyStatus:status,keyReason:reason,hasValidDkimTag:status==='published'};
  });
  return json({domain,providerName,checkedCount:results.length,foundCount:results.filter(r=>r.found).length,activeCount:results.filter(r=>r.keyStatus==='published').length,results});
}
