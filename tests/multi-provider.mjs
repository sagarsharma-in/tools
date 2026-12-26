import assert from 'node:assert/strict';
import {lookupIpProviders, classifyIp, normalizeProxycheck} from '../worker/lib/ip-providers.js';
import {handle} from '../worker/api/ip-intel.js';
import {makeHelpers} from '../worker/lib/helpers.js';
const ip='8.8.8.8', ip6='2001:4860:4860::8888';
const env={IPAPI_IS_KEY:'primary-secret',IPINFO_LITE_TOKEN:'lite-secret',PROXYCHECK_API_KEY:'proxy-secret',PROXYCHECK_LOGGING_DISABLED:'true'};
let mode='partial',calls=[];
const geo={city:'Example City',country:'Example Country',country_code:'EX'};
const full={ip,company:{name:'Primary ISP'},asn:{asn:123,org:'Primary ASN'},location:geo,is_tor:false,is_vpn:false,is_proxy:false,is_datacenter:false,is_abuser:false};
const proxyRecord={network:{provider:'Secondary ISP',asn:'AS123',type:'Hosting'},location:{city_name:'Example City',country_name:'Example Country',country_code:'EX',latitude:12,longitude:34},detections:{tor:false,vpn:true,proxy:false,hosting:true,compromised:true,risk:80,confidence:92},operator:{name:'Example VPN'}};
globalThis.fetch=async(url,opts={})=>{
 const u=new URL(url);calls.push({u,opts});assert.equal(u.protocol,'https:');
 if(u.hostname==='api.ipapi.is'){
  assert.equal(opts.redirect,'error');assert.equal(JSON.parse(opts.body).key,'primary-secret');
  if(mode==='down')throw Error('mock outage');
  if(mode==='quota')return new Response(null,{status:429,headers:{'Retry-After':'60'}});
  if(mode==='full')return Response.json(full);
  return Response.json({...full,is_vpn:undefined,is_abuser:undefined,is_datacenter:undefined});
 }
 if(u.hostname==='proxycheck.io'){
  assert.equal(opts.redirect,'error');assert.equal(opts.cache,'no-store');assert.equal(u.pathname,'/v3/');assert.equal(u.searchParams.get('key'),'proxy-secret');assert.equal(u.searchParams.get('tag'),'0');assert.equal(u.searchParams.get('ver'),'24-June-2026');
  const target=new URLSearchParams(opts.body).get('ips');assert([ip,ip6].includes(target));assert(!opts.headers.Authorization);
  if(mode==='down')throw Error('mock outage');
  if(mode==='wrong')return Response.json({status:'ok','1.1.1.1':proxyRecord});
  return Response.json({status:'ok',[target]:mode==='conflict'?{...proxyRecord,detections:{...proxyRecord.detections,proxy:true},location:{...proxyRecord.location,country_code:'ZZ',country_name:'Different Country'}}:proxyRecord});
 }
 if(u.hostname==='api.ipinfo.io'){
  assert.equal(opts.headers.Authorization,'Bearer lite-secret');assert.equal(opts.redirect,'error');assert(!u.search);const target=decodeURIComponent(u.pathname.split('/').at(-1));
  return Response.json({ip:target,asn:'AS123',as_name:'Lite ISP',as_domain:'example.test',country:'Example Country',country_code:'EX'});
 }
 if(u.hostname==='ipwho.is'){
  if(mode==='down')throw Error('mock outage');
  return Response.json({success:true,city:'Example City',country:'Example Country',country_code:'EX',connection:{org:'Geo ISP',asn:123}});
 }
 assert(!u.searchParams.has('key'));assert(!opts.headers?.Authorization);
 if(u.hostname==='data.iana.org')return Response.json({services:[]});
 if(u.hostname==='rdap.arin.net')return Response.json({name:'Registry Network'});
 return Response.json({Status:0,Answer:[]});
};
let r=await lookupIpProviders(ip,env,{purpose:'org'});
assert.equal(r.network.org,'Lite ISP');assert.equal(calls.length,1);assert.equal(r.flags.vpn,null);
console.log('PASS Lite first for ownership, no threat quota used');
calls=[];r=await lookupIpProviders(ip,env);assert(!calls.some(c=>c.u.hostname==='proxycheck.io'));assert.equal(r.flags.vpn,null);assert.equal(r.threatVerified,false);
r=await lookupIpProviders(ip,{...env,PROXYCHECK_LOGGING_DISABLED:'false'},{allowProxycheck:true});assert(!calls.some(c=>c.u.hostname==='proxycheck.io'));assert(r.attempts.some(a=>a.status==='not_configured'));
console.log('PASS both user consent and operator privacy configuration required');
calls=[];r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert.equal(r.flags.vpn,true);assert.equal(r.flags.compromised,true);assert.equal(r.flags.abuser,null);assert.equal(r.threatVerified,false);assert.equal(r.proxycheck.risk,80);assert.equal(r.evidence.vpn[0].provider,'proxycheck.io');assert.equal(calls.length,2);
assert(!JSON.stringify(r).includes('secret'));
console.log('PASS secondary fallback, strict booleans, distinct compromised signal, secret protection');
mode='conflict';r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert(r.conflicts.includes('proxy')&&r.conflicts.includes('country'));assert.equal(r.flags.proxy,true);assert.equal(r.geo.countryCode,'EX');assert.equal(r.evidence.proxy.length,2);
console.log('PASS conflicting signals preserved and conflicting locations not combined');
mode='full';calls=[];r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert.equal(calls.length,1);assert(r.threatVerified);
console.log('PASS complete primary response avoids all fallback requests');
mode='wrong';r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert.equal(r.flags.vpn,null);assert(r.attempts.some(a=>a.provider==='proxycheck.io'&&a.status==='invalid_response'));
assert.equal(normalizeProxycheck({status:'ok',[ip]:{detections:{vpn:'false'}}},ip),null);
assert.equal(normalizeProxycheck({status:'ok','2001:4860:4860:0:0:0:0:8888':proxyRecord},ip6).flags.vpn,true);
console.log('PASS malformed/wrong target rejected, IPv6 response canonicalized');
mode='down';calls=[];r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert.equal(r.network.org,'Lite ISP');assert.equal(r.flags.vpn,null);assert.equal(calls.length,4);assert(!r.threatVerified);
console.log('PASS four-provider worst-case bounded fallback, ownership-only never marked safe');
mode='partial';calls=[];const helpers=makeHelpers(env);await Promise.all([helpers.lookupIpOrg(ip),helpers.lookupIpOrg(ip)]);assert.equal(calls.length,1);await helpers.lookupIpOrg(ip6);assert.equal(calls.length,2);assert.equal(await helpers.lookupIpOrg('1.1.1.1'),null);assert.equal(calls.length,2);
for(const address of ['10.0.0.1','127.0.0.1','192.0.2.1','100.64.0.1','224.0.0.1','::1','0:0:0:0:0:0:0:1','::ffff:10.0.0.1','::ffff:a00:1','fe80::1','fc00::1','2001:db8::1','2001::1','ff02::1']) {
 assert(classifyIp(address)?.local,address);
 const before=calls.length;await lookupIpProviders(address,env,{allowProxycheck:true});assert.equal(calls.length,before);
 const req=new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:address,allowProxycheck:true})});
 assert((await (await handle({request:req,env,url:new URL(req.url)})).json()).isPrivate,address);assert.equal(calls.length,before);
}
assert(!classifyIp('010.0.0.1'));assert(!classifyIp('999.0.0.1'));assert(!classifyIp(ip6).local);assert.equal(classifyIp('::ffff:8.8.8.8').ip,ip);
console.log('PASS request deduplication, two-ownership limit, private/special IPv4/IPv6 never sent upstream');
const req=new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,allowProxycheck:true,username:'do-not-send'})});
calls=[];const res=await handle({request:req,env,url:new URL(req.url)});const out=await res.json();assert.equal(out.flags.compromised,true);assert.equal(out.verdictLevel,'warn');assert(!out.engines.threatVerified);assert(!JSON.stringify(out).includes('secret'));assert(!JSON.stringify(calls).includes('do-not-send'));assert.match(res.headers.get('Cache-Control'),/no-store/);
console.log('PASS endpoint result, no extra log fields, no-store response');
mode='quota';calls=[];await lookupIpProviders(ip,env,{allowProxycheck:true});r=await lookupIpProviders(ip,env,{allowProxycheck:true});assert(r.attempts.some(a=>a.status==='cooldown'));assert.equal(calls.filter(c=>c.u.hostname==='api.ipapi.is').length,1);
console.log('PASS rate limit cooldown and secondary fallback');
