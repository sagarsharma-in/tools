import assert from 'node:assert/strict';
import {normalizeIpapi, lookupIpProviders} from '../worker/lib/ip-providers.js';
import {makeHelpers} from '../worker/lib/helpers.js';
import {handle} from '../worker/api/ip-intel.js';
const ip='8.8.8.8', env={IPAPI_IS_KEY:'mock-secret'};
const anon={ip, company:'Example ISP',asn:'AS123 Example ASN',city:'Test City',region:'Test Region',country:'Test Country',lat:0,lon:0,timezone:'UTC',docs:'https://ipapi.is/free-tier.html?ref=api'};
const full={ip,company:{name:'Example ISP'},asn:{asn:123,org:'Example ASN'},location:{city:'Test City',country:'Test Country',country_code:'TC'},is_tor:false,is_vpn:false,is_proxy:false,is_datacenter:false,is_abuser:false,is_mobile:false};
let mode='anonymous', calls=[];
globalThis.fetch=async (url,opts={})=>{
 const u=new URL(url); calls.push({u,opts});
 if(u.hostname==='api.ipapi.is') {
  if(mode==='quota')return new Response(null,{status:429,headers:{'Retry-After':'120'}});
  return Response.json(mode==='full'?full:anon);
 }
 if(u.hostname==='ipwho.is')return Response.json({success:true,country:'Test Country',country_code:'TC',connection:{org:'Fallback ISP',asn:123,type:'isp'}});
 if(u.hostname==='api.abuseipdb.com')return Response.json({data:{abuseConfidenceScore:0,totalReports:0,isTor:false}});
 if(u.hostname==='data.iana.org')return Response.json({services:[]});
 if(u.hostname==='rdap.arin.net')return Response.json({name:'Example Network'});
 return Response.json({Status:2,Answer:[]});
};
assert.equal(normalizeIpapi(anon).network.org,'Example ISP');
assert.equal(normalizeIpapi(anon).network.asn,'AS123');
assert.equal(normalizeIpapi(anon).geo.lat,0);
assert.equal(normalizeIpapi(anon).flags.vpn,null);
let r=await lookupIpProviders(ip,env);
assert.equal(r.geo.city,'Test City');assert.equal(r.geo.countryCode,'TC');assert.equal(r.flags.vpn,null);assert.equal(r.threatVerified,false);
assert.equal(r.attempts[0].status,'anonymous_with_key');
assert.equal(JSON.parse(calls[0].opts.body).key,'mock-secret');assert(!calls[0].u.searchParams.has('key'));
console.log('PASS anonymous response normalized, missing flags remain unknown, fallback fills gaps');
let req=new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json','X-AbuseIPDB-Key':'mock-user-key'},body:JSON.stringify({ip})});
let out=await (await handle({request:req,env,url:new URL(req.url)})).json();
assert.equal(out.engines.threatVerified,false);assert.equal(out.verdictLevel,'info');assert.equal(out.flags.vpn,null);assert(!JSON.stringify(out).includes('mock-secret'));
console.log('PASS AbuseIPDB zero score cannot certify missing VPN/proxy checks');
mode='full'; calls=[];r=await lookupIpProviders(ip,env);assert.equal(r.threatVerified,true);assert.equal(r.flags.vpn,false);assert.equal(calls.length,1);
console.log('PASS full primary response skips fallback');
calls=[];assert.equal(await makeHelpers(env).lookupIpOrg(ip),'Fallback ISP');assert.equal(calls.length,1);assert.equal(calls[0].u.hostname,'ipwho.is');
console.log('PASS shared organization lookup preserves primary quota');
// New: hosting alone is a network characteristic, not proof of suspicious activity.
mode='full'; full.is_datacenter=true;
const hostingEnv={IPAPI_IS_KEY:"another-mock-key"};
out=await (await handle({request:new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})}),env:hostingEnv,url:new URL('https://example.test/tools/api/ip-intel')})).json();
assert.equal(out.verdict,'Hosting network — verify context');assert.equal(out.verdictLevel,'info');assert(!out.threatFlags.some(x=>/Datacenter/.test(x)));
full.is_vpn=true;
out=await (await handle({request:new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})}),env:hostingEnv,url:new URL('https://example.test/tools/api/ip-intel')})).json();
assert.equal(out.verdict,'VPN detected — verify activity');assert.equal(out.verdictLevel,'warn');
console.log('PASS hosting-only and VPN verdicts separated');

mode='quota';calls=[];r=await lookupIpProviders(ip,env);assert.equal(r.attempts[0].status,'rate_limited');assert.equal(r.network.org,'Fallback ISP');
r=await lookupIpProviders(ip,env);assert.equal(r.attempts[0].status,'cooldown');assert.equal(calls.filter(c=>c.u.hostname==='api.ipapi.is').length,1);
console.log('PASS quota fallback and isolate cooldown');
const helpers=makeHelpers(env);const check=await helpers.evaluateRblZone(ip,true,{zone:'example.test',name:'Test RBL'},'');assert.equal(check.status,'manual_check');
console.log('PASS DNS SERVFAIL is not classified clean');
