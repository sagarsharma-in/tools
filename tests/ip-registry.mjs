import assert from 'node:assert/strict';
import { registryBases, lookupIpRegistry } from '../worker/lib/ip-registry.js';
import { handle } from '../worker/api/ip-intel.js';
const arin='https://rdap.arin.net/registry/', ripe='https://rdap.db.ripe.net/', apnic='https://rdap.apnic.net/', lacnic='https://rdap.lacnic.net/rdap/', afrinic='https://rdap.afrinic.net/rdap/';
const v4={services:[[['8.0.0.0/8'],[arin]],[['1.0.0.0/8'],[apnic]],[['41.0.0.0/8'],[afrinic]],[['80.0.0.0/8'],[ripe]],[['200.0.0.0/8'],[lacnic]],[['8.8.8.0/24'],['http://rdap.arin.net/registry/',arin]],[['8.8.0.0/16'],[ripe]]]};
const v6={services:[[['2600::/12'],[arin]],[['2a00::/12'],[ripe]],[['2400::/12'],[apnic]],[['2800::/12'],[lacnic]],[['2c00::/12'],[afrinic]]]};
assert.deepEqual(registryBases(v4,'8.8.8.8'),[arin]);
assert.deepEqual(registryBases(v4,'8.8.9.8'),[ripe]);
assert.deepEqual(registryBases(v6,'2606:4700:4700::1111'),[arin]);
assert.deepEqual(registryBases({services:[[['8.0.0.0/8'],['https://evil.test/','https://rdap.arin.net:444/','https://user@rdap.arin.net/','http://rdap.arin.net/']]]},'8.8.8.8'),[]);
console.log('PASS longest IPv4/IPv6 prefix, HTTPS and trusted registry restrictions');
const record=(ip, start=ip,end=ip)=>({objectClassName:'ip network',ipVersion:ip.includes(':')?'v6':'v4',startAddress:start,endAddress:end,name:'TEST',handle:'NET-TEST',entities:[{roles:['technical'],vcardArray:['vcard',[['fn',{},'text','Tech']]]},{roles:['registrant'],vcardArray:['vcard',[['fn',{},'text','Registrant']]],entities:[{roles:['abuse'],vcardArray:['vcard',[['email',{},'text','abuse@example.test']]]}]}]});
let calls=[];
const mock=(fn,bootstrap=null)=>async(url,opts)=>{
 const u=new URL(url); calls.push(u); assert.equal(u.protocol,'https:');assert(!opts.headers.Key&&!opts.headers.Authorization);assert(!u.search);
 if(u.hostname==='data.iana.org') {assert.equal(opts.redirect,'error');return Response.json(bootstrap || (u.pathname.includes('ipv6')?v6:v4));}
 assert.equal(opts.redirect,'manual');assert.equal(opts.cache,'no-store');return fn(u,opts);
};
for(const [ip,base,rir] of [['8.8.8.8',arin,'ARIN'],['1.1.1.1',apnic,'APNIC'],['41.1.1.1',afrinic,'AFRINIC'],['80.1.1.1',ripe,'RIPE NCC'],['200.1.1.1',lacnic,'LACNIC'],['2606:4700:4700::1111',arin,'ARIN'],['2a01::1',ripe,'RIPE NCC'],['2401::1',apnic,'APNIC'],['2801::1',lacnic,'LACNIC'],['2c01::1',afrinic,'AFRINIC']]) {
 calls=[];const r=await lookupIpRegistry(ip,{fetcher:mock(u=>{assert.equal(u.href,base+'ip/'+ip);return Response.json(record(ip));})});assert.equal(r.rdapStatus.status,'ok',ip);assert.equal(r.rdap.rir,rir);assert.equal(r.rdap.orgName,'Registrant');assert.equal(r.rdap.abuseEmail,'abuse@example.test');assert.equal(calls.length,2);
}
console.log('PASS all five registries for both IP families, unescaped IPv6 paths, nested contacts');
const ip='8.8.8.8';
let r=await lookupIpRegistry(ip,{fetcher:mock(()=>Response.json({...record(ip,'8.8.7.0','8.8.8.255'),cidr0_cidrs:[{v4prefix:'8.8.7.0',length:24},{v4prefix:'8.8.8.0',length:24},{v4prefix:'8.8.0.0',length:16}]}))});
assert.equal(r.rdap.cidr,'8.8.8.0/24');assert.deepEqual(r.rdap.cidrs,['8.8.7.0/24','8.8.8.0/24']);
r=await lookupIpRegistry(ip,{fetcher:mock(()=>Response.json(record('9.9.9.9')))});assert.equal(r.rdap,null);assert.equal(r.rdapStatus.status,'invalid_response');
r=await lookupIpRegistry(ip,{fetcher:mock(()=>Response.json({name:'wrong class'}))});assert.equal(r.rdapStatus.status,'invalid_response');
console.log('PASS matching network range, multiple CIDRs, unrelated and malformed records rejected');
calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(u=>u.hostname==='rdap.arin.net'?new Response(null,{status:302,headers:{Location:ripe+'ip/'+ip}}):Response.json(record(ip)))});assert.equal(r.rdap.rir,'RIPE NCC');assert.equal(calls.length,3);
for(const dest of ['http://rdap.arin.net/registry/ip/'+ip,'https://evil.test/ip/'+ip,ripe+'ip/9.9.9.9',ripe+'ip/'+ip+'?key=secret']) {
 calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response(null,{status:302,headers:{Location:dest}}))});assert.equal(r.rdapStatus.status,'unsafe_redirect');assert.equal(calls.length,2);assert(!JSON.stringify(r).includes('secret'));
}
calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response(null,{status:302,headers:{Location:arin+'ip/'+ip}}))});assert.equal(r.rdapStatus.status,'redirect_loop');assert.equal(calls.length,2);
console.log('PASS safe referral attribution, blocked HTTP/unknown host/wrong target/credential query and loops');
const brazil='200.160.2.3', registro='https://rdap.registro.br/ip/';
calls=[];r=await lookupIpRegistry(brazil,{fetcher:mock(u=>u.hostname==='rdap.lacnic.net'?new Response(null,{status:307,headers:{Location:registro+brazil}}):Response.json(record(brazil)))});assert.equal(r.rdap.rir,'Registro.br');assert.deepEqual(r.rdapStatus.attempts,[{registry:'IANA',status:'ok'},{registry:'LACNIC',status:'redirect',httpStatus:307},{registry:'Registro.br',status:'ok'}]);assert.equal(calls.length,3);
for(const dest of [registro+'200.160.2.4',registro+brazil+'?key=x',registro.replace('https:','http:')+brazil,'https://rdap.registro.br.evil.test/ip/'+brazil,'https://rdap.registro.br/other/ip/'+brazil]) {
 calls=[];r=await lookupIpRegistry(brazil,{fetcher:mock(()=>new Response(null,{status:307,headers:{Location:dest}}))});assert.equal(r.rdapStatus.status,'unsafe_redirect');assert.equal(calls.length,2);
}
calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response(null,{status:307,headers:{Location:registro+ip}}))});assert.equal(r.rdapStatus.status,'unsafe_redirect');assert.equal(calls.length,2);
console.log('PASS verified LACNIC to Registro.br referral, exact target and path, no downgrade or unrelated referral');
for(const [code,status] of [[403,'access_denied'],[429,'rate_limited'],[404,'not_found'],[503,'http_error']]) {
 r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response('secret upstream error',{status:code}))});assert.equal(r.rdapStatus.status,status);assert.equal(r.rdapStatus.attempts.at(-1).httpStatus,code);assert(!JSON.stringify(r).includes('secret'));
}
r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response('not JSON'))});assert.equal(r.rdapStatus.status,'invalid_response');
r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response('x'.repeat(2*1024*1024+1)))});assert.equal(r.rdapStatus.status,'response_too_large');
r=await lookupIpRegistry(ip,{fetcher:mock(()=>{throw Error('secret internal error');})});assert.equal(r.rdapStatus.status,'unavailable');assert(!JSON.stringify(r).includes('secret'));
r=await lookupIpRegistry(ip,{timeoutMs:10,fetcher:mock((u,opts)=>new Promise((resolve,reject)=>opts.signal.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')),{once:true})))});assert.equal(r.rdapStatus.status,'timeout');
r=await lookupIpRegistry(ip,{fetcher:async()=>new Response(null,{status:503})});assert.equal(r.rdapStatus.status,'bootstrap_unavailable');
r=await lookupIpRegistry(ip,{fetcher:mock(()=>{throw Error('unexpected');},{services:[]})});assert.equal(r.rdapStatus.status,'no_registry');
console.log('PASS sanitized HTTP, invalid JSON, network, timeout and bootstrap diagnostics');
for(const address of ['127.0.0.1','10.0.0.1','::1','2001:db8::1','invalid']) {calls=[];r=await lookupIpRegistry(address,{fetcher:mock(()=>{throw Error('unexpected');})});assert.equal(r.rdapStatus.status,'not_applicable');assert.equal(calls.length,0);}
// Alternate HTTPS base only from the most specific matching service; total request budget bounded.
calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(u=>u.hostname==='rdap.arin.net'?new Response(null,{status:503}):Response.json(record(ip)),{services:[[['8.0.0.0/8'],[arin,ripe]]]})});assert.equal(r.rdap.rir,'RIPE NCC');assert.equal(calls.length,3);
calls=[];r=await lookupIpRegistry(ip,{fetcher:mock(()=>new Response(null,{status:503}),{services:[[['8.0.0.0/8'],[arin,ripe,apnic,lacnic,afrinic]]]})});assert.equal(calls.length,5);assert.equal(r.rdap,null);
console.log('PASS private addresses never shared, alternate endpoints and four-request limit');
// Full endpoint: provider success remains usable if RDAP is denied.
globalThis.fetch=async(url,opts)=>{const u=new URL(url);if(u.hostname==='api.ipapi.is')return Response.json({ip,company:{name:'Google LLC'},asn:{asn:15169},location:{city:'Mountain View',country:'United States',country_code:'US'},is_tor:false,is_vpn:false,is_proxy:false,is_datacenter:true,is_abuser:false});if(u.hostname==='data.iana.org')return Response.json(v4);if(u.hostname==='rdap.arin.net')return new Response(null,{status:403});return Response.json({Status:0,Answer:[]});};
const request=new Request('https://example.test/tools/api/ip-intel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});const res=await handle({request,env:{},url:new URL(request.url)});const data=await res.json();assert.equal(res.status,200);assert.match(res.headers.get('Cache-Control'),/no-store/);assert.equal(data.rdap,null);assert.equal(data.rdapStatus.status,'access_denied');assert.equal(data.verdict,'Hosting network — verify context');assert.equal(data.network.org,'Google LLC');
console.log('PASS IP intelligence stays functional when registry fails');
