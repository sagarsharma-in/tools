import assert from 'node:assert/strict';
import {directRegistryFor,lookupRegistryInBrowser} from '../frontend/shared/scripts/ip-registry-browser.js';
const ip='8.8.8.8';
const fixture=(registry='ARIN',status='http_error',httpStatus=525)=>({ip,isPrivate:false,rdap:null,rdapStatus:{status,attempts:[{registry:'IANA',status:'ok'},{registry,status,httpStatus}]}});
assert.equal(directRegistryFor(fixture(),ip),'ARIN');
assert.equal(directRegistryFor(fixture('Registro.br'),ip),'Registro.br');
for(const d of [fixture('LACNIC'),fixture('ARIN','access_denied',403),fixture('ARIN','rate_limited',429),fixture('ARIN','unsafe_redirect',307),{...fixture(),isPrivate:true},{...fixture(),rdap:{rir:'ARIN'}},{...fixture(),rdapBrowser:{status:'rate_limited'}},{...fixture(),ip:'1.1.1.1'}]) assert.equal(directRegistryFor(d,ip),null);
assert.equal(directRegistryFor(fixture(),'127.0.0.1'),null);
console.log('PASS direct lookup only for eligible public IP and verified connectivity failure');
const record=(target)=>({objectClassName:'ip network',ipVersion:target.includes(':')?'v6':'v4',startAddress:target,endAddress:target,name:'TEST'});
let calls=0;
for(const [target,registry,expected] of [[ip,'ARIN','https://rdap.arin.net/registry/ip/'+ip],['2606:4700:4700::1111','ARIN','https://rdap.arin.net/registry/ip/2606:4700:4700::1111'],['200.160.2.3','Registro.br','https://rdap.registro.br/ip/200.160.2.3']]) {
 const r=await lookupRegistryInBrowser(target,registry,{fetcher:async(url,opts)=>{calls++;assert.equal(url,expected);assert.equal(opts.method,'GET');assert.equal(opts.credentials,'omit');assert.equal(opts.redirect,'error');assert.equal(opts.cache,'no-store');assert.equal(opts.referrerPolicy,'no-referrer');assert.equal(opts.mode,'cors');assert.deepEqual(Object.keys(opts.headers),['Accept']);assert(!opts.body);return Response.json(record(target));}});
 assert.equal(r.status,'ok');assert.equal(r.rdap.rir,registry);
}
for(const [target,registry] of [['192.168.1.1','ARIN'],['::1','ARIN'],['2001:db8::1','ARIN'],[ip,'https://evil.test'],['8.8.8.8?secret','ARIN']]) assert.equal((await lookupRegistryInBrowser(target,registry,{fetcher:async()=>{calls++;throw Error('unexpected')}})).status,'not_applicable');
assert.equal(calls,3);
console.log('PASS fixed HTTPS endpoints, IPv4/IPv6, no credentials/referrer/redirects, no private or malformed targets');
for(const [res,status] of [[Response.json(record('1.1.1.1')),'invalid_response'],[new Response('invalid'),'invalid_response'],[new Response('x'.repeat(2*1024*1024+1)),'response_too_large'],[new Response(null,{status:429}),'rate_limited'],[new Response(null,{status:403}),'access_denied'],[new Response(null,{status:525}),'http_error']]) assert.equal((await lookupRegistryInBrowser(ip,'ARIN',{fetcher:async()=>res})).status,status);
const failed=await lookupRegistryInBrowser(ip,'ARIN',{fetcher:async()=>{throw Error('sensitive details')}});assert.equal(failed.status,'unavailable');assert(!JSON.stringify(failed).includes('sensitive'));
const pending=(_,opts)=>new Promise((resolve,reject)=>opts.signal.addEventListener('abort',()=>reject(new DOMException('aborted','AbortError')),{once:true}));
assert.equal((await lookupRegistryInBrowser(ip,'ARIN',{fetcher:pending,timeoutMs:5})).status,'timeout');
const c=new AbortController();const request=lookupRegistryInBrowser(ip,'ARIN',{fetcher:pending,signal:c.signal});c.abort();assert.equal((await request).status,'cancelled');
console.log('PASS response validation, size limit, sanitized failures, timeout and cancellation');
