import assert from 'node:assert/strict';
import {handle as spf} from '../worker/api/spf.js';
import {handle as bimi} from '../worker/api/bimi.js';
import {handle as blacklist} from '../worker/api/blacklist.js';
const call = async (fn, path) => {const url=new URL('https://example.test/tools/api/'+path);return (await fn({url,request:new Request(url),env:{}})).json();};
let requests=[];
globalThis.fetch=async input=>{
 const u=new URL(input);const n=u.searchParams.get('name');requests.push(n);
 const map={'child.example':'v=spf1 include:leaf.example -all','leaf.example':'v=spf1 -all','loop.example':'v=spf1 redirect=loop.example'};
 return Response.json({Status:map[n]?0:3,Answer:map[n]?[{type:16,data:map[n]}]:[]});
};
let d=await call(spf,'spf?record='+encodeURIComponent('v=spf1 include:child.example include:child.example -all redirect=ignored.example'));
assert.equal(d.totalDnsLookups,4);assert.equal(requests.filter(x=>x==='child.example').length,1);assert(!requests.includes('ignored.example'));
d=await call(spf,'spf?record='+encodeURIComponent('v=spf1 redirect=loop.example'));assert(d.warnings.some(x=>x.includes('loop')));
d=await call(spf,'spf?record='+encodeURIComponent('v=spf1 '+Array(25).fill('a').join(' ')));assert.equal(d.totalDnsLookups,16);assert(d.warnings.some(x=>x.includes('stopped')));
console.log('PASS SPF repeated branches, redirect ignored after all, cycle and traversal limit');
globalThis.fetch=async input=>{const n=new URL(input).searchParams.get('name');return Response.json(n.startsWith('_dmarc')?{Status:0,Answer:[{type:16,data:'v=DMARC1; p=reject; pct=50'}]}:{Status:3});};
d=await call(bimi,'bimi?domain=example.com');assert.equal(d.bimiFound,false);assert.equal(d.bimiDnsAvailable,true);assert.equal(d.dmarcBimiCompliant,false);
globalThis.fetch=async()=>Response.json({Status:2});d=await call(bimi,'bimi?domain=example.com');assert.equal(d.bimiDnsAvailable,false);assert.equal(d.dmarcDnsAvailable,false);
console.log('PASS BIMI missing record vs DNS failure; partial DMARC enforcement not compliant');
globalThis.fetch=async()=>{throw Error('Private IP must not leave the Worker');};
for(const ip of ['255.255.255.255','10.0.0.1','::1','2001:db8::1']) {d=await call(blacklist,'blacklist?target='+encodeURIComponent(ip));assert(d.error);}
console.log('PASS private, broadcast and documentation IPs rejected before external blacklist lookups');
