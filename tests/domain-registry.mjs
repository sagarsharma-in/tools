import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {normalizeRegistryDomain,rdapBases,registryLinks,httpsRegistryUrl,isMatchingRdap} from '../worker/lib/domain-registry.js';
// Node test only: substitute Cloudflare socket import with a mock, retaining real handler and helpers.
const file=new URL('../worker/api/domain.js',import.meta.url);
let source=await readFile(file,'utf8');
source=source.replace('import { connect } from "cloudflare:sockets";','const connect = globalThis.mockWhoisConnect;').replace(/from "(\.\.\/[^"\n]+)"/g,(_,p)=>`from "${new URL(p,file).href}"`);
let sockets=[], calls=[], mode='normal';
globalThis.mockWhoisConnect=({hostname,port})=>{sockets.push({hostname,port});return {writable:new WritableStream(),readable:new ReadableStream({start(c){c.enqueue(new TextEncoder().encode('Domain Name: example.com.mx\r\nRegistrar: Example Registrar\r\nCreation Date: 2020-01-02\r\nExpiration Date: 2030-01-02\r\n'));c.close();}}),close(){}};};
const {handle}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
const bootstrap={services:[[['com','net'],['http://insecure.example/','https://rdap.example.org/']],[['br','in','uk','ca','xn--p1ai'],['https://rdap.example.org/']]]};
globalThis.fetch=async (url,opts={})=>{
 const u=new URL(url);calls.push({u,opts});
 if(u.hostname==='data.iana.org')return Response.json(bootstrap);
 if(u.hostname==='rdap.example.org'||u.hostname==='rdap.denic.de'||u.hostname==='rdap.cctld.au'){
  if(mode==='redirect')return new Response(null,{status:302,headers:{Location:'http://unsafe.example/domain/example.com'}});
  if(mode==='wrong')return Response.json({objectClassName:'domain',ldhName:'wrong.com'});
  return Response.json({objectClassName:'domain',ldhName:decodeURIComponent(u.pathname.split('/').at(-1)),events:[{eventAction:'registration',eventDate:'2020-01-02T00:00:00Z'}],nameservers:[]});
 }
 if(u.hostname==='cloudflare-dns.com'||u.hostname==='dns.google')return Response.json({Status:0,Answer:u.searchParams.get('type')==='MX'?[{type:15,data:'10 mail.example.org.'}]:[]});
 return new Response(null,{status:404});
};
async function lookup(d,legacy=false){calls=[];sockets=[];const url=new URL('https://site.example/tools/api?domain='+encodeURIComponent(d)+(legacy?'&legacyWhois=1':''));const response=await handle({url,request:new Request(url),env:{}});return {status:response.status,data:await response.json(),cache:response.headers.get('cache-control')};}
assert.equal(normalizeRegistryDomain('bücher.de'),'xn--bcher-kva.de');assert.equal(normalizeRegistryDomain('example.com.sv'),'example.com.sv');assert.equal(normalizeRegistryDomain('bad.com\r\nfoo'),null);assert.equal(normalizeRegistryDomain('127.0.0.1'),null);
assert.equal(httpsRegistryUrl('http://example.org/'),null);assert.equal(httpsRegistryUrl('https://user:pass@example.org/'),null);assert.equal(httpsRegistryUrl('https://127.0.0.1/'),null);
assert.deepEqual(rdapBases(bootstrap,'com'),['https://rdap.example.org/']);assert.equal(rdapBases(bootstrap,'de')[0],'https://rdap.denic.de/');assert.equal(rdapBases(bootstrap,'au')[0],'https://rdap.cctld.au/rdap/');
assert.equal(isMatchingRdap({objectClassName:'domain',ldhName:'other.com'},'example.com'),false);assert(registryLinks('sv').some(x=>x.url==='https://svnet.sv/'));
console.log('PASS input validation, IDN, HTTPS endpoint selection, official manual links');
for(const d of ['example.com','example.co.uk','example.com.br','example.co.in','example.ca','example.de','example.com.au','пример.рф']) {const r=await lookup(d);assert.equal(r.data.whois.available,true,d);assert.equal(r.data.whois.registrationSource,'RDAP (HTTPS)');assert.equal(r.data.mx.length,1);assert.equal(r.cache,'no-store');assert.equal(sockets.length,0);}
console.log('PASS eight simulated TLD / multi-level / IDN RDAP lookups, DNS independent');
let r=await lookup('example.com.sv');assert.equal(r.data.whois.available,false);assert.equal(r.data.mx.length,1);assert(r.data.whois.registrationReason.includes('SVNet'));assert.equal(sockets.length,0);
r=await lookup('example.com.mx');assert.equal(r.data.whois.available,false);assert.equal(sockets.length,0);assert(r.data.whois.registryLinks.some(x=>x.url.includes('whois.registry.mx')));
r=await lookup('example.com.mx',true);assert.equal(r.data.whois.available,true);assert.equal(r.data.whois.registrar,'Example Registrar');assert.equal(sockets[0].hostname,'whois.mx');assert.equal(r.data.whois.registrationSource,'WHOIS (unencrypted TCP)');
console.log('PASS .sv DNS + manual registry, .mx explicit legacy WHOIS and HTTPS manual fallback');
mode='wrong';r=await lookup('example.com');assert.equal(r.data.whois.available,false);assert.equal(r.data.mx.length,1);
mode='redirect';r=await lookup('example.com');assert.equal(r.data.whois.available,false);assert(!calls.some(c=>c.u.hostname==='unsafe.example'));
console.log('PASS mismatched registration record and HTTP downgrade rejected');
