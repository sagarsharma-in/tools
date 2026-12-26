import assert from 'node:assert/strict';
import { handleEmail } from '../worker/email.js';
import { handle as checkEmail } from '../worker/api/email-test.js';
import { handle as setup } from '../worker/api/client-setup.js';
import { isFreshReport } from '../worker/lib/email-report.js';
const id = 'check-' + 'a'.repeat(32), key = `test:${id}`;
const entries = new Map(), writes = [];
const kv = { async put(k,v,o) { writes.push({k,o}); entries.set(k,v); }, async get(k) { return entries.get(k); } };
const env = { EMAIL_TESTS: kv };
const msg = (to = `${id}@tools.sagarsharma.in`) => ({to, from:'synthetic@example.test', raw:'From: synthetic@example.test\r\nSubject: Synthetic\r\nMessage-ID: <test@example.test>\r\n\r\nSECRET_BODY spf=pass dkim=pass dmarc=pass', headers:new Headers()});
await handleEmail(msg(), env);
assert.equal(writes.length,1); assert.equal(writes[0].k,key); assert.equal(writes[0].o.expirationTtl,3600);
const original = JSON.parse(entries.get(key)); assert(!entries.get(key).includes('SECRET_BODY')); assert.equal(original.spf,'unknown'); assert.equal(original.dkim,'unknown'); assert.equal(original.dmarc,'unknown');
await handleEmail(msg('check-abcdefgh@tools.sagarsharma.in'),env);
await handleEmail(msg(`${id}@example.test`),env);
await handleEmail(msg(),{}); assert.equal(writes.length,1);
console.log('PASS strong ID and recipient validation, one KV copy, no body retention or body-derived auth');
let calls=[]; globalThis.fetch=async (url, opts)=>{calls.push(String(url)); return Response.json({Answer:[]});};
async function read(method='POST', body=JSON.stringify({id}), headers={'Content-Type':'application/json'}, e=env) {
 const request=new Request('https://example.test/tools/api/email-test'+(method==='GET'?`?id=${id}`:''),{method,headers,...(method==='POST'?{body}:{})});
 const response=await checkEmail({request,env:e,url:new URL(request.url)});
 assert.equal(response.headers.get('Cache-Control'),'no-store'); return response;
}
assert.equal((await read('GET')).status,405); assert.equal((await read('POST','x'.repeat(257))).status,413);
assert.equal((await read('POST','{}')).status,400); assert.equal((await read('POST',JSON.stringify({id:'check-abcdefgh'}))).status,400);
assert.equal((await read('POST','{}',{})).status,415);
assert.equal((await (await read('POST',JSON.stringify({id}),{'Content-Type':'application/json'},{})).json()).kvConfigured,false);
assert.equal(calls.length,0);
console.log('PASS POST-only, bounded input, no-store, no binding fails closed');
for(const stamp of [new Date(Date.now()-3600000).toISOString(),'invalid',new Date(Date.now()+60000).toISOString()]) {
 entries.set(key,JSON.stringify({...original,receivedAt:stamp})); assert.equal((await (await read()).json()).status,'waiting');
}
entries.set(key,'broken'); assert.equal((await (await read()).json()).status,'waiting'); assert.equal(calls.length,0);
assert.equal(isFreshReport({receivedAt:new Date(0).toISOString()},3600000),false);
entries.set(key,JSON.stringify({...original,fromDomain:'',senderDomain:'',connectingIp:null}));
const fresh=await (await read()).json(); assert.equal(fresh.status,'received'); assert.equal(fresh.emailData.subjectHeader,'Synthetic');
console.log('PASS expired, future and malformed reports rejected; fresh report retrievable');
const request=new Request('https://example.test/tools/api/client-setup?input=private-person%40example.test');
const response=await setup({request,env:{},url:new URL(request.url)}); const result=await response.json();
assert.equal(result.emailExample,'user@example.test'); assert(!JSON.stringify(result).includes('private-person')); assert(!calls.some(x=>x.includes('private-person')));
console.log('PASS mail setup backend uses only domain, even for legacy email input');
