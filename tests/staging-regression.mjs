import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {inspectDkimRecord} from '../worker/lib/dkim-record.js';
import {handle as dkim} from '../worker/api/dkim.js';
import {handle as setup} from '../worker/api/client-setup.js';
import {makeHelpers} from '../worker/lib/helpers.js';
import {classifyMailProvider} from '../worker/lib/mail-providers.js';
import {parseWhoisDate,registryLinks} from '../worker/lib/domain-registry.js';
const key=generateKeyPairSync('rsa',{modulusLength:1024}).publicKey;
const spki=key.export({type:'spki',format:'der'}).toString('base64');
const pkcs=key.export({type:'pkcs1',format:'der'}).toString('base64');
const weak=generateKeyPairSync('rsa',{modulusLength:512}).publicKey.export({type:'spki',format:'der'}).toString('base64');
for(const [txt,status] of [
 [['v=DKIM1; k=rsa; p='],'revoked'],[['v=DKIM1; p=  '],'revoked'],[['v=DKIM1; k=rsa; p=garbage'],'invalid'],[['v=DKIM1; p=AAAA'],'invalid'],[['v=DKIM1; p='+spki],'published'],[['p='+pkcs],'published'],[['v=DKIM1; p='+weak],'weak'],[['v=DKIM1; k=ed25519; p='+Buffer.alloc(32,1).toString('base64')],'published'],[['v=DKIM1; k=ed25519; p=AAAA'],'invalid'],[['v=DKIM1; p=; p='+spki],'invalid'],[['v=DKIM1; p=','v=DKIM1; p='+spki],'invalid'],[['unrelated TXT'],'invalid']]) assert.equal((await inspectDkimRecord(txt)).keyStatus,status,txt[0].slice(0,50));
console.log('PASS revoked, invalid, duplicate, weak RSA, SPKI/PKCS1 RSA and Ed25519 keys');
const rr=(name,type,data)=>({name:name+'.',type,data});
let calls=[];
globalThis.fetch=async (input,opts)=>{
 const u=new URL(input);calls.push(u);const n=u.searchParams.get('name');
 if(n.startsWith('revoked.'))return Response.json({Status:0,Answer:[rr(n,16,'"v=DKIM1; k=rsa; p="')]});
 if(n.startsWith('valid.'))return Response.json({Status:0,Answer:[rr(n,16,'"v=DKIM1; p='+spki+'"')]});
 if(n.startsWith('alias.'))return Response.json({Status:0,Answer:[rr(n,5,'target.example.org.')]});
 if(n==='target.example.org')return Response.json({Status:0,Answer:[rr(n,16,'"v=DKIM1; p='+spki+'"')]});
 if(n.startsWith('delegated.'))return Response.json({Status:0,Answer:[rr(n,5,'missing.example.org.')]});
 if(n.startsWith('error.'))return Response.json({Status:2});
 if(n.startsWith('wrong.'))return Response.json({Status:0,Answer:[rr('unrelated.example.org',16,'"v=DKIM1; p='+spki+'"')]});
 return Response.json({Status:3});
};
const url=new URL('https://site.example/tools/api/dkim?domain=example.com&selectors=revoked,valid,alias,delegated,error,wrong,missing');
const res=await dkim({url,request:new Request(url),env:{}});const data=await res.json();assert.equal(res.headers.get('cache-control'),'no-store');assert.equal(data.activeCount,2);assert.deepEqual(data.results.map(r=>r.keyStatus),['revoked','published','published','delegated','unavailable','missing','missing']);assert(calls.length<=28);
console.log('PASS DKIM endpoint owner-matching DNS, delegation, missing and SERVFAIL');
for(const [domain,mx,profile] of [['outlook.com','outlook-com.olc.protection.outlook.com','OUTLOOK_PERSONAL'],['hotmail.com','hotmail-com.olc.protection.outlook.com','OUTLOOK_PERSONAL'],['live.com','live-com.olc.protection.outlook.com','OUTLOOK_PERSONAL'],['msn.com','msn-com.olc.protection.outlook.com','OUTLOOK_PERSONAL'],['example.com','example-com.mail.protection.outlook.com','M365'],['example.com','mx.google.com.evil.example','CUSTOM_IMAP'],['example.com','mx.mimecast.com','CUSTOM_IMAP'],['example.com','mx1.emailsrvr.com','RACKSPACE']]) {
 globalThis.fetch=async input=>{const u=new URL(input);if(u.hostname==='login.microsoftonline.com')return Response.json({NameSpaceType:'Federated',AuthURL:profile==='OUTLOOK_PERSONAL'?'https://login.live.com/':'https://idp.example.com/'});return Response.json({Status:0,Answer:u.searchParams.get('type')==='MX'?[{type:15,data:'10 '+mx}]:[]});};
 const url=new URL('https://site.example/tools/api/client-setup?input='+domain);const r=await setup({url,request:new Request(url),env:{}});const d=await r.json();assert.equal(d.profileKey,profile,domain);assert.equal(d.detectedProvider,makeHelpers({},new Request(url)).identifyEmailProvider(['10 '+mx],domain));if(profile==='OUTLOOK_PERSONAL')assert.equal(d.federationType,'Personal Microsoft account');
}
assert.equal(classifyMailProvider(['10 mx.google.com','20 mx.mimecast.com'],'example.com').profile,'CUSTOM_IMAP');
assert.equal(classifyMailProvider(['10 mx.google.com.evil.example'],'example.com').profile,'CUSTOM_IMAP');
console.log('PASS shared consumer/business/gateway provider detection and hostname boundary');
assert.equal(parseWhoisDate('19990221 #142485'),'1999-02-21');assert.equal(parseWhoisDate('20180402'),'2018-04-02');assert.equal(parseWhoisDate('20260230'),null);assert.equal(parseWhoisDate('2026-12-25T01:02:03Z'),'2026-12-25');assert(registryLinks('br').some(x=>x.url.startsWith('https://registro.br/')));
console.log('PASS compact WHOIS dates, invalid dates and official .br link');
