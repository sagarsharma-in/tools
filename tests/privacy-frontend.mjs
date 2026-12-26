import assert from "node:assert/strict";
const data = new Map();
const STATE = "sagar_tools_ip_intel_v3";
const KEY = "sagar_tools_abuseipdb_key_v2";
globalThis.localStorage = {
  getItem: k => data.get(k) ?? null,
  setItem: (k,v) => data.set(k,String(v)),
  removeItem: k => data.delete(k),
};
globalThis.sessionStorage = { length:0, removeItem() {} };
const calls = [];
globalThis.fetch = async (url, opts) => {
  calls.push({url,opts});
  const {ip} = JSON.parse(opts.body);
  return Response.json({ip, verdict:"Mock result", verdictLevel:"info", geo:{},network:{},abuse:{},flags:{}});
};
const timers = [];
globalThis.setInterval = (fn) => {timers.push(fn); return 1;};
class Element {
  constructor() { this.events = {}; this.value = ""; this.checked = false; this.hidden = true; this.innerHTML = ""; this.textContent = ""; }
  addEventListener(type,fn) { (this.events[type] ??= []).push(fn); }
  fire(type) { return Promise.all((this.events[type] || []).map(fn=>fn({preventDefault(){},stopPropagation(){},target:this}))); }
  click() {this.fire("click");}
  querySelector(){return null;}
  querySelectorAll(selector){
    if(selector==="[data-retry-ip]") {
      if(this.retryHtml!==this.innerHTML){this.retryHtml=this.innerHTML;this.retryButtons=Array.from(this.innerHTML.matchAll(/data-retry-ip="([^"]+)"/g),m=>{const b=new Element();b.getAttribute=()=>m[1];return b;});}
      return this.retryButtons;
    }
    if(selector!=="[data-direct-rdap]") return [];
    if(this.directHtml!==this.innerHTML){
      this.directHtml=this.innerHTML;
      this.directButtons=Array.from(this.innerHTML.matchAll(/data-direct-rdap="([^"]+)"/g),m=>{
        const b=new Element(); b.getAttribute=()=>m[1]; return b;
      });
    }
    return this.directButtons;
  }
  focus(){}
}
let els, events, docEvents, seq = 0;
async function load() {
  els = new Map();
  events = {};
  docEvents = {};
  globalThis.document = {
    getElementById(id) {if(!els.has(id)) els.set(id,new Element()); return els.get(id);},
    addEventListener(type,fn){(docEvents[type] ??= []).push(fn);},
    activeElement:null,
  };
  globalThis.window = {
    location:{href:"https://example.test/tools/sign-in-logs",search:"",reload(){}},
    history:{replaceState(){}},
    confirm:()=>true,
    addEventListener(type,fn){(events[type] ??= []).push(fn);},
  };
  await import(`../frontend/shared/scripts/ip-intel.js?test=${seq++}`);
}
const el = id => document.getElementById(id);
async function run(ip) {
  el("ip-unified-input").value=ip;
  el("ip-intel-form").fire("submit");
  await new Promise(resolve=>setImmediate(resolve));
  assert.match(el("ip-intel-output").innerHTML,/Mock result/);
}
function toggle(id,checked) {el(id).checked=checked;el(id).fire("change");}
data.set("sagar_tools_ip_intel_v2","legacy");
data.set("sagar_tools_abuseipdb_key","legacy-key");
await load();
assert(!data.has("sagar_tools_ip_intel_v2")&&!data.has("sagar_tools_abuseipdb_key"));
await run("192.0.2.10");
assert(!data.has(STATE));
assert.equal(calls.at(-1).url,"/tools/api/ip-intel");
assert.equal(calls.at(-1).opts.method,"POST");
assert.equal(calls.at(-1).opts.redirect,"error");
assert.equal(calls.at(-1).opts.credentials,"same-origin");
assert.deepEqual(JSON.parse(calls.at(-1).opts.body),{ip:"192.0.2.10"});
assert(!el("ip-allow-proxycheck").checked);
toggle("ip-allow-proxycheck",true);
await run("192.0.2.11");
assert.deepEqual(JSON.parse(calls.at(-1).opts.body),{ip:"192.0.2.11",allowProxycheck:true});
assert(!data.has(STATE));
console.log("PASS legacy cleanup, memory-only default, POST and explicit secondary consent");
toggle("ip-remember-analysis",true);
assert(data.has(STATE));
const expires=JSON.parse(data.get(STATE)).expiresAt;
const before=calls.length;
await load();
assert(!el("ip-restore-panel").hidden);
assert(!el("ip-allow-proxycheck").checked);
assert.equal(el("ip-intel-output").innerHTML,"");
assert.equal(calls.length,before);
el("ip-restore-btn").click();
assert.match(el("ip-intel-output").innerHTML,/Mock result/);
assert.equal(calls.length,before);
assert.equal(JSON.parse(data.get(STATE)).expiresAt,expires);
console.log("PASS explicit restore, no new lookups, fixed expiration");
el("ip-abuse-key-input").value="test-key-123";
el("ip-abuse-key-save").click();
assert(!data.has(KEY));
await run("192.0.2.11");
assert.equal(calls.at(-1).opts.headers["X-AbuseIPDB-Key"],"test-key-123");
toggle("ip-remember-key",true);
assert.equal(data.get(KEY),"test-key-123");
toggle("ip-remember-key",false);
assert(!data.has(KEY));
console.log("PASS API key memory-only and opt-in");
data.delete(STATE);
for(const fn of events.storage) fn({key:STATE});
assert(!el("ip-remember-analysis").checked);
await run("192.0.2.12");
assert(!data.has(STATE));
toggle("ip-remember-analysis",true);
let snapshot=JSON.parse(data.get(STATE));
snapshot.expiresAt=Date.now()-1;
data.set(STATE,JSON.stringify(snapshot));
await load();
assert(!data.has(STATE));
assert(el("ip-restore-panel").hidden);
console.log("PASS cross-tab deletion and expiry");
await run("192.0.2.13");
toggle("ip-remember-analysis",true);
el("ip-abuse-key-input").value="test-key-456";
toggle("ip-remember-key",true);
el("ip-abuse-key-save").click();
assert(data.has(KEY)&&data.has(STATE));
el("ip-clear-saved").click();
assert(!data.has(KEY)&&!data.has(STATE));
assert.equal(el("ip-intel-output").innerHTML,"");
assert.equal(el("ip-unified-input").value,"");
assert(!el("ip-remember-analysis").checked&&!el("ip-remember-key").checked);
assert(!el("ip-allow-proxycheck").checked);
console.log("PASS clear saved data");

// Registry diagnostics are rendered from synthetic API responses; no real requests.
let registryFixture = {};
globalThis.fetch = async (url, opts) => {
  const {ip} = JSON.parse(opts.body);
  return Response.json({ip,verdict:"Mock result",verdictLevel:"info",geo:{},network:{},abuse:{},flags:{},...registryFixture});
};
registryFixture = {rdap:null,rdapStatus:{status:"access_denied",attempts:[{registry:"IANA",status:"ok"},{registry:"ARIN",status:"access_denied",httpStatus:403}]}};
await run("8.8.8.8");
let html=el("ip-intel-output").innerHTML;
assert.match(html,/Registry denied access/);assert.match(html,/ARIN: Registry denied access \(HTTP 403\)/);assert.match(html,/https:\/\/rdap\.arin\.net\/registry\/ip\/8\.8\.8\.8/);
registryFixture={rdap:{rir:"APNIC",netName:"<img src=x onerror=alert(1)>",cidr:"1.1.1.0/24",orgName:"Example org"},rdapStatus:{status:"ok",attempts:[]}};
await run("1.1.1.1");html=el("ip-intel-output").innerHTML;assert.match(html,/Example org/);assert.match(html,/&lt;img/);assert(!html.includes("<img src=x"));
registryFixture={isPrivate:true,rdap:null,rdapStatus:{status:"not_applicable",attempts:[]}};
await run("127.0.0.1");html=el("ip-intel-output").innerHTML;assert.match(html,/Not applicable to private or special-purpose addresses/);assert(!html.includes("client.rdap.org"));
registryFixture={};await run("9.9.9.9");assert.match(el("ip-intel-output").innerHTML,/No public RDAP record returned/);
console.log("PASS registry diagnostics, official manual link, escaping, private IP and legacy UI");

// Exercise the actual UI click handler without network or a browser engine.
let directCalls=0;
let pendingDirect=null;
globalThis.fetch=async(url,opts)=>{
  if(url.startsWith("https://rdap.arin.net/")){
    directCalls++;
    assert.equal(opts.credentials,"omit");assert.equal(opts.referrerPolicy,"no-referrer");assert.equal(opts.redirect,"error");
    if(pendingDirect) return pendingDirect(opts.signal);
    return Response.json({objectClassName:"ip network",ipVersion:"v4",startAddress:"8.8.8.0",endAddress:"8.8.8.255",name:"DIRECT <img src=x>"});
  }
  const {ip}=JSON.parse(opts.body);
  return Response.json({ip,isPrivate:false,verdict:"Mock result",verdictLevel:"info",geo:{},network:{},abuse:{},flags:{},rdap:null,rdapStatus:{status:"http_error",attempts:[{registry:"IANA",status:"ok"},{registry:"ARIN",status:"http_error",httpStatus:525}]}});
};
await run("8.8.8.8");
const directButton=()=>el("ip-intel-output").querySelectorAll("[data-direct-rdap]")[0];
assert(directButton());assert.equal(directCalls,0);
window.confirm=()=>false;await directButton().fire("click");assert.equal(directCalls,0);
window.confirm=()=>true;await directButton().fire("click");assert.equal(directCalls,1);
html=el("ip-intel-output").innerHTML;assert.match(html,/Direct browser lookup \(ARIN\)/);assert.match(html,/DIRECT &lt;img/);assert.match(html,/Mock result/);assert.match(html,/HTTP 525/);assert(!data.has(STATE));assert(!directButton());
toggle("ip-remember-analysis",true);const savedDirect=JSON.parse(data.get(STATE));assert.equal(savedDirect.rows[0].intel.rdap,null);assert.equal(savedDirect.rows[0].intel.rdapBrowser.rdap.rir,"ARIN");
await load();el("ip-restore-btn").click();assert.equal(directCalls,1);assert.match(el("ip-intel-output").innerHTML,/Direct browser lookup/);assert.equal(JSON.parse(data.get(STATE)).expiresAt,savedDirect.expiresAt);
el("ip-clear-saved").click();assert(!data.has(STATE));
await run("8.8.8.8");pendingDirect=signal=>new Promise((resolve,reject)=>signal.addEventListener("abort",()=>reject(new DOMException("Aborted","AbortError")),{once:true}));
const inFlight=directButton().fire("click");el("ip-clear-saved").click();await inFlight;assert.equal(el("ip-intel-output").innerHTML,"");assert(!data.has(STATE));
console.log("PASS actual direct lookup handler: consent, attribution, memory-only default, explicit restore, clear cancels pending request");

// Access requires first-party credentials; failure must settle and retry explicitly.
let mode='denied';
globalThis.fetch=async(url,opts)=>{
  assert.equal(opts.credentials,'same-origin');assert.equal(opts.redirect,'error');
  if(mode==='denied')return new Response('denied',{status:403,headers:{'content-type':'text/html'}});
  if(mode==='html')return new Response('login',{headers:{'content-type':'text/html'}});
  const {ip}=JSON.parse(opts.body);
  return Response.json({ip:mode==='wrong'?'1.1.1.1':ip,verdict:'Mock result',verdictLevel:'info',geo:{},network:{},flags:{}});
};
await load();el('ip-unified-input').value='8.8.8.8';el('ip-intel-form').fire('submit');await new Promise(r=>setImmediate(r));
const retry=()=>el('ip-intel-output').querySelectorAll('[data-retry-ip]')[0];
assert.match(el('ip-intel-output').innerHTML,/Access denied or session expired/);assert.doesNotMatch(el('ip-intel-output').innerHTML,/Still fetching/);assert(retry());
mode='html';await retry().fire('click');await new Promise(r=>setImmediate(r));assert.match(el('ip-intel-output').innerHTML,/Unexpected response/);
mode='wrong';await retry().fire('click');await new Promise(r=>setImmediate(r));assert.match(el('ip-intel-output').innerHTML,/No usable intelligence/);
mode='ok';await retry().fire('click');await new Promise(r=>setImmediate(r));assert.match(el('ip-intel-output').innerHTML,/Mock result/);assert(!retry());
console.log('PASS same-origin Access credentials, denied/HTML/mismatched responses and explicit retry');
