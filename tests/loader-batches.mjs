import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import vm from 'node:vm';
const website=process.env.WEBSITE_SOURCE || resolve('../website');
const source=readFileSync(resolve(website,'src/components/SiteLoader.astro'),'utf8').match(/<script is:inline>([\s\S]*?)<\/script>/)[1];
const transitions=[];let hidden=true;
const overlay={classList:{contains:()=>hidden,toggle(_c,next){if(hidden!==next)transitions.push(!next);hidden=next;}},setAttribute(){}};
const subtitle={textContent:''};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const window={fetch:async()=>{await sleep(270);return Response.json({ok:true});}};
vm.runInNewContext(source,{window,document:{getElementById:id=>id==='site-loading-overlay'?overlay:subtitle},location:{href:'https://example.test/tools/blacklist',origin:'https://example.test'},URL,setTimeout,clearTimeout});
window.SiteLoader.show('Resolving');
for(let i=0;i<4;i++){window.SiteLoader.update('Batch '+i);await window.fetch('/tools/api/blacklist');assert(!hidden);}
window.SiteLoader.hide();assert.deepEqual(transitions,[true,false]);
assert(hidden);
await window.fetch('https://other.example/tools/api/blacklist');assert.deepEqual(transitions,[true,false]);
console.log('PASS real loader script stays visible across four sequential requests; external requests ignored');
