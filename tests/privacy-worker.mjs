import assert from "node:assert/strict";
import { handle } from "../worker/api/ip-intel.js";
import { makeHelpers } from "../worker/lib/helpers.js";

const calls = [];
let redirectAbuse = false;
globalThis.fetch = async (url, opts = {}) => {
  const u = new URL(url);
  calls.push({ u, opts });
  assert.equal(u.protocol, "https:");
  assert(!u.searchParams.has("key"));
  if (u.hostname === "api.ipapi.is") {
    assert.equal(JSON.parse(opts.body).key, "mock-operator-key");
    assert.equal(opts.redirect, "error");
    assert.equal(opts.method, "POST");
    assert.equal(JSON.parse(opts.body).q, "8.8.8.8");
    return Response.json({ location: { city: "Test" }, asn: { asn: 123 }, is_tor: false, is_vpn: false, is_proxy: false, is_datacenter: false, is_abuser: false });
  }
  if (u.hostname === "api.abuseipdb.com") {
    assert.equal(opts.headers.Key, "mock-user-key");
    assert.equal(opts.redirect, "error");
    if (redirectAbuse) throw new TypeError("redirect rejected");
    return Response.json({ data: { abuseConfidenceScore: 20, totalReports: 2 } });
  }
  assert(!opts.headers?.Key && !opts.headers?.Authorization);
  if (u.hostname === "data.iana.org") return Response.json({ services: [[["8.0.0.0/8"], ["https://rdap.arin.net/registry/"]]] });
  if (u.hostname === "rdap.arin.net") return new Response(null, { status: 302, headers: { Location: "http://unsafe.example/" } });
  return Response.json({ Answer: [] });
};
const env = { IPAPI_IS_KEY: "mock-operator-key" };
async function run(method, path, body, headers = {}) {
  const request = new Request("https://example.test" + path, {
    method, headers, ...(body === undefined ? {} : { body }),
  });
  return handle({ request, env, url: new URL(request.url) });
}
const headers = { "Content-Type": "application/json", "X-AbuseIPDB-Key": "mock-user-key" };
let res = await run("POST", "/tools/api/ip-intel", JSON.stringify({ip:"8.8.8.8"}), headers);
assert.equal(res.status, 200);
assert.match(res.headers.get("Cache-Control"), /no-store/);
let data = await res.json();
assert.equal(data.abuse.score, 20);
assert.equal(data.engines.geoSource, "ipapi.is");
assert(!JSON.stringify(data).includes("mock-user-key"));
assert(calls.some(c => c.u.hostname === "rdap.arin.net"));
assert.equal(data.rdapStatus.status, "unsafe_redirect");
assert(!calls.some(c => c.u.hostname === "unsafe.example"));
console.log("PASS HTTPS-only lookup, server-only keys, no-store, insecure RDAP redirect rejected");
redirectAbuse = true;
res = await run("POST", "/tools/api/ip-intel", JSON.stringify({ip:"8.8.8.8"}), headers);
assert.equal((await res.json()).abuse.available, false);
console.log("PASS credential-bearing redirect failure handled");
const before = calls.length;
res = await run("GET", "/tools/api/ip-intel?ip=10.0.0.1");
assert.equal((await res.json()).isPrivate, true);
assert.equal(calls.length, before);
assert.equal((await run("POST", "/tools/api/ip-intel", "bad", headers)).status, 400);
assert.equal((await run("POST", "/tools/api/ip-intel", "x".repeat(1025), headers)).status, 413);
assert.equal((await run("POST", "/tools/api/ip-intel", "{}", {})).status, 415);
assert.equal((await run("PUT", "/tools/api/ip-intel")).status, 405);
console.log("PASS legacy GET, private IP, invalid and oversized POST, method validation");
const helperStart = calls.length;
await makeHelpers(env, new Request("https://example.test")).lookupIpOrg("8.8.8.8");
// Mock provider intentionally returns no organization name; verify transport, not the name.
assert(calls.slice(helperStart).some(c => c.u.hostname === "api.ipapi.is" && JSON.parse(c.opts.body).key === "mock-operator-key"));
console.log("PASS shared IP organization lookup uses POST body credentials");
