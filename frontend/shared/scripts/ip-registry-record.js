// Pure IP/RDAP validation shared by the Worker and browser. No network or storage access.
export function classifyIp(value) {
  if (typeof value !== 'string') return null;
  const ip = value.trim();
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip)) {
    const [a,b,c,d] = ip.split('.').map(Number);
    if ([a,b,c,d].some(n=>n>255)) return null;
    const local = a===0 || a===10 || a===127 || a>=224 || (a===100 && b>=64 && b<=127) || (a===169 && b===254) || (a===172 && b>=16 && b<=31) || (a===192 && (b===168 || (b===0 && (c===0 || c===2)) || (b===88 && c===99))) || (a===198 && (b===18 || b===19 || (b===51 && c===100))) || (a===203 && b===0 && c===113);
    return {ip, version:4, local};
  }
  if (!ip.includes(':') || !/^[0-9a-fA-F:.]+$/.test(ip)) return null;
  try {
    const normalized = new URL(`https://[${ip}]/`).hostname.slice(1,-1);
    const mapped = normalized.match(/^::ffff:([0-9a-f]+):([0-9a-f]+)$/);
    if (mapped) {
      const a=parseInt(mapped[1],16), b=parseInt(mapped[2],16);
      return classifyIp(`${a>>8}.${a&255}.${b>>8}.${b&255}`);
    }
    // Only global unicast space; exclude documentation and special-purpose ranges.
    const second = parseInt(normalized.split(':')[1] || '0',16);
    const local = !/^[23][0-9a-f]{3}:/i.test(normalized) || (/^2001:/i.test(normalized) && (second<0x200 || second===0xdb8)) || /^3fff:/i.test(normalized) || /^2002:/i.test(normalized);
    return {ip:normalized,version:6,local};
  } catch { return null; }
}

const clean = v => typeof v === 'string' ? v.trim().slice(0, 512) || null : null;
export function ipNumber(value) {
  // classifyIp normalizes IPv6 and rejects ambiguous address syntax.
  const target = classifyIp(value);
  if (!target) return null;
  if (target.version === 4) return { bits: 32, value: target.ip.split('.').reduce((n, x) => (n << 8n) | BigInt(x), 0n) };
  const [left, right] = target.ip.split('::');
  const a = left ? left.split(':') : [], b = right ? right.split(':') : [];
  const groups = right === undefined ? a : [...a, ...Array(8-a.length-b.length).fill('0'), ...b];
  if (groups.length !== 8) return null;
  return { bits: 128, value: groups.reduce((n,x) => (n << 16n) | BigInt('0x'+x), 0n) };
}
export function prefix(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('/');
  if (parts.length !== 2 || !/^\d{1,3}$/.test(parts[1])) return null;
  const n = ipNumber(parts[0]), length = Number(parts[1]);
  if (!n || length > n.bits) return null;
  const shift = BigInt(n.bits-length);
  const start = (n.value >> shift) << shift;
  return { bits:n.bits, length, start, end:start + (1n << shift) - 1n };
}
export function parseRecord(data, ip, rir) {
  const t = ipNumber(ip), a = ipNumber(data?.startAddress), b = ipNumber(data?.endAddress);
  if (data?.objectClassName !== 'ip network' || !t || !a || !b || a.bits !== t.bits || b.bits !== t.bits || a.value > t.value || b.value < t.value || a.value > b.value) return null;
  if (data.ipVersion && data.ipVersion !== (t.bits === 32 ? 'v4' : 'v6')) return null;
  const cidrs = [];
  for (const c of Array.isArray(data.cidr0_cidrs) ? data.cidr0_cidrs.slice(0,256) : []) {
    const address = t.bits === 32 ? c?.v4prefix : c?.v6prefix;
    if (typeof address !== 'string' || !Number.isInteger(c?.length)) continue;
    const label = `${address}/${c.length}`, p = prefix(label);
    if (p && p.bits === t.bits && p.start >= a.value && p.end <= b.value) cidrs.push({label,p});
  }
  // Prefer the most specific CIDR containing the queried IP, preserve all validated CIDRs separately.
  const matching = cidrs.filter(({p})=>t.value>=p.start && t.value<=p.end).sort((x,y)=>y.p.length-x.p.length);
  const range = `${data.startAddress} - ${data.endAddress}`;
  let orgName = null, abuseEmail = null, entityBudget = 512;
  function scan(entities, depth=0) {
    if (!Array.isArray(entities) || depth > 5) return;
    for (const e of entities.slice(0,128)) {
      if (--entityBudget < 0) return;
      const roles = Array.isArray(e?.roles) ? e.roles.filter(x=>typeof x==='string').map(x=>x.toLowerCase()) : [];
      const v = Array.isArray(e?.vcardArray?.[1]) ? e.vcardArray[1] : [];
      const fn = clean(v.find(x=>Array.isArray(x)&&x[0]==='fn')?.[3]);
      const email = clean(v.find(x=>Array.isArray(x)&&x[0]==='email')?.[3]);
      if (!orgName && fn && roles.includes('registrant')) orgName = fn;
      if (!abuseEmail && email && (roles.includes('abuse') || /abuse/i.test(email))) abuseEmail = email;
      scan(e?.entities,depth+1);
    }
  }
  scan(data.entities);
  return {netName:clean(data.name),handle:clean(data.handle),cidr:matching[0]?.label || range,cidrs:[...new Set(cidrs.map(x=>x.label))],range,country:clean(data.country),orgName:orgName || null,abuseEmail,rir};
}
