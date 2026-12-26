// RFC 6376 section 3.6.1, RFC 8301 (RSA minimum 1024 bits), RFC 8463 (Ed25519).
const result = (keyStatus, keyReason, keyLengthHint = null) => ({keyStatus,keyReason,keyLengthHint});
function der(tag, bytes) {
  const n=bytes.length;
  const length=n<128?[n]:n<256?[0x81,n]:[0x82,n>>8,n&255];
  return Uint8Array.from([tag,...length,...bytes]);
}
export async function inspectDkimRecord(records) {
  const candidates=records.filter(x=>/(?:^|;)\s*(?:v\s*=\s*DKIM1\b|p\s*=)/i.test(x));
  if (!candidates.length) return result('invalid','TXT exists, but no DKIM public key record was identified.');
  if (candidates.length!==1) return result('invalid','Multiple DKIM key records at this selector; the result is ambiguous.');
  const tags=new Map();
  for (const part of candidates[0].split(';')) {
    if (!part.trim()) continue;
    const m=part.match(/^\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=\s*(.*?)\s*$/s);
    if (!m || tags.has(m[1])) return result('invalid','Malformed or duplicate DKIM tags.');
    tags.set(m[1],m[2]);
  }
  if (tags.has('v') && (tags.get('v')!=='DKIM1' || tags.keys().next().value!=='v')) return result('invalid','Invalid DKIM version tag.');
  if (!tags.has('p')) return result('invalid','Missing public key (p=).');
  const p=tags.get('p').replace(/[ \t\r\n]/g,'');
  if (!p) return result('revoked','Empty p= means this DKIM key has been revoked.');
  if (p.length>8192 || !/^[A-Za-z0-9+/]+={0,2}$/.test(p) || p.length%4===1) return result('invalid','Invalid public key encoding.');
  let bytes;
  try { bytes=Uint8Array.from(atob(p),c=>c.charCodeAt(0)); if(btoa(String.fromCharCode(...bytes)).replace(/=+$/,'')!==p.replace(/=+$/,'')) throw Error(); } catch {return result('invalid','Invalid base64 public key.');}
  const k=tags.get('k')||'rsa';
  if (k==='ed25519') return bytes.length===32 ? result('published','Ed25519 public key is published; message signing has not been tested.','Ed25519 (32-byte key)') : result('invalid','Ed25519 public key must be 32 bytes.');
  if (k!=='rsa') return result('unsupported','Unsupported public key algorithm.');
  try {
    const alg={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
    let key;
    try { key=await crypto.subtle.importKey('spki',bytes,alg,false,['verify']); }
    catch {
      // Some registries publish PKCS#1 RSA keys instead of SPKI; wrap in SPKI.
      const rsaAlgorithm=[0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00];
      key=await crypto.subtle.importKey('spki',der(0x30,[...rsaAlgorithm,...der(0x03,[0,...bytes])]),alg,false,['verify']);
    }
    const bits=key.algorithm.modulusLength;
    if (bits<1024) return result('weak','RSA keys below 1024 bits must not be used for DKIM.',`${bits}-bit RSA`);
    return result('published','Public key is published; DNS alone cannot confirm messages are signed.',`${bits}-bit RSA`);
  } catch { return result('invalid','RSA public key could not be decoded.'); }
}
