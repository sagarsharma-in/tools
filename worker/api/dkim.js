// BACKEND API ENDPOINT #2: /api/dkim (Used by Tool #2 - Universal DKIM Inspector)
// Answers /api/dkim (served as /tools/api/dkim).
import { makeHelpers } from "../lib/helpers.js";

export async function handle({ request, env, ctx, url }) {
  const { queryDNS, cleanTxtVal } = makeHelpers(env, request);
  const rawDomain = (url.searchParams.get('domain') || '').trim().toLowerCase();
  const domain = rawDomain.replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0];
  const rawSelectors = (url.searchParams.get('selectors') || '').trim();
  const providerName = (url.searchParams.get('provider') || 'Selected Provider').trim();

  if (!domain || !domain.includes('.')) {
    return new Response(JSON.stringify({ error: 'Please enter a valid domain name (e.g. example.com).' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const selectorList = [...new Set(
    rawSelectors
      .split(',')
      .map(s => s.replace(/\._domainkey.*$/i, '').trim())
      .filter(Boolean)
  )].slice(0, 10);

  if (selectorList.length === 0) {
    return new Response(JSON.stringify({ error: 'Please select an email provider or enter a custom DKIM selector.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  const results = await Promise.all(
    selectorList.map(async (sel) => {
      const fqdn = `${sel}._domainkey.${domain}`;
      const txtRecords = await queryDNS(fqdn, 'TXT');

      let cnameTarget = null;
      let txtValues = [];

      if (txtRecords && txtRecords.length > 0) {
        const cnames = txtRecords.filter(r => r.type === 5).map(r => r.data.replace(/\.$/, ''));
        if (cnames.length > 0) cnameTarget = cnames.join(' -> ');
        txtValues = txtRecords.filter(r => r.type === 16).map(cleanTxtVal);
      }

      if (!cnameTarget && txtValues.length === 0) {
        const cnameOnly = await queryDNS(fqdn, 'CNAME');
        if (cnameOnly && cnameOnly.length > 0) {
          cnameTarget = cnameOnly.map(r => r.data.replace(/\.$/, '')).join(' -> ');
        }
      }

      const found = Boolean(cnameTarget || txtValues.length > 0);
      const keyText = txtValues.join(' ');
      const hasValidDkimTag = /v=DKIM1/i.test(keyText) || /p=[A-Za-z0-9+/=]{16,}/i.test(keyText) || Boolean(cnameTarget);

      // Estimate RSA key length if public key p= is present
      let keyLengthHint = null;
      const pMatch = keyText.match(/\bp=([A-Za-z0-9+/=]+)/);
      if (pMatch && pMatch[1]) {
        const b64Len = pMatch[1].length;
        if (b64Len >= 340) keyLengthHint = '2048-bit RSA (Strong)';
        else if (b64Len >= 160) keyLengthHint = '1024-bit RSA (Standard)';
        else if (b64Len > 20) keyLengthHint = 'Short / Ed25519 / 512-bit Key';
      }

      return {
        selector: sel,
        fqdn,
        found,
        recordType: cnameTarget ? (txtValues.length > 0 ? 'CNAME -> TXT' : 'CNAME (Delegated)') : (txtValues.length > 0 ? 'TXT (Direct Key)' : 'Missing'),
        cnameTarget,
        publicKey: keyText || null,
        keyLengthHint,
        hasValidDkimTag
      };
    })
  );

  return new Response(JSON.stringify({
    domain,
    providerName,
    checkedCount: selectorList.length,
    foundCount: results.filter(r => r.found).length,
    results
  }), {
    headers: { 'Content-Type': 'application/json' }
  });
}
