import { esc, copyableValue } from '../client.js';

export function renderMailRouting(routing) {
  if (!routing || !Array.isArray(routing.providers)) return '';
  if (routing.nullMx) return '<div class="alert-box alert-box--warn">A null MX record was returned. This domain may not accept incoming mail; do not infer mailbox settings from it.</div>';
  if (!routing.providers.length) return '';
  return `<div class="mx-routing"><div class="mx-routing__intro"><strong>Incoming mail routes</strong><span>${esc(routing.records.length)} MX records · ${esc(routing.providers.length)} service group${routing.providers.length===1?'':'s'}</span></div>
    ${routing.providers.map(group=>{
      const first = group.records[0].priority;
      const preferred = first === routing.primaryPriority;
      return `<section class="mx-route"><div class="mx-route__heading"><span class="mx-route__icon" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m4 7 8 6 8-6"/></svg></span><div><strong>${esc(group.name)}</strong><small>${group.records.length} mail route${group.records.length===1?'':'s'}</small></div><span class="mx-route__priority ${preferred?'is-preferred':''}">${preferred?'Preferred':'Lower preference'} · ${esc(first)}</span></div>
      ${group.records.map(r=>copyableValue(`${r.priority} ${r.host}`, 'Copy MX record')).join('')}</section>`;
    }).join('')}
    <p class="tool-hint">Lower MX numbers are preferred for incoming delivery. Equal priorities share preference. These records do not establish which service hosts a particular mailbox or sends its outgoing mail.</p></div>`;
}
