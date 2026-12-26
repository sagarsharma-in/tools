"""Synthetic sign-in page fixture, actual frontend JS. No live lookups."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
base='http://127.0.0.1:8765'
a=(root/'frontend/pages/sign-in-logs.astro').read_text(encoding='utf-8')
body=a.split('<ToolLayout slug="sign-in-logs">',1)[1].split('</ToolLayout>',1)[0]
fixture='<!doctype html><html><head><meta charset="utf-8"></head><body>'+body+'<script type="module" src="/frontend/shared/scripts/ip-intel.js"></script></body></html>'
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None)
    ctx=browser.new_context(service_workers='block')
    direct=[]
    response_mode=['ok']
    def route(r):
        u=r.request.url
        if u==base+'/sign-in-logs': r.fulfill(content_type='text/html',body=fixture)
        elif u in [base+'/frontend/shared/scripts/ip-intel.js',base+'/frontend/shared/client.js',base+'/frontend/shared/scripts/ip-registry-browser.js',base+'/frontend/shared/scripts/ip-registry-record.js']:
            r.fulfill(content_type='text/javascript',body=(root/u.removeprefix(base+'/')).read_text(encoding='utf-8'))
        elif u==base+'/tools/api/ip-intel':
            ip=r.request.post_data_json['ip']; d=dict(ip=ip,isPrivate=False,verdict='Mock result',verdictLevel='info',geo={},network={},flags={},abuse={})
            if ip=='8.8.8.8': d.update(rdap=None,rdapStatus=dict(status='access_denied',attempts=[dict(registry='IANA',status='ok'),dict(registry='ARIN',status='access_denied',httpStatus=403)]))
            elif ip in ('8.8.4.4','2606:4700:4700::1111'): d.update(rdap=None,rdapStatus=dict(status='http_error',attempts=[dict(registry='IANA',status='ok'),dict(registry='ARIN',status='http_error',httpStatus=525)]))
            elif ip=='1.1.1.1': d.update(rdap=dict(rir='APNIC',cidr='1.1.1.0/24',netName='Example <img src=x onerror=alert(1)>',orgName='Example org'),rdapStatus=dict(status='ok',attempts=[dict(registry='APNIC',status='ok')]))
            elif ip=='127.0.0.1': d.update(isPrivate=True,rdap=None,rdapStatus=dict(status='not_applicable',attempts=[]))
            r.fulfill(json=d)
        elif u.startswith('https://rdap.arin.net/registry/ip/'):
            direct.append((u,r.request.method,r.request.headers))
            ip=u.split('/')[-1]
            if response_mode[0]=='error': r.fulfill(status=503,headers={'Access-Control-Allow-Origin':'*'},body='unavailable')
            elif response_mode[0]=='redirect': r.fulfill(status=307,headers={'Access-Control-Allow-Origin':'*','Location':'https://evil.test/ip/'+ip})
            else: r.fulfill(json=dict(objectClassName='ip network',ipVersion='v6' if ':' in ip else 'v4',startAddress=ip,endAddress=ip,name='DIRECT <img src=x onerror=alert(1)>'),headers={'Access-Control-Allow-Origin':'*'})
        else: r.abort()
    ctx.route('**/*',route)
    page=ctx.new_page(); errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    page.goto(base+'/sign-in-logs')
    def run(ip):
        page.locator('#ip-unified-input').fill(ip);page.locator('#ip-run-btn').click()
        page.locator('.ip-inline-panel').wait_for()
    run('8.8.8.8');page.get_by_text('Registry denied access.',exact=False).first.wait_for();page.get_by_text('Registry lookup details',exact=True).click();page.get_by_text('ARIN: Registry denied access (HTTP 403)',exact=True).wait_for();assert page.get_by_role('link',name='ARIN RDAP (JSON)').get_attribute('href')=='https://rdap.arin.net/registry/ip/8.8.8.8'
    assert page.get_by_role('link',name='ARIN RDAP (JSON)').get_attribute('rel')=='noopener noreferrer'
    assert page.get_by_role('button',name='Check registry directly').count()==0
    run('1.1.1.1');page.get_by_text('Example org',exact=False).first.wait_for();assert page.locator('.ip-inline-panel img').count()==0
    run('127.0.0.1');page.get_by_text('Not applicable to private or special-purpose addresses.',exact=True).wait_for();assert page.locator('.ip-inline-panel a').count()==0
    run('9.9.9.9');page.get_by_text('No public RDAP record returned.',exact=False).first.wait_for()
    assert not direct
    run('8.8.4.4');btn=page.get_by_role('button',name='Check registry directly');btn.wait_for();assert not direct
    page.once('dialog',lambda d:d.dismiss());btn.click();assert not direct
    page.once('dialog',lambda d:d.accept());btn.click();page.get_by_text('Direct browser lookup (ARIN):',exact=False).wait_for();assert 'DIRECT' in page.locator('.ip-inline-panel').inner_text();assert page.locator('.ip-inline-panel img').count()==0
    assert len(direct)==1 and direct[0][0]=='https://rdap.arin.net/registry/ip/8.8.4.4' and direct[0][1]=='GET'
    assert not any(k in direct[0][2] for k in ['cookie','authorization','referer','x-abuseipdb-key'])
    assert page.evaluate("localStorage.getItem('sagar_tools_ip_intel_v3')") is None
    page.locator('#ip-remember-analysis').check();page.wait_for_function("localStorage.getItem('sagar_tools_ip_intel_v3')!==null")
    expiry=page.evaluate("JSON.parse(localStorage.getItem('sagar_tools_ip_intel_v3')).expiresAt")
    page.reload();page.locator('#ip-restore-btn').click();page.get_by_text('Direct browser lookup (ARIN):',exact=False).wait_for();assert len(direct)==1
    assert page.evaluate("JSON.parse(localStorage.getItem('sagar_tools_ip_intel_v3')).expiresAt")==expiry
    page.locator('#ip-clear-saved').click();assert page.evaluate("localStorage.getItem('sagar_tools_ip_intel_v3')") is None
    run('2606:4700:4700::1111');response_mode[0]='error';page.once('dialog',lambda d:d.accept());page.get_by_role('button',name='Check registry directly').click();page.get_by_text('Direct browser lookup (ARIN):',exact=False).wait_for();assert 'HTTP 503' in page.locator('.ip-inline-panel').inner_text()
    response_mode[0]='redirect';page.once('dialog',lambda d:d.accept());page.get_by_role('button',name='Check registry directly').click();page.get_by_text('Direct browser lookup (ARIN): Registry could not be reached',exact=False).wait_for();assert len(direct)==3
    assert not errors,errors
    print('PASS per-IP direct lookup consent, no credentials/referrer, escaped results, optional save/restore, failure and redirect handling')
    print('PASS registry status, details, official link, escaped fields, private IP and legacy response UI')
    browser.close()
