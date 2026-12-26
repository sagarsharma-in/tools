"""Run with local Astro dev server; all API and external requests are mocked."""
import json, os, re
from datetime import datetime, timezone
from playwright.sync_api import sync_playwright
BASE = 'http://localhost:4321'
seen=[]
logo='https://logo.example.test/brand.svg'
report=dict(status='received',score=80,emailData=dict(receivedAt=datetime.now(timezone.utc).isoformat(),subjectHeader='Synthetic report',fromDomain='example.test',allHeadersList=[],receivedHops=[]),serverHealth={})
def route(r):
    u=r.request.url
    if '/tools/api/email-test' in u:
        seen.append((u,r.request.method,r.request.post_data_json))
        r.fulfill(json=report)
    elif '/tools/api/client-setup' in u:
        seen.append((u,r.request.method,None))
        if 'input=outlook.com' in u:
            r.fulfill(json=dict(domain='outlook.com',emailExample='user@outlook.com',profileKey='OUTLOOK_PERSONAL',detectedProvider='Microsoft Outlook.com (Personal)',mx=['5 outlook-com.olc.protection.outlook.com'],autodiscover=[],federationType='Personal Microsoft account',ssoLoginHost='login.live.com'))
        elif 'input=unknown.example' in u:
            r.fulfill(json=dict(domain='unknown.example',emailExample='user@unknown.example',profileKey='CUSTOM_IMAP',detectedProvider='Custom Mail Server',mx=['10 mx.unknown.example'],autodiscover=[],federationType='None'))
        else: r.fulfill(json=dict(domain='example.test',emailExample='user@example.test',profileKey='M365',mx=[],autodiscover=[]))
    elif '/tools/api/bimi' in u:
        r.fulfill(json=dict(domain='example.test',bimiFqdn='default._bimi.example.test',bimiFound=True,logoUrl=logo,svgCheck=dict(reachable=True,isSvgTinyPs=True,sizeBytes=100,issues=[])))
    elif u==logo:
        seen.append((u,r.request.method,r.request.headers.get('referer'))); r.fulfill(content_type='image/svg+xml',body='<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20"/>')
    elif u.startswith(BASE+'/'): r.continue_()
    else: r.abort()
with sync_playwright() as p:
    b=p.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None)
    ctx=b.new_context(service_workers='block');ctx.route('**/*',route)
    page=ctx.new_page(); errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    page.goto(BASE+'/tools/email-test'); addr=page.locator('#email-test-address');
    assert re.fullmatch(r'check-[a-f0-9]{32}@tools\.sagarsharma\.in',addr.input_value())
    page.locator('#email-test-check-btn').click();page.get_by_text('Synthetic report',exact=True).first.wait_for()
    u,method,body=seen[-1];assert method=='POST' and '?' not in u and body['id']==addr.input_value().split('@')[0]
    assert 'Synthetic report' not in page.evaluate('JSON.stringify(sessionStorage)')
    print('PASS secure test address, POST body, report not persisted in tab storage')
    page.goto(BASE+'/tools/mail-app-setup');page.locator('#setup-input').fill('private-person@example.test');page.locator('#setup-btn').click();page.locator('.setup-manual').wait_for();page.locator('.setup-manual summary').click();page.get_by_text('private-person@example.test',exact=True).first.wait_for()
    assert 'private-person' not in seen[-1][0] and 'example.test' in seen[-1][0]
    print('PASS mail setup sends domain only and displays username locally')
    page.locator('#setup-input').fill('example@outlook.com');page.locator('#setup-btn').click()
    page.locator('.setup-manual').wait_for();page.locator('.setup-manual summary').click();page.get_by_text('smtp-mail.outlook.com',exact=True).wait_for()
    result=page.locator('#setup-output').inner_text()
    assert 'outlook.office365.com' in result and 'OAuth2' in result and '995 (SSL/TLS)' in result
    assert 'Federated SSO detected' not in result and 'mail.outlook.com' not in result.replace('smtp-mail.outlook.com','')
    page.locator('#setup-input').fill('user@unknown.example');page.locator('#setup-btn').click()
    page.locator('.setup-manual').wait_for();page.locator('.setup-manual summary').click();page.get_by_text('Mailbox settings not verified',exact=True).wait_for()
    result=page.locator('#setup-output').inner_text()
    assert 'mail.unknown.example' not in result and 'Not verified' in result
    assert page.get_by_role('link',name='Open webmail').count()==0
    print('PASS Outlook.com consumer setup and unknown mailbox settings not guessed')
    page.goto(BASE+'/tools/bimi');page.locator('#bimi-domain-input').fill('example.test');page.locator('#bimi-btn').click();btn=page.locator('[data-bimi-preview]');btn.wait_for();assert not any(x[0]==logo for x in seen)
    btn.click();page.wait_for_function('document.querySelector("img[data-bimi-src]").complete');assert any(x[0]==logo and not x[2] for x in seen)
    assert not errors,errors
    print('PASS BIMI preview is opt-in, no referrer, no JS errors')
    b.close()
