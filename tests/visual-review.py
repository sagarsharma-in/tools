"""Local Astro visual review with synthetic responses; no real provider queries.
Run while the website dev server is running: python tests/visual-review.py
Outputs screenshots under a temporary directory (not the Git repo).
"""
from pathlib import Path
from datetime import datetime, timezone
from tempfile import mkdtemp
from urllib.parse import urlparse, parse_qs
from playwright.sync_api import sync_playwright
import os

BASE = 'http://localhost:4321'
OUT = Path(mkdtemp(prefix='tools-visual-review-'))
D = 'example.com.sv'
IP = '8.8.8.8'
CHECKS = [dict(name='UCEPROTECT Level 3 (ASN)', zone='dnsbl-3.uceprotect.net', status='listed', listed=True, reason='Synthetic ASN listing', delistUrl='https://www.uceprotect.net/'),dict(name='Example list',zone='example.org',status='clean',listed=False),dict(name='Unavailable list',zone='example.net',status='manual_check',listed=False,reason='DNS response unavailable')]
FIXTURES = {
 'api':dict(domain=D,registrar='Registration data unavailable',whois=dict(available=False,registrationDomain=D,registrationReason='SVNet does not advertise a standard public RDAP or WHOIS endpoint.',registryLinks=[dict(label='SVNet — registry assistance',url='https://svnet.sv/'),dict(label='IANA — official registry directory',url='https://www.iana.org/domains/root/db/sv.html')],dates={},statuses=[],contacts=[],nsWithIps=[]),nsProvider='Example DNS',website=dict(hasWebsite=True,hostProvider='Example hosting',statusText='Online',ip=IP),emailProvider='Example mail',ns=['ns1.example.org'],mx=['10 mx.example.org'],spf=['v=spf1 include:example.org -all'],dmarc=['v=DMARC1; p=reject'],autodiscover=[],txt=['v=spf1 include:example.org -all'],cloudVerifications=[],m365Tenant={}),
 'dkim':dict(domain=D,providerName='Example provider',foundCount=1,checkedCount=2,results=[dict(selector='selector1',fqdn='selector1._domainkey.'+D,found=True,keyStatus='published',keyReason='Synthetic published key',recordType='TXT',keyLengthHint='2048 bit',publicKey='v=DKIM1; p='+'A'*340),dict(selector='selector2',fqdn='selector2._domainkey.'+D,found=True,keyStatus='revoked',keyReason='Empty p= means revoked',publicKey='v=DKIM1; p=')]),
 'propagation':dict(host=D,recordType='A',scope='WORLD',resolvedCount=1,consensusCount=1,isConsistent=False,consensusRecords=[IP],resolverResults=[dict(id='one',name='Example DNS',city='London',region='EU',lat=51.5,lon=-.1,records=[IP],status='ok',matchesConsensus=True,ttl=300,latencyMs=42),dict(id='two',name='Example DNS 2',city='Tokyo',region='ASIA',lat=35.7,lon=139.7,records=[],status='timeout',matchesConsensus=False,ttl=None,latencyMs=2000)]),
 'spf':dict(domain=D,publishedSpfList=['v=spf1 include:example.org -all'],evaluatedRecord='v=spf1 include:example.org -all',totalDnsLookups=1,maxLookupsAllowed=10,warnings=[],lookupTree=[]),
 'client-setup':dict(domain=D,emailExample='admin@'+D,profileKey='M365',detectedProvider='Microsoft 365',mx=['10 mx.example.org'],autodiscover=[],federationType='Managed'),
 'port-test':dict(inputHost=D,primaryMxHost='mx.example.org',mxList=['10 mx.example.org'],portResults=[dict(port=25,protocol='SMTP',tlsMode='STARTTLS',open=True,latencyMs=42,banner='220 mx.example.org ESMTP '+('x'*120)),dict(port=587,protocol='Submission',tlsMode='STARTTLS',open=False,banner='Timed out')],transportSecurity={}),
 'email-test':dict(status='received',score=80,emailData=dict(fromDomain=D,sender='sender@example.org',subject='Synthetic test',spfVerdict='pass',dkimVerdict='pass',dmarcVerdict='pass',receivedAt=datetime.now(timezone.utc).isoformat(),receivedHops=['from mx.example.org by example.com'],allHeadersList=[dict(name='Message-ID',value='<synthetic@example.org>'),dict(name='X-Synthetic',value='x'*300)],messageId='<synthetic@example.org>',authJoined='spf=pass; dkim=pass; dmarc=pass'),serverHealth=dict(usedTls=True,ptrHost='dns.google',connectingIp=IP,ipOrg='Example network',ipRblReport=dict(target=IP,listedCount=1,cleanCount=1,totalChecked=3,checks=CHECKS))),
 'bimi':dict(domain=D,bimiFqdn='default._bimi.'+D,bimiFound=False,dmarcRaw='v=DMARC1; p=none',dmarcPolicy='none',dmarcPct=100,dmarcBimiCompliant=False,svgCheck=dict(reachable=False,isSvgTinyPs=False,sizeBytes=0,issues=[])),
 'ip-intel':dict(ip=IP,verdict='Hosting network — verify context',verdictLevel='info',verdictReason='Hosting alone is not a threat signal.',executiveAction='Compare with expected network and user activity.',geo=dict(city='Mountain View',region='California',country='United States',timezone='America/Los_Angeles'),network=dict(org='Google LLC',asn='AS15169',type='hosting',domain='google.com'),ptrHost='dns.google',flags=dict(tor=False,vpn=False,proxy=False,datacenter=True,abuser=False,mobile=False),threatFlags=[],benignFlags=['Datacenter / Hosting (network characteristic)'],engines=dict(geoSource='ipapi.is',threatVerified=True,providerAttempts=[dict(provider='ipapi.is',status='ok')]),rdap=dict(cidr='8.8.8.0/24',rir='ARIN',netName='GOGL'),abuse=dict(provided=False)),
}
CASES=[('domain','#domain-input','#run-btn','#output',D),('dkim','#dkim-domain-input','#dkim-btn','#dkim-output',D),('dns-propagation','#prop-domain-input','#prop-btn','#prop-output',D),('spf','#spf-domain-input','#spf-btn','#spf-output',D),('mail-app-setup','#setup-input','#setup-btn','#setup-output',D),('ports','#ports-host-input','#ports-btn','#ports-output',D),('headers',None,'#headers-sample-btn','#headers-output',None),('bounce',None,'#bounce-sample-btn','#bounce-output',None),('email-test',None,'#email-test-check-btn','#email-test-output',None),('bimi','#bimi-domain-input','#bimi-btn','#bimi-output',D),('blacklist','#rbl-target-input','#rbl-btn','#rbl-output',IP),('sign-in-logs','#ip-unified-input','#ip-run-btn','#ip-intel-output',IP)]

def route_request(route):
    u=urlparse(route.request.url)
    if u.hostname not in ('localhost','127.0.0.1') or u.port!=4321:
        route.abort(); return
    if not u.path.startswith('/tools/api'):
        route.continue_(); return
    endpoint=u.path.removeprefix('/tools/').strip('/').removeprefix('api/')
    if endpoint=='blacklist':
        if parse_qs(u.query).get('phase')==['meta']:
            data=dict(input=IP,scannedIp=IP,inputType='IPv4 Address',ptrHost='dns.google',ipOrg='Google LLC',totalLists=3,ipBatches=1,domainBatches=0,spamhausDqsActive=False,resolvedIps=[])
        else: data=dict(checks=CHECKS)
    elif endpoint=='rbl': data=dict(target=IP,checks=CHECKS,listedCount=1,totalChecked=3)
    else: data=FIXTURES.get(endpoint,dict(error='No synthetic fixture for this endpoint'))
    route.fulfill(json=data)

failures=[]
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None)
    for theme in ('light','dark'):
        for slug,field,button,result,value in CASES:
            ctx=browser.new_context(viewport={'width':1440,'height':1000},color_scheme=theme,service_workers='block')
            ctx.route('**/*',route_request)
            ctx.add_init_script("Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async text=>{window.__copiedFixture=text}}})")
            page=ctx.new_page(); errors=[]
            page.on('pageerror',lambda e:errors.append(str(e)))
            try:
                page.goto(BASE+'/tools/'+slug,wait_until='domcontentloaded')
                page.locator(button).wait_for(timeout=10000)
                page.evaluate('(t)=>document.documentElement.setAttribute("data-theme",t)',theme)
                if field: page.locator(field).fill(value)
                page.locator(button).click()
                if slug in ('headers','bounce') and not page.locator(result).inner_text().strip():
                    page.locator('#'+slug+'-btn').click()
                page.locator(result+' .res-title, '+result+' .status-card, '+result+' .tool-table').first.wait_for(timeout=12000)
                if slug=='sign-in-logs':
                    page.locator('.signin-expand-btn[aria-expanded="true"]').first.wait_for()
                    page.locator('.signin-expand-btn').first.press('Enter')
                    assert page.locator('.signin-expand-btn').first.get_attribute('aria-expanded')=='false'
                    page.locator('.signin-expand-btn').first.press('Enter')
                    assert page.locator('.signin-expand-btn').first.get_attribute('aria-expanded')=='true'
                    assert page.locator('.ip-inline-panel').is_visible()
                if slug=='domain': assert page.get_by_text('Registration information unavailable',exact=True).is_visible()
                if slug=='blacklist':
                    assert page.get_by_text('2 / 3 conclusive',exact=True).is_visible()
                    assert page.locator('.rbl-results-table tbody td:nth-child(3) .badge').first.evaluate('(e)=>getComputedStyle(e).whiteSpace')=='nowrap'
                if slug=='dkim': assert page.get_by_text('DKIM key revoked',exact=True).is_visible()
                page.evaluate('''()=>{for(const d of document.querySelectorAll('.tool-shell details')){if(!d.matches('#ip-byok-box'))d.open=true}}''')
                page.locator(result).screenshot(path=str(OUT/f'{slug}-{theme}.png'))
                page.set_viewport_size({'width':390,'height':844})
                page.wait_for_timeout(100)
                # Check real rendered geometry rather than only screenshot generation.
                assert page.locator(result).evaluate('(e)=>e.scrollWidth <= e.clientWidth + 2'), 'Result horizontally overflows'
                for table in page.locator(result+' .tool-table').all():
                    if not table.is_visible(): continue
                    assert table.get_attribute('data-result-presentation'), 'Missing responsive table metadata'
                    assert table.evaluate('(e)=>getComputedStyle(e).display')=='block', 'Table not stacked on mobile'
                if slug=='sign-in-logs':
                    assert page.locator('.signin-filter-row').is_visible()
                    assert page.locator('[data-col-filter="verdict"]').is_visible()
                    page.locator('[data-col-filter="ip"]').fill('no-match')
                    assert page.get_by_text('No IPs match the current column filters.').is_visible()
                    page.locator('#ip-reset-filters-btn').click()
                    assert page.locator('.signin-row-clickable').count()==1
                    if page.locator('.signin-expand-btn').first.get_attribute('aria-expanded')=='false':
                        page.locator('.signin-expand-btn').first.press('Enter')
                    assert page.locator('.ip-inline-panel').is_visible()
                if slug in ('domain','dkim','headers','email-test'):
                    copy=page.locator(result+' .copyable-value').first
                    assert copy.is_visible()
                    expected=copy.locator('.copyable-value__text').text_content()
                    copy.locator('[data-copy-value]').click()
                    assert page.evaluate('window.__copiedFixture')==expected
                page.locator(result).screenshot(path=str(OUT/f'{slug}-{theme}-mobile.png'))
                page.set_viewport_size({'width':320,'height':844})
                assert page.locator(result).evaluate('(e)=>e.scrollWidth <= e.clientWidth + 2'), 'Result overflows at 320px'
                if slug=='sign-in-logs':
                    page.locator('#ip-unified-input').fill('IP,Username,Time,Status\n8.8.8.8,synthetic@example.test,2026-12-24T12:00:00Z,success')
                    page.locator('#ip-run-btn').click()
                    page.locator('#map-apply-btn').click()
                    page.locator('.signin-expand-btn[aria-expanded="true"]').first.wait_for()
                    assert page.locator('[data-col-filter="user"]').is_visible()
                    assert page.locator('[data-col-filter="timeStart"]').is_visible()
                    assert page.locator('[data-col-filter="timeEnd"]').is_visible()
                    assert page.locator('[data-col-filter="signins"]').is_visible()
                    assert page.locator('#ip-toggle-mask-btn').is_visible()
                    page.locator('#ip-toggle-mask-btn').click()
                    assert 'synthetic@example.test' not in page.locator(result).inner_text()
                    page.locator('#ip-toggle-mask-btn').click()
                    assert 'synthetic@example.test' in page.locator(result).inner_text()
                    assert page.locator(result).evaluate('(e)=>e.scrollWidth <= e.clientWidth + 2'), 'Structured log result overflows at 320px'
                assert not errors,errors
                print('PASS',slug,theme)
            except Exception as e:
                failures.append((slug,theme,str(e))); print('REVIEW',slug,theme,str(e))
                try: page.screenshot(path=str(OUT/f'{slug}-{theme}-review.png'),full_page=True)
                except Exception: pass
            finally: ctx.close()
    browser.close()
print('Screenshots:',OUT)
if failures: raise SystemExit(f'{len(failures)} case(s) need review. See screenshots and messages above.')
