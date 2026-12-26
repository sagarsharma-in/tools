"""Browser regression using the real frontend modules and mocked responses.
Run: python -X utf8 tests/live-email-auth-browser.py
"""
from pathlib import Path
from datetime import datetime, timezone
from playwright.sync_api import sync_playwright
import os, re
root = Path(__file__).resolve().parents[1]
report = dict(status='received',score=100,fixes=[],limitations=['TLS could not be verified for the receiving hop.'],emailData=dict(receivedAt=datetime.now(timezone.utc).isoformat(),fromDomain='gmail.com',spfDomain='gmail.com',spfScope='mailfrom',spfHelo='none',authSource='mx.cloudflare.net',spfVerdict='pass',dkimVerdict='pass',dmarcVerdict='pass',subjectHeader='Synthetic report'),serverHealth=dict(tlsStatus='unknown',usedTls=None,spfDomain='gmail.com',publishedSpf=['v=spf1 redirect=_spf.google.com'],ptrHost='mail.example.com',connectingIp='2607:f8b0:4864:20::735',ipRblReport=dict(target='2607:f8b0:4864:20::735',totalChecked=1,cleanCount=1,listedCount=0,checks=[dict(name='Example',zone='example.com',status='clean')])))
domain=dict(domain='example.com',registrar='Example Registrar',whois=dict(available=True,dates=dict(expires='2027-03-14'),daysUntilExpiry=79,statuses=['client renew prohibited','client transfer prohibited']),nsProvider='Example DNS',website=dict(hasWebsite=False,hostProvider='None'),emailProvider='Example Mail',ns=[],mx=[],spf=['v=spf1 redirect=_spf.example.com'],dmarc=[],autodiscover=[],txt=[])
read=lambda p:p.read_text(encoding='utf-8')
strip=lambda s:re.sub(r'^import\s+.*?;\s*','',s,flags=re.M|re.S)
client=read(root/'frontend/shared/client.js').replace('export ','')
routing=strip(read(root/'frontend/shared/scripts/mail-routing-view.js')).replace('export ','')
def setup(page,slug,fixture):
    src=read(root/'frontend/pages'/f'{slug}.astro')
    body=re.search(r'<ToolLayout[^>]*>(.*?)</ToolLayout>',src,re.S).group(1)
    page.set_content(f'<!doctype html>{body}')
    page.evaluate('''()=>{const data={};Object.defineProperty(window,'sessionStorage',{configurable:true,value:{getItem:k=>data[k]??null,setItem:(k,v)=>data[k]=v,removeItem:k=>delete data[k],key:i=>Object.keys(data)[i],get length(){return Object.keys(data).length},toJSON:()=>data}});}''')
    page.evaluate('(fixture)=>{window.fixture=fixture;window.fetch=async (url,opts)=>{if(url.endsWith("email-test")&&opts.method!=="POST")throw Error("Expected POST");return {json:async()=>window.fixture}}}',fixture)
    page.evaluate('()=>{'+client+'\n'+routing+'\n'+strip(read(root/'frontend/shared/scripts'/f'{slug}.js'))+'\n}')

with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None,args=['--no-sandbox'])
    ctx=browser.new_context(service_workers='block');ctx.route('**/*',lambda route:route.abort())
    page=ctx.new_page(); errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
    setup(page,'email-test',report);page.locator('#email-test-check-btn').click();page.get_by_text('SPF: PASS',exact=True).wait_for()
    output=page.locator('#email-test-output');assert 'TLS not verified' in output.inner_text();assert 'Provisional score: 100/100' in output.inner_text();assert 'Recommended fixes' not in output.inner_text();assert 'All measured core checks passed' not in output.inner_text();assert 'Synthetic report' not in page.evaluate('JSON.stringify(sessionStorage)')
    report['score']=None;report['emailData'].update(spfVerdict='unknown',dkimVerdict='unknown',dmarcVerdict='unknown',authSource=None);page.evaluate('(r)=>window.fixture=r',report);page.locator('#email-test-check-btn').click();page.get_by_text('SPF: NOT VERIFIED',exact=True).wait_for();assert 'Not rated' in output.inner_text();assert '0 / 100' not in output.inner_text()
    print('PASS Gmail SPF PASS, provisional score, unknown TLS, no false fix, unverified authentication and memory-only report')
    page=ctx.new_page();page.on('pageerror',lambda e:errors.append(str(e)));setup(page,'domain',domain);page.locator('#domain-input').fill('example.com');page.locator('#run-btn').click();page.get_by_text('Summary for example.com',exact=True).wait_for();output=page.locator('#output');assert output.locator('.badge--muted',has_text='Published (1 record)').count()==1;assert output.locator('.badge--warn',has_text='Renewal blocked').count()==1;assert output.locator('.badge--ok',has_text='Transfer lock active').count()==1;assert not errors,errors
    print('PASS published SPF label, amber renewal lock, normal transfer lock')
    browser.close()
