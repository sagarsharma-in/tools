"""Synthetic browser checks for the actual JS modules and inline website controls.
Run from tools repo: python tests/next-update-browser.py (requires Playwright/Chromium).
Set WEBSITE_SOURCE if website is not the sibling directory.
"""
from pathlib import Path
from playwright.sync_api import sync_playwright
from urllib.parse import urlparse,parse_qs
import os,re,json
root=Path(__file__).resolve().parents[1]
website=Path(os.environ.get('WEBSITE_SOURCE',root.parent/'website'))
base='http://localhost:4321'
loader=(website/'src/components/SiteLoader.astro').read_text(encoding="utf-8")
header=(website/'src/components/Header.astro').read_text(encoding="utf-8")
controls=(website/'src/components/ScrollControls.astro').read_text(encoding="utf-8")
inline=lambda s:re.search(r'<script is:inline>(.*?)</script>',s,re.S).group(1)
page_map={'blacklist':'blacklist','spf':'spf','bounce':'bounce','bimi':'bimi','mail-app-setup':'mail-app-setup'}
requests=[]
def serve(route):
 u=urlparse(route.request.url);path=u.path
 if u.hostname!='localhost': return route.abort()
 if path.startswith('/shared/'):
  f=root/'frontend'/path.lstrip('/');return route.fulfill(body=f.read_text(encoding="utf-8"),content_type='application/javascript')
 if path.startswith('/tools/api/'):
  endpoint=path.split('/')[-1];q=parse_qs(u.query);requests.append((endpoint,q))
  if endpoint=='blacklist':
   if q.get('phase')==['meta']: d=dict(input='8.8.8.8',scannedIp='8.8.8.8',inputType='IPv4 Address',ipBatches=3,domainBatches=0,totalLists=3,resolvedIps=[])
   else: d=dict(checks=[dict(name='List '+q['batch'][0],zone='example.org',status='clean')])
  elif endpoint=='spf':d=dict(domain='example.com',evaluatedRecord='v=spf1 redirect=child.example',publishedSpfList=['v=spf1 redirect=child.example'],totalDnsLookups=1,lookupTree=[],warnings=[])
  elif endpoint=='bimi':d=dict(domain='example.com',bimiFqdn='default._bimi.example.com',bimiFound=False,bimiDnsAvailable=True,dmarcDnsAvailable=True,dmarcRaw='v=DMARC1; p=none',dmarcPolicy='none',dmarcPct=100,svgCheck=dict(reachable=False,isSvgTinyPs=False,sizeBytes=0,issues=[]))
  else:d=dict(domain='outlook.com',profileKey='OUTLOOK_PERSONAL',detectedProvider='Microsoft Outlook.com',mx=[],autodiscover=[])
  return route.fulfill(json=d)
 slug=path.strip('/')
 src=(root/'frontend/pages'/f'{slug}.astro').read_text(encoding="utf-8");body=re.search(r'<ToolLayout[^>]*>(.*?)</ToolLayout>',src,re.S).group(1)
 markup=f'''<!doctype html><style>.hidden{{display:none}} .site-header{{position:sticky;top:0;height:64px;background:white}} body{{min-height:3000px}} .scroll-controls{{position:fixed;bottom:0;right:0}}</style><header class="site-header"><button id="nav-toggle">Menu</button><nav id="site-nav" data-open="false"></nav></header><script>{inline(header)}</script>{body}<div id="site-loading-overlay" class="hidden"><p id="site-loader-subtitle"></p></div><script>{inline(loader)}</script>{controls.split('<script')[0]}<script>{inline(controls)}</script><script type="module" src="/shared/scripts/{page_map[slug]}.js"></script>'''
 return route.fulfill(body=markup,content_type='text/html')
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None,args=['--no-sandbox']);ctx=b.new_context(reduced_motion='reduce');ctx.route('**/*',serve);page=ctx.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 page.goto(base+'/blacklist');page.wait_for_function('window.SiteLoader');page.evaluate('''()=>{window.transitions=[];const el=document.querySelector('#site-loading-overlay');new MutationObserver(()=>transitions.push(!el.classList.contains('hidden'))).observe(el,{attributes:true,attributeFilter:['class']});const fetch0=window.fetch;window.fetch=async(...a)=>{await new Promise(r=>setTimeout(r,350));return fetch0(...a)}}''');page.locator('#rbl-target-input').fill('8.8.8.8');page.locator('#rbl-btn').click();page.wait_for_function('!document.querySelector("#rbl-btn").disabled && document.querySelector("#rbl-output").innerText.includes("3 / 3 conclusive")');assert page.evaluate('transitions')==[True,False],page.evaluate('transitions');assert len([x for x in requests if x[0]=='blacklist'])==4
 print('PASS single loader appearance across metadata and three batches')
 page.evaluate('document.activeElement.blur();window.scrollTo(0,500)');page.wait_for_function('document.querySelector(".site-header").classList.contains("site-header--hidden")');page.evaluate('window.scrollTo(0,490)');page.wait_for_function('!document.querySelector(".site-header").classList.contains("site-header--hidden")');page.locator('[data-scroll-bottom]').click();page.wait_for_function('scrollY+innerHeight>=document.documentElement.scrollHeight-8');page.locator('[data-scroll-top]').click();page.wait_for_function('scrollY<=8');print('PASS direction-aware header and top/end controls')
 page.goto(base+'/spf');page.locator('#spf-domain-input').fill('example.com');page.locator('#spf-btn').click();page.locator('#spf-load-builder-btn').click();assert page.locator('#spf-built-preview').inner_text()=='v=spf1 redirect=child.example';print('PASS SPF builder preserves redirect')
 page.goto(base+'/bounce');page.locator('#bounce-input').fill('Generating server: example.prod.outlook.com\nRemote server returned \'550 5.7.133 Sender not authenticated for group\'\nOriginal message headers:\nAuthentication-Results: dmarc=pass\nReceived: 255.255.255.255');page.locator('#bounce-btn').click();assert 'Recipient delivery restrictions' in page.locator('#bounce-output').inner_text();assert '255.255.255.255' not in page.locator('#bounce-output').inner_text();print('PASS Exchange 5.7.133 and broadcast IP exclusion')
 page.goto(base+'/bimi');page.locator('#bimi-domain-input').fill('example.com');page.locator('#bimi-btn').click();page.get_by_text('Not found',exact=True).wait_for();assert 'Could not reach' not in page.locator('#bimi-output').inner_text();print('PASS missing BIMI record renders normally in synthetic response')
 page.goto(base+'/mail-app-setup');page.locator('#setup-input').fill('person@outlook.com');page.locator('#setup-btn').click();page.get_by_text('Having trouble?',exact=True).wait_for();assert page.locator('.setup-manual').get_attribute('open') is None;page.get_by_text('My password is not working',exact=True).click();assert page.get_by_text('First, try signing in to',exact=False).is_visible();assert requests[-1][1]['input']==['outlook.com'];print('PASS beginner setup and troubleshooting; domain-only request')
 assert not errors,errors
 b.close()
