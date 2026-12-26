"""Offline browser regression using actual component CSS and scripts with mocked API data."""
from pathlib import Path
import os, re, json
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
website=Path(os.environ.get('WEBSITE_SOURCE', root.parent/'website'))
read=lambda p:p.read_text(encoding='utf-8')
component=read(website/'src/components/ScrollControls.astro')
markup=component.split('<script')[0]
script=re.search(r'<script is:inline>(.*?)</script>',component,re.S).group(1)
css=re.search(r'<style>(.*?)</style>',component,re.S).group(1)
styles=read(website/'src/styles/global.css')+read(root/'frontend/shared/tools.css')+css
setup=read(root/'frontend/pages/mail-app-setup.astro')
body=re.search(r'<ToolLayout[^>]*>(.*?)</ToolLayout>',setup,re.S).group(1)
# Inline module bodies in one isolated scope for an offline test; no network navigation.
strip=lambda s:re.sub(r'^import\s+.*?;\s*','',s,flags=re.M|re.S)
client=read(root/'frontend/shared/client.js').replace('export ','')
route=strip(read(root/'frontend/shared/scripts/mail-routing-view.js')).replace('export ','')
app=strip(read(root/'frontend/shared/scripts/mail-app-setup.js'))
records=[dict(priority=0,host='example-com.mail.protection.outlook.com'),dict(priority=10,host='aspmx.l.google.com'),dict(priority=20,host='alt1.aspmx.l.google.com')]
fixture=dict(domain='example.com',emailExample='user@example.com',profileKey='CUSTOM_IMAP',detectedProvider='Mixed MX providers — verify mailbox host',mx=[f'{r["priority"]} {r["host"]}' for r in records],autodiscover=[],mailRouting=dict(mixed=True,nullMx=False,primaryPriority=0,records=records,providers=[dict(name='Microsoft 365 (Exchange Online)',profile='M365',records=records[:1]),dict(name='Google Workspace (Gmail for Business)',profile='GOOGLE',records=records[1:])]))
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None,args=['--no-sandbox'])
 page=b.new_page(viewport={'width':1440,'height':900},reduced_motion='reduce'); errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 page.set_content(f'<style>{styles}</style><main class="wrap tool-shell"><h1>Mail app setup &amp; MFA</h1>{body}<div style="height:900px"></div></main>{markup}<script>{script}</script>')
 # Use in-memory storage stubs because about:blank has an opaque origin.
 page.evaluate('''()=>{for(const name of ['sessionStorage','localStorage'])Object.defineProperty(window,name,{value:{getItem:()=>null,setItem:()=>{},removeItem:()=>{},length:0,key:()=>null}});window.requests=[];}''')
 page.evaluate('(fixture)=>{window.fetch=async url=>{requests.push(url);return {json:async()=>fixture}}}',fixture)
 page.evaluate('()=>{'+client+'\n'+route+'\n'+app+'\n}')
 page.locator('#setup-input').fill('example.com');page.locator('#setup-btn').click();page.get_by_text('Where do you normally read your email?',exact=True).wait_for()
 assert page.locator('[data-provider-choice="none"]').get_attribute('aria-pressed')=='true'
 assert 'your full email address' in page.locator('#setup-output').inner_text() or 'Ask the person' in page.locator('#setup-output').inner_text()
 page.locator('[data-provider-choice="0"]').click();assert 'Choose Microsoft 365 / Exchange' in page.locator('#setup-output').inner_text()
 page.locator('[data-provider-choice="1"]').click();assert 'choose Google' in page.locator('#setup-output').inner_text()
 page.locator('[data-provider-choice="none"]').click();assert 'Ask the person' in page.locator('#setup-output').inner_text()
 page.locator('details[data-admin-gate] summary').click();assert page.get_by_text('Preferred · 0',exact=True).is_visible();assert page.get_by_text('Lower preference · 10',exact=True).is_visible();assert page.get_by_text('20 alt1.aspmx.l.google.com',exact=True).is_visible();page.locator('details[data-admin-gate] summary').click()
 assert page.evaluate('requests.length')==1
 assert page.evaluate('requests[0].endsWith("input=example.com")')
 page.locator('[data-scroll-bottom]').click();page.wait_for_function('document.querySelector("[data-scroll-percent]").textContent==="100%"');assert page.locator('[data-scroll-bottom]').is_disabled()
 page.locator('[data-scroll-top]').click();page.wait_for_function('document.querySelector("[data-scroll-percent]").textContent==="0%"');assert page.locator('[data-scroll-top]').is_disabled()
 assert page.locator('[data-scroll-top]').bounding_box()['y']<page.locator('[data-scroll-bottom]').bounding_box()['y']
 page.evaluate('window.scrollTo(0,200)');page.wait_for_function('document.querySelector("[data-scroll-percent]").textContent!=="0%"')
 if os.environ.get('TOOLS_TEST_SCREENSHOT'):page.screenshot(path=os.environ['TOOLS_TEST_SCREENSHOT'])
 page.evaluate('document.documentElement.dataset.theme="dark"');page.set_viewport_size({'width':390,'height':844});assert page.locator('[data-scroll-top]').bounding_box()['width']>=44
 assert not errors,errors
 print('PASS explicit mixed-provider selection, unknown path, no extra requests, vertical scroll progress, reduced motion, mobile hit target')
 b.close()
