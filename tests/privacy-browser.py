from pathlib import Path
root=Path(__file__).resolve().parents[1]
import os
from playwright.sync_api import sync_playwright
# fixture uses exact page markup with Astro layout wrapper removed, loads real JS and shared client.
a=(root/'frontend/pages/sign-in-logs.astro').read_text(encoding='utf-8')
body=a.split('<ToolLayout slug="sign-in-logs">',1)[1].split('</ToolLayout>',1)[0]
fixture='<!doctype html><html><head><meta charset="utf-8"></head><body>'+body+'<script type="module" src="/frontend/shared/scripts/ip-intel.js"></script></body></html>'
url='https://privacy-test.example/sign-in-logs'
STATE='sagar_tools_ip_intel_v3'
KEY='sagar_tools_abuseipdb_key_v2'
with sync_playwright() as pw:
 browser=pw.chromium.launch(executable_path=os.environ.get('TOOLS_TEST_CHROMIUM') or None)
 ctx=browser.new_context()
 calls=[]
 response_mode=["ok"]
 ctx.add_cookies([{"name":"test_access_session","value":"synthetic","url":"https://privacy-test.example","secure":True,"httpOnly":True}])
 def api(route):
    req=route.request
    calls.append((req.method,req.url,req.post_data_json,req.headers))
    ip=req.post_data_json['ip']
    if response_mode[0]=='denied' or 'test_access_session=synthetic' not in req.all_headers().get('cookie',''):
        route.fulfill(status=403,content_type='text/html',body='Access denied'); return
    if response_mode[0]=='html':
        route.fulfill(status=200,content_type='text/html',body='Login required'); return
    route.fulfill(json={'ip':ip,'verdict':'Mock result','verdictLevel':'info','geo':{},'network':{},'abuse':{},'flags':{}})
 def static(route):
    path=route.request.url.split('https://privacy-test.example',1)[-1]
    if path=='/sign-in-logs':
        route.fulfill(content_type='text/html',body=fixture)
    elif path in ('/frontend/shared/scripts/ip-intel.js','/frontend/shared/client.js','/frontend/shared/scripts/ip-registry-browser.js','/frontend/shared/scripts/ip-registry-record.js'):
        route.fulfill(content_type='text/javascript',body=(root/path.lstrip('/')).read_text(encoding='utf-8'))
    else:
        route.abort()
 ctx.route('https://privacy-test.example/**',static)
 ctx.route('**/tools/api/ip-intel',api)
 page=ctx.new_page()
 errors=[]
 page.on('pageerror',lambda e:errors.append(str(e)))
 page.goto(url)
 page.evaluate("localStorage.setItem('sagar_tools_ip_intel_v2','old');localStorage.setItem('sagar_tools_abuseipdb_key','oldkey')")
 page.reload()
 page.wait_for_function("localStorage.getItem('sagar_tools_ip_intel_v2')===null && localStorage.getItem('sagar_tools_abuseipdb_key')===null")
 def run(ip='192.0.2.10'):
    page.locator('#ip-unified-input').fill(ip)
    page.locator('#ip-run-btn').click()
    page.get_by_text('Mock result',exact=True).first.wait_for()
 run()
 assert page.evaluate(f'localStorage.getItem("{STATE}")') is None
 assert calls[-1][0]=='POST' and '?' not in calls[-1][1] and calls[-1][2]=={'ip':'192.0.2.10'}
 print('PASS default memory-only, POST request and same-origin Access cookie')
 response_mode[0]='denied'
 page.locator('#ip-unified-input').fill('8.8.8.8');page.locator('#ip-run-btn').click()
 page.get_by_text('Access denied or session expired.',exact=False).wait_for()
 assert 'Still fetching' not in page.locator('#ip-intel-output').inner_text()
 response_mode[0]='html';page.get_by_role('button',name='Retry lookup').click()
 page.get_by_text('Unexpected response.',exact=False).wait_for()
 response_mode[0]='ok';page.get_by_role('button',name='Retry lookup').click()
 page.get_by_text('Mock result',exact=True).first.wait_for()
 print('PASS denied and non-JSON responses settle, explicit retry succeeds')
 page.locator('#ip-allow-proxycheck').check()
 run('192.0.2.11')
 assert calls[-1][2]=={'ip':'192.0.2.11','allowProxycheck':True}
 page.locator('#ip-allow-proxycheck').uncheck()
 print('PASS optional secondary provider consent')
 page.locator('#ip-remember-analysis').check()
 page.wait_for_function(f'localStorage.getItem("{STATE}")!==null')
 expiry=page.evaluate(f'JSON.parse(localStorage.getItem("{STATE}")).expiresAt')
 n=len(calls)
 page.reload()
 page.locator('#ip-restore-panel').wait_for()
 assert not page.locator('#ip-intel-output').inner_text()
 assert len(calls)==n
 page.locator('#ip-restore-btn').click()
 page.get_by_text('Mock result',exact=True).first.wait_for()
 assert len(calls)==n
 assert page.evaluate(f'JSON.parse(localStorage.getItem("{STATE}")).expiresAt')==expiry
 print('PASS explicit restore, no lookup, fixed expiry')
 page.locator('#ip-byok-box summary').click()
 page.locator('#ip-abuse-key-input').fill('test-key-123')
 page.locator('#ip-abuse-key-save').click()
 assert page.evaluate(f'localStorage.getItem("{KEY}")') is None
 run('192.0.2.11')
 assert calls[-1][3]['x-abuseipdb-key']=='test-key-123'
 page.locator('#ip-remember-key').check()
 assert page.evaluate(f'localStorage.getItem("{KEY}")')=='test-key-123'
 print('PASS key memory and explicit opt-in')
 # cross-tab clear
 p2=ctx.new_page(); p2.goto(url)
 p2.locator('#ip-restore-panel').wait_for()
 p2.locator('#ip-clear-saved').click()
 page.wait_for_function("!document.getElementById('ip-remember-analysis').checked && !document.getElementById('ip-remember-key').checked")
 assert page.evaluate(f'localStorage.getItem("{STATE}")') is None
 assert page.evaluate(f'localStorage.getItem("{KEY}")') is None
 print('PASS cross-tab clear disables saving')
 # expiry
 page.locator('#ip-remember-analysis').check()
 page.wait_for_function(f'localStorage.getItem("{STATE}")!==null')
 page.evaluate(f'let s=JSON.parse(localStorage.getItem("{STATE}"));s.expiresAt=Date.now()-1;localStorage.setItem("{STATE}",JSON.stringify(s))')
 page.reload()
 page.wait_for_function(f'localStorage.getItem("{STATE}")===null')
 assert page.locator('#ip-restore-panel').is_hidden()
 print('PASS expired state rejected')
 # structured logs
 page.locator('#ip-unified-input').fill('IP,Username,Time,Status\n192.0.2.12,example@example.test,2026-12-24T12:00:00Z,success\n192.0.2.12,example@example.test,2026-12-24T12:01:00Z,failed')
 page.locator('#ip-run-btn').click()
 page.locator('#map-apply-btn').click()
 page.get_by_text('Mock result',exact=True).first.wait_for()
 assert 'example@example.test' in page.locator('#ip-intel-output').inner_text()
 assert calls[-1][2]=={'ip':'192.0.2.12'}
 assert page.evaluate(f'localStorage.getItem("{STATE}")') is None
 page.locator('#ip-clear-saved').click()
 assert not page.locator('#ip-intel-output').inner_text()
 assert not errors,errors
 print('PASS structured log mapping and clear; no JS errors')
 browser.close()
