"""Layout tests use explicitly empty API fixtures; never fabricated analysis results.
Run against the compiled frontend at http://127.0.0.1:3000.
"""
import json,os
from urllib.parse import urlsplit
base=os.environ.get('VERIFY_BASE_URL','http://127.0.0.1:3107')
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
    context=browser.new_context(storage_state=os.environ['VERIFY_STORAGE_STATE'],viewport={'width':1440,'height':1080},device_scale_factor=1)
    page=context.new_page()
    errors=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    def api_fixture(route):
        path=urlsplit(route.request.url).path
        if path.startswith('/api/auth/'):
            route.continue_();return
        if path.startswith('/api/samples'): data=[]
        elif path=='/api/settings':data={'providers':[{'name':'VirusTotal','configured':False},{'name':'Hybrid Analysis','configured':False},{'name':'CAPE / Cuckoo','configured':False}], 'external_uploads_enabled':False,'max_upload_mb':32}
        else:route.fulfill(status=404,json={'detail':'Unavailable in layout test'});return
        route.fulfill(status=200,content_type='application/json',body=json.dumps(data))
    page.route('**/api/**',api_fixture)
    page.goto(base+'/security-scan')
    page.get_by_role('heading',name='Security overview.').wait_for()
    page.get_by_text('Your first investigation starts here').wait_for()
    assert page.locator('body').evaluate('(e)=>e.scrollWidth <= innerWidth')
    page.screenshot(path='/tmp/security-scan-desktop.png',full_page=True)
    page.get_by_role('link',name='Start New Analysis').click()
    page.get_by_role('heading',name='Drop your file here').wait_for()
    page.locator('input[type=file]').set_input_files({'name':'bad.txt','mimeType':'text/plain','buffer':b'not executable'})
    page.get_by_role('alert').filter(has_text='Select a Windows .exe, .msi or .bat file.').wait_for()
    assert page.get_by_role('button',name='Start analysis').is_disabled()
    page.set_viewport_size({'width':390,'height':844})
    page.goto(base+'/security-scan')
    page.get_by_role('heading',name='Security overview.').wait_for()
    assert page.locator('body').evaluate('(e)=>e.scrollWidth <= innerWidth')
    page.screenshot(path='/tmp/security-scan-mobile.png',full_page=True)
    assert not errors,errors
    browser.close()
    print('Browser smoke passed: dashboard, upload validation, responsive widths, no browser errors')
