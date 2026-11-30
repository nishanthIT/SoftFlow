"""Explicit HTTP fixtures for UI checks; never submit or execute samples.

Run with the backend Python environment against VERIFY_BASE_URL (localhost:3107).
"""
import json
import os
import shutil
import sys
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(root/'backend'), str(root/'backend/tests')]
from test_vt_behavior import ATTRS, SHA, file_report, report
from app.vt_behavior import fetch
from app.explainability import explain

base = os.environ.get('VERIFY_BASE_URL', 'http://127.0.0.1:3107')
with httpx.Client(base_url='https://www.virustotal.com/api/v3', transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={'data': ATTRS if r.url.path.endswith('behaviour_summary') else [report()]}))) as client:
    behavior = fetch(client, SHA, {}, file_report()['data']['attributes'])
sample = {'id': 'fixture', 'filename': 'fixture.msi', 'sha256': SHA, 'sha1': 'b'*40, 'md5': 'c'*32,
          'size': 1024, 'created_at': '2026-11-30T00:00:00Z'}
rows = [
    {'name': 'virustotal', 'status': 'COMPLETED', 'data': {
        'stats': {'malicious': 1, 'undetected': 30}, 'behavioral': behavior,
        'engines': {'FixtureAV': {'category': 'malicious', 'result': 'Fixture.Detection'}}}},
    {'name': 'verdict', 'status': 'COMPLETED', 'data': {'security': 'PARTIAL', 'confidence': 'LOW', 'explanation': 'Review conflicting sandbox findings.'}},
]
payload = {'id': 'fixture', 'sample': sample, 'engines': rows, 'status': 'COMPLETED',
           'progress': 100, 'final_status': 'COMPLETED_WITH_GAPS', 'created_at': sample['created_at'],
           'expires_at': '2026-12-07T00:00:00Z', 'detection_explanation': explain(rows)}

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=shutil.which('chromium'), headless=True, args=['--no-sandbox'])
    context = browser.new_context(storage_state=os.environ['VERIFY_STORAGE_STATE'])
    page = context.new_page()
    page.set_viewport_size({'width': 1440, 'height': 1080})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    def fixture(route):
        path = urlsplit(route.request.url).path
        if path.startswith('/api/auth/'):
            route.continue_(); return
        if path == '/api/settings': value = {'providers': [], 'max_upload_mb': 32, 'external_uploads_enabled': False}
        elif path == '/api/samples': value = []
        elif path.endswith('/events'):
            route.fulfill(status=200, content_type='text/event-stream', body='data: '+json.dumps(payload)+'\n\n'); return
        elif path in ('/api/analysis/fixture', '/api/analysis/fixture/report'): value = payload
        else: route.fulfill(status=404, json={'detail': 'Undefined fixture'}); return
        route.fulfill(status=200, json=value)
    page.route('**/api/**', fixture)
    page.goto(base+'/security-scan')
    page.get_by_role('link', name='Start New Analysis', exact=True).wait_for()
    assert page.get_by_role('link', name='Start New Analysis', exact=True).count() == 1
    assert page.locator('.hero-panel a[href="/upload"]').count() == 0
    assert 'Security Scan' in page.title()
    page.get_by_role('link', name='Start New Analysis', exact=True).click()
    chooser = page.get_by_label('Choose file', exact=True)
    assert chooser.get_attribute('accept') == '.exe,.msi,.bat'
    for name, data in [('fixture.EXE', b'MZ'+b'0'*100), ('fixture.MSI', b'0'*512), ('fixture.BAT', b'echo hello')]:
        chooser.set_input_files({'name': name, 'mimeType': 'application/octet-stream', 'buffer': data})
        assert page.get_by_role('button', name='Start analysis', exact=True).is_enabled()
    chooser.set_input_files({'name': 'bad.txt', 'mimeType': 'text/plain', 'buffer': b'bad'})
    page.get_by_role('alert').filter(has_text='Select a Windows .exe, .msi or .bat file.').wait_for()
    assert page.get_by_role('button', name='Start analysis', exact=True).is_disabled()
    for path in ('/analysis/fixture', '/analysis/fixture/report'):
        page.goto(base+path)
        page.get_by_role('heading', name='How AI Detection Works', exact=True).wait_for()
        for details in page.locator('details').all(): details.evaluate('(e)=>e.open=true')
        text = page.locator('body').inner_text()
        for expected in ('Windows Installer package', 'VirusTotal behavioral summary', 'FixtureAV', 'T1059', 'cmd.exe /c echo fixture',
                         'Registry activity', '192.0.2.1', 'No generative AI model is called', 'not calibrated probabilities'):
            assert expected in text, expected
        assert 'SentinelScan' not in text and 'Security Scan VM' not in text
        page.set_viewport_size({'width': 390, 'height': 844})
        assert page.locator('body').evaluate('(e)=>e.scrollWidth<=innerWidth'), path
        page.set_viewport_size({'width': 1440, 'height': 1080})
    page.screenshot(path='/tmp/security-scan-behavior.png', full_page=True)
    for status in ('PENDING', 'RATE_LIMITED', 'ACCESS_DENIED', 'ANALYSIS_UNAVAILABLE'):
        behavior['status'] = status
        behavior['access'] = [{'endpoint': 'behaviour_summary', 'status': status, 'message': 'Fixture endpoint limitation.', 'retry_after_seconds': 60 if status=='RATE_LIMITED' else None}]
        page.goto(base+'/analysis/fixture')
        page.get_by_role('heading', name='How AI Detection Works', exact=True).wait_for()
        for details in page.locator('details').all(): details.evaluate('(e)=>e.open=true')
        text = page.locator('body').inner_text()
        assert status.replace('_', ' ').capitalize() in text and 'FixtureAV' in text
    assert not errors, errors
    browser.close()
print('Browser checks passed: three upload formats, single action, behavior categories/statuses, source attribution, reports, AI explanation, desktop/mobile widths, no JS errors.')
