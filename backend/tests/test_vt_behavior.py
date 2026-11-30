"""Provider contract fixtures; no sample or credential leaves the test process."""
import json
import shutil
import subprocess
import httpx
import pytest
from app import providers, vt_behavior
from app.config import settings
from app.public_results import document
from app.reporting import build_report
from app.pdf_report import render
from test_providers import use_transport
from test_detection_threshold import evidence
from app.policy import verdict

SHA = 'a'*64
ATTRS = {
    'processes_tree': [{'name': 'fixture.exe', 'children': [{'name': 'cmd.exe'}]}],
    'command_executions': ['cmd.exe /c echo fixture'],
    'files_written': ['C:\\fixture.txt'], 'files_deleted': ['C:\\old.txt'],
    'registry_keys_set': [{'key': 'HKCU\\Software\\Fixture', 'value': '1'}],
    'dns_lookups': [{'hostname': 'example.invalid', 'resolved_ips': ['192.0.2.1']}],
    'ip_traffic': [{'destination_ip': '192.0.2.1', 'destination_port': 443}],
    'http_conversations': [{'url': 'https://example.invalid/test'}],
    'mitre_attack_techniques': [{'id': 'T1059', 'signature_description': 'Fixture command execution', 'severity': 'LOW'}],
    'sigma_analysis_results': [{'rule_title': 'Fixture signature', 'rule_level': 'medium'}],
    'verdict_confidence': 0,
}

def file_report():
    return {'data': {'attributes': {'sha256': SHA, 'last_analysis_stats': {'malicious': 1, 'undetected': 30},
            'last_analysis_results': {'FixtureAV': {'category': 'malicious', 'result': 'Fixture.Detection'}},
            'sandbox_verdicts': {'FixtureBox': {'category': 'suspicious', 'confidence': 75}}}}}

def report(attributes=ATTRS):
    return {'id': SHA+'_FixtureBox', 'attributes': {'sandbox_name': 'FixtureBox', **attributes}}

def configure(monkeypatch, handler):
    monkeypatch.setattr(settings, 'virustotal_api_key', 'secret-fixture-key')
    use_transport(monkeypatch, handler)

def test_summary_sandbox_pagination_provenance_projection_and_pdf(monkeypatch, tmp_path):
    calls = []
    def handler(request):
        assert request.method == 'GET' and request.headers['x-apikey'] == 'secret-fixture-key'
        calls.append(request)
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(200, json={'data': ATTRS})
        if request.url.path.endswith('/behaviours'):
            if request.url.params.get('cursor') == 'page2': return httpx.Response(200, json={'data': [report({'files_dropped': [{'path': 'second-page.dll'}]})]})
            return httpx.Response(200, json={'data': [report()], 'links': {'next': f'https://www.virustotal.com/api/v3/files/{SHA}/behaviours?cursor=page2'}})
        return httpx.Response(200, json=file_report())
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)
    assert len(calls) == 4 and result['behavioral']['report_count'] == 2
    assert result['behavioral']['status'] == 'COMPLETED'
    for category in ('processes', 'commands', 'files', 'registry', 'network', 'contacts', 'mitre', 'verdicts', 'suspicious'):
        assert result['behavioral']['categories'][category]['entries']
    assert result['behavioral']['has_review_findings']
    assert 'second-page.dll' in json.dumps(result)
    assert any(e['source']=='FixtureBox' for e in result['behavioral']['categories']['commands']['entries'])
    rows = [{'name': 'virustotal', 'status': 'COMPLETED', 'data': result}]
    exported = build_report({'id': 'fixture', 'status': 'COMPLETED'}, {'filename': 'fixture.bat'}, rows)
    assert document(exported) == exported and 'secret-fixture-key' not in json.dumps(exported)
    assert exported['engines'][0]['data']['behavioral'] == result['behavioral']
    pdf = tmp_path/'report.pdf'; pdf.write_bytes(render(exported))
    assert pdf.read_bytes().startswith(b'%PDF-')
    if shutil.which('pdftotext'):
        text = subprocess.check_output(['pdftotext', str(pdf), '-'], text=True)
        for expected in ('Security Scan', 'FixtureAV', 'Fixture.Detection', 'VirusTotal behavioral summary', 'T1059', 'second-page.dll', 'How AI Detection Works'):
            assert expected in text

@pytest.mark.parametrize('code,status', [(202,'PENDING'), (204,'UNAVAILABLE'), (401,'INVALID_API_KEY'), (403,'ACCESS_DENIED'), (404,'ANALYSIS_UNAVAILABLE'), (429,'RATE_LIMITED'), (503,'API_UNAVAILABLE')])
def test_optional_error_preserves_vendor_results_and_visible_status(monkeypatch, code, status):
    calls = []
    def handler(request):
        calls.append(request)
        if request.url.path.endswith(SHA): return httpx.Response(200, json=file_report())
        return httpx.Response(code, headers={'Retry-After': '90'}, json={'error': {'message': 'private upstream error'}})
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)
    assert result['stats']['malicious'] == 1
    assert all(s['status'] == status for s in result['behavioral']['access'])
    public = document({'engines': [{'name': 'virustotal', 'status': 'COMPLETED', 'data': result}]})
    assert status in json.dumps(public) and 'private upstream error' not in json.dumps(public)
    if code == 429:
        assert len(calls) == 2
        assert result['behavioral']['access'][1]['retry_after_seconds'] == 90

@pytest.mark.parametrize('failure', ['timeout', 'bad_json', 'bad_shape'])
def test_optional_transport_and_malformed_responses(monkeypatch, failure):
    def handler(request):
        if request.url.path.endswith(SHA): return httpx.Response(200, json=file_report())
        if failure == 'timeout': raise httpx.ReadTimeout('private transport detail', request=request)
        return httpx.Response(200, text='not json') if failure == 'bad_json' else httpx.Response(200, json={'data': 42})
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)
    assert result['engines']['FixtureAV']['result'] == 'Fixture.Detection'
    assert all(s['status'] == ('TIMEOUT' if failure == 'timeout' else 'INVALID_RESPONSE') for s in result['behavioral']['access'])

def test_summary_denied_but_individual_report_available(monkeypatch):
    def handler(request):
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(403)
        if request.url.path.endswith('/behaviours'): return httpx.Response(200, json={'data': [report()]})
        return httpx.Response(200, json=file_report())
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)['behavioral']
    assert result['status'] == 'PARTIAL' and result['categories']['commands']['entries']

def test_live_null_summary_shape_is_unavailable_not_invalid(monkeypatch):
    def handler(request):
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(200, json={'data': None})
        if request.url.path.endswith('/behaviours'): return httpx.Response(200, json={'data': []})
        return httpx.Response(200, json=file_report())
    configure(monkeypatch, handler)
    result=providers.virustotal(b'', SHA, False)
    assert all(s['status']=='UNAVAILABLE' for s in result['behavioral']['access'])
    assert result['stats']['malicious']==1
    assert result['raw_responses']['behaviour_summary']=={'data':None}

def test_metadata_only_summary_does_not_hide_unavailable_individual_reports(monkeypatch):
    def handler(request):
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(200, json={'data': {'analysis_date': 123}})
        if request.url.path.endswith('/behaviours'): return httpx.Response(403)
        return httpx.Response(200, json={'data': {'attributes': {'last_analysis_stats': {'undetected': 30}}}})
    configure(monkeypatch, handler)
    result=providers.virustotal(b'', SHA, False)
    assert result['behavioral']['status']=='ACCESS_DENIED'
    assert result['stats']['undetected']==30

@pytest.mark.parametrize('next_link', ['https://evil.invalid/steal?cursor=token', f'https://www.virustotal.com/api/v3/files/{"b"*64}/behaviours?cursor=token'])
def test_pagination_cannot_send_credentials_off_origin_or_change_hash(monkeypatch, next_link):
    calls = []
    def handler(request):
        calls.append(request)
        assert request.url.host == 'www.virustotal.com'
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(200, json={'data': {}})
        if request.url.path.endswith('/behaviours'): return httpx.Response(200, json={'data': [report()], 'links': {'next': next_link}})
        return httpx.Response(200, json=file_report())
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)['behavioral']
    assert len(calls) == 3 and result['status'] == 'PARTIAL'
    assert result['access'][1]['status'] == 'INVALID_RESPONSE'

def test_pagination_limit_preserves_partial_results(monkeypatch):
    def handler(request):
        if request.url.path.endswith('/behaviour_summary'): return httpx.Response(200, json={'data': ATTRS})
        if request.url.path.endswith('/behaviours'):
            cursor=int(request.url.params.get('cursor', '0'))+1
            return httpx.Response(200, json={'data': [report()], 'links': {'next': f'https://www.virustotal.com/api/v3/files/{SHA}/behaviours?cursor={cursor}'}})
        return httpx.Response(200, json=file_report())
    configure(monkeypatch, handler)
    result = providers.virustotal(b'', SHA, False)['behavioral']
    assert result['report_count'] == vt_behavior.MAX_PAGES and result['status'] == 'PARTIAL'

def test_behavior_review_does_not_inflate_antivirus_counts(monkeypatch):
    monkeypatch.setattr(settings, 'approval_require_reputation', False)
    result = evidence(0)
    result['virustotal']['data']['behavioral'] = {'has_review_findings': True}
    decision = verdict(result)
    assert decision['security'] == 'PARTIAL' and decision['detection_count'] == 0
    assert any('VirusTotal sandbox' in reason for reason in decision['review_reasons'])
