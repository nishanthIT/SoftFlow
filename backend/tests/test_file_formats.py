"""Harmless structural fixtures. Samples are never installed or executed."""
import hashlib
import json
import struct
from pathlib import Path
import httpx
import pytest
from app import main, sample_io, static, tasks, providers, storage, uploads
from app.config import settings
from test_api import client, pe
from test_uploads import environment, write
from test_providers import use_transport

def msi():
    header = bytearray(512)
    header[:8] = bytes.fromhex('d0cf11e0a1b11ae1')
    struct.pack_into('<HHHH', header, 26, 3, 0xfffe, 9, 6)
    struct.pack_into('<I', header, 48, 0)
    root = bytearray(512)
    name = 'Root Entry\0'.encode('utf-16le'); root[:len(name)] = name
    struct.pack_into('<H', root, 64, len(name)); root[66] = 5
    root[80:96] = bytes.fromhex('84100c0000000000c000000000000046')
    return bytes(header+root)

def executable():
    # Minimal PE32 structure for static-parser testing, never run.
    data = bytearray(1024); data[:2] = b'MZ'; struct.pack_into('<I', data, 60, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 132, 0x14c, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into('<H', data, 152, 0x10b)
    struct.pack_into('<III', data, 168, 0x1000, 0x1000, 0x2000)
    struct.pack_into('<III', data, 180, 0x400000, 0x1000, 0x200)
    struct.pack_into('<II', data, 208, 0x2000, 0x200)
    struct.pack_into('<I', data, 244, 16)
    data[376:384] = b'.text\0\0\0'
    struct.pack_into('<IIII', data, 384, 1, 0x1000, 512, 512)
    struct.pack_into('<I', data, 412, 0x60000020); data[512] = 0xc3
    return bytes(data)

SAMPLES = [('fixture.exe', executable()), ('fixture.msi', msi()), ('fixture.bat', b'@echo off\r\necho harmless fixture\r\n')]

@pytest.mark.parametrize('filename,payload', SAMPLES)
def test_formats_validate_multipart_upload_and_hashes(client, filename, payload):
    result = client.post('/api/samples', files={'file': (filename.upper(), payload)})
    assert result.status_code == 201, result.text
    data = result.json()
    assert data['sha256'] == hashlib.sha256(payload).hexdigest()
    assert client.get('/api/analysis/'+data['analysis_id']).json()['sample']['filename'] == filename.upper()
    assert sample_io.validate(payload, filename)['validated']

@pytest.mark.parametrize('filename,payload', SAMPLES)
def test_formats_resumable_upload_and_integrity(environment, filename, payload):
    identifier = uploads.create(environment, filename, len(payload), False)['id']
    write(environment, identifier, 0, payload)
    result = uploads.complete(environment, identifier)
    assert result['sha256'] == hashlib.sha256(payload).hexdigest()
    assert storage.get('samples/'+result['sha256']) == payload

@pytest.mark.parametrize('filename,payload', [('wrong.msi', pe()), ('wrong.bat', msi()), ('wrong.exe', b'echo hello'), ('empty.bat', b'  \r\n'), ('binary.bat', b'echo hello\x00payload'), ('wrong.txt', pe()), ('ole.msi', msi()[:592]+b'\0'*16+msi()[608:])])
def test_malformed_and_mismatched_formats_are_rejected(client, filename, payload):
    assert client.post('/api/samples', files={'file': (filename, payload)}).status_code == 422

@pytest.mark.parametrize('encoding', ['utf-8-sig', 'utf-16', 'utf-16be', 'cp1252'])
def test_batch_text_encodings(encoding):
    payload = '@echo off\r\necho café'.encode(encoding)
    if encoding == 'utf-16be': payload = b'\xfe\xff'+payload
    assert sample_io.validate(payload, 'script.bat')['validated']
    assert static.analyze(payload, 'script.bat')['extension'] == '.bat'

@pytest.mark.parametrize('filename,payload', SAMPLES[1:])
def test_non_pe_static_analysis_does_not_claim_pe_or_runtime_evidence(filename, payload):
    result = static.analyze(payload, filename)
    assert result['validated'] and result['limitations']
    assert 'sections' not in result and 'processes' not in result

@pytest.mark.parametrize('filename,payload', SAMPLES)
def test_full_pipeline_reports_all_formats_without_host_execution(client, monkeypatch, filename, payload):
    root = Path(__file__).resolve().parents[2]
    monkeypatch.setattr(settings, 'ai_signatures_path', str(root/'ai-signatures/providers.json'))
    monkeypatch.setattr(settings, 'yara_path', str(root/'yara/rules'))
    for key in ('virustotal_api_key', 'hybrid_analysis_api_key', 'cuckoo_api_url'):
        monkeypatch.setattr(settings, key, '')
    class Lock:
        def acquire(self, **kwargs): return True
        def release(self): pass
    class Redis:
        def lock(self, *args, **kwargs): return Lock()
    monkeypatch.setattr(tasks.Redis, 'from_url', lambda *args: Redis())
    identifier = client.post('/api/samples', files={'file': (filename, payload)}).json()['analysis_id']
    tasks.run.run(identifier)
    report = client.get('/api/analysis/'+identifier+'/report').json()
    assert report['status'] == 'COMPLETED' and report['verdict']['security'] == 'PARTIAL'
    assert report['sample']['filename'] == filename and report['product'] == 'Security Scan'
    assert report['detection_explanation']['assessment']['status'] == 'PARTIAL'
    assert next(row for row in report['engines'] if row['name']=='static')['status']=='COMPLETED'
    assert client.get('/api/analysis/'+identifier+'/report.pdf').content.startswith(b'%PDF-')

@pytest.mark.parametrize('suffix', ['exe', 'msi', 'bat'])
@pytest.mark.parametrize('provider', ['virustotal', 'hybrid'])
def test_external_submission_preserves_format_and_redacts_original_filename(monkeypatch, suffix, provider):
    monkeypatch.setattr(settings, 'external_uploads_enabled', True)
    monkeypatch.setattr(settings, 'virustotal_api_key', 'fixture')
    monkeypatch.setattr(settings, 'hybrid_analysis_api_key', 'fixture')
    submitted = []
    looked_up = False
    sha = 'a'*64
    def handler(request):
        nonlocal looked_up
        if request.method == 'POST':
            body = request.read(); submitted.append(body)
            assert ('filename="sample.'+suffix+'"').encode() in body
            assert b'confidential' not in body
            return httpx.Response(200, json={'data': {'id': 'analysis'}, 'job_id': 'analysis'})
        if request.url.path.endswith('/files/'+sha):
            if not looked_up: looked_up = True; return httpx.Response(404)
            return httpx.Response(200, json={'data': {'attributes': {'sha256': sha, 'last_analysis_stats': {'undetected': 1}}}})
        if request.url.path.endswith('/analyses/analysis'): return httpx.Response(200, json={'data': {'attributes': {'status': 'completed'}}})
        if request.url.path.endswith('/search/hash'): return httpx.Response(200, json=[])
        if '/report/' in request.url.path: return httpx.Response(200, json={'state': 'SUCCESS', 'sha256': sha})
        return httpx.Response(404)
    use_transport(monkeypatch, handler)
    getattr(providers, provider)(b'harmless test fixture', sha, True, filename='confidential.'+suffix)
    assert len(submitted) == 1

@pytest.mark.parametrize('suffix,command', [('msi', 'msiexec.exe'), ('bat', 'cmd.exe')])
@pytest.mark.parametrize('kind', ['cuckoo', 'cape', 'cuckoo3'])
def test_non_pe_launch_configuration_is_sent_only_to_sandbox_api(monkeypatch, suffix, command, kind):
    monkeypatch.setattr(settings, 'sandbox_kind', kind)
    monkeypatch.setattr(settings, 'cuckoo_api_url', 'http://sandbox.invalid')
    monkeypatch.setattr(settings, 'cuckoo_api_token', 'fixture')
    monkeypatch.setattr(settings, 'sandbox_isolation_confirmed', True)
    requests=[]
    def handler(request):
        requests.append(request)
        if request.method=='GET': return httpx.Response(200, json={settings.sandbox_platform:[settings.sandbox_os_version]})
        body=request.read()
        assert ('filename="sample.'+suffix+'"').encode() in body
        if kind=='cuckoo3':
            assert command.encode() in body and b'%PAYLOAD%' in body and b'"orig_filename": true' in body
        else:
            assert b'name="package"' in body and ('\r\n'+suffix+'\r\n').encode() in body
        return httpx.Response(200, json={'analysis_id':'20261130-ABC123','task_id':1,'data':{'task_ids':[1]}})
    use_transport(monkeypatch, handler)
    provider=providers.Cuckoo3Provider() if kind=='cuckoo3' else providers.CuckooCapeProvider()
    provider.filename='sample.'+suffix
    try:provider.submit(b'fixture only')
    finally:provider.client.close()
    assert sum(r.method=='POST' for r in requests)==1
