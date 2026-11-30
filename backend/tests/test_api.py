"""In-memory DB and object-store test doubles only; never production providers."""
import hashlib
import json
import struct
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app import main,tasks,storage
from app.config import settings
from app.models import Base, ENGINES

@pytest.fixture
def client(monkeypatch):
    db=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
    Base.metadata.create_all(db)
    session=sessionmaker(db,expire_on_commit=False)
    monkeypatch.setattr(main,'Session',session);monkeypatch.setattr(tasks,'Session',session)
    from app import ssl_checks
    monkeypatch.setattr(ssl_checks,'Session',session)
    monkeypatch.setattr(settings,'mock_analysis',False)
    objects={}
    monkeypatch.setattr(storage,'put',lambda key,data,*args:objects.__setitem__(key,data))
    monkeypatch.setattr(storage,'get',lambda key:objects[key])
    from pathlib import Path
    from contextlib import contextmanager
    import tempfile
    monkeypatch.setattr(storage,'put_file',lambda key,path,*args:storage.put(key,Path(path).read_bytes(),*args))
    @contextmanager
    def materialize(key):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'sample';path.write_bytes(objects[key]);yield path
    monkeypatch.setattr(storage,'materialize',materialize)
    from conftest import sign_in_test_client
    with TestClient(main.app) as c:
        sign_in_test_client(c)
        yield c

def pe():
    data=bytearray(512);data[:2]=b'MZ';struct.pack_into('<I',data,60,128);data[128:132]=b'PE\0\0';struct.pack_into('<H',data,150,2)
    struct.pack_into('<H',data,132,0x8664)
    return bytes(data)

def test_upload_rejects_non_executable(client):
    assert client.post('/api/samples',files={'file':('bad.exe',b'not PE')}).status_code==422
    assert client.post('/api/samples',files={'file':('bad.txt',pe())}).status_code==422

def test_upload_hash_duplicate_and_job(client):
    data=pe()
    first=client.post('/api/samples',files={'file':('../../good.exe',data)},data={'external_consent':'false'})
    assert first.status_code==201
    r=first.json();assert r['sha256']==hashlib.sha256(data).hexdigest()
    second=client.post('/api/samples',files={'file':('again.exe',data)}).json()
    assert second['duplicate'] and second['sample_id']==r['sample_id']
    assert second['analysis_id']!=r['analysis_id']
    job=client.get('/api/analysis/'+r['analysis_id']).json()
    assert job['status']=='QUEUED' and job['progress']==0 and len(job['engines'])==len(ENGINES)-3
    assert job['sample']['filename']=='good.exe'
    assert job['consent'] is False
    renamed=client.get('/api/analysis/'+second['analysis_id']).json()
    assert renamed['sample']['filename']=='again.exe'
    assert client.get('/api/analysis/'+r['analysis_id']+'/report').status_code==409

def test_cross_origin_mutation_rejected(client):
    assert client.post('/api/samples',headers={'Origin':'https://evil.example'},files={'file':('test.exe',pe())}).status_code==403

def test_settings_never_expose_secrets(client,monkeypatch):
    monkeypatch.setattr(settings,'virustotal_api_key','secret-needle')
    monkeypatch.setattr(main,'check_provider',lambda name:{'name':name,'status':'NETWORK_UNAVAILABLE','message':'operator-only'})
    response=client.get('/api/settings')
    assert 'secret-needle' not in response.text

def test_stage_failure_does_not_prevent_next(client):
    id=client.post('/api/samples',files={'file':('test.exe',pe())}).json()['analysis_id']
    tasks.execute(id,'virustotal',lambda:(_ for _ in ()).throw(RuntimeError('secret error')))
    tasks.execute(id,'ai',lambda:{'status':'INCONCLUSIVE'})
    stages=tasks.snapshot(id)
    assert stages['virustotal']['status']=='FAILED'
    assert 'secret' not in stages['virustotal']['reason']
    assert stages['ai']['status']=='COMPLETED'

def test_real_pipeline_without_external_providers(client,monkeypatch):
    from pathlib import Path
    root=Path(__file__).resolve().parents[2]
    monkeypatch.setattr(settings,'ai_signatures_path',str(root/'ai-signatures/providers.json'))
    monkeypatch.setattr(settings,'yara_path',str(root/'yara/rules'))
    for name in ['virustotal_api_key','hybrid_analysis_api_key','cuckoo_api_url']:
        monkeypatch.setattr(settings,name,'')
    class Lease:
        def acquire(self,**kw):return True
        def release(self):pass
    class LocalLockStore:
        def lock(self,*args,**kwargs):return Lease()
    monkeypatch.setattr(tasks.Redis,'from_url',lambda *args,**kwargs:LocalLockStore())
    id=client.post('/api/samples',files={'file':('header-only.exe',pe())}).json()['analysis_id']
    tasks.run.run(id)
    job=client.get('/api/analysis/'+id).json()
    assert job['status']=='COMPLETED' and job['progress']==100
    stages={s['name']:s for s in job['engines']}
    assert 'virustotal' not in stages
    assert 'network' not in stages
    assert stages['verdict']['data']['security']=='PARTIAL'
    assert stages['report']['status']=='COMPLETED'
    assert job['final_status']=='COMPLETED_WITH_GAPS'
    exported=client.get('/api/analysis/'+id+'/report').json()
    stored=json.loads(storage.get('reports/'+id+'.json'))
    assert exported==stored
    assert exported['schema_version']=='2.0'
    assert exported['sample']['filename']=='header-only.exe'
    assert exported['sample']['size']==len(pe())
    assert exported['steps'][-1]['status']=='COMPLETED'
    assert all(s['status'] not in ['RUNNING','QUEUED'] for s in exported['steps'])
    assert exported['summary']['errors_or_gaps']>0 and not exported.get('errors')
    assert not any(g['engine'] in ['verdict','report'] for g in exported['verdict']['coverage_gaps'])
    assert 'vulnerability_assessment' not in exported
    assert 'dns' not in stages
    assert storage.get('reports/'+id+'.pdf').startswith(b'%PDF-')
    pdf=client.get('/api/analysis/'+id+'/report.pdf')
    assert pdf.status_code==200 and pdf.content.startswith(b'%PDF-')
    assert pdf.headers['content-type']=='application/pdf'
    monkeypatch.setattr(storage,'get',lambda _:(_ for _ in ()).throw(OSError('offline')))
    assert client.get('/api/analysis/'+id+'/report').status_code==503


def test_report_write_failure_fails_job_and_remains_exportable(client,monkeypatch):
    for name in ['virustotal_api_key','hybrid_analysis_api_key','cuckoo_api_url']:
        monkeypatch.setattr(settings,name,'')
    class Lease:
        def acquire(self,**kw):return True
        def release(self):pass
    class LockStore:
        def lock(self,*a,**kw):return Lease()
    monkeypatch.setattr(tasks.Redis,'from_url',lambda *a,**kw:LockStore())
    identifier=client.post('/api/samples',files={'file':('storage-error.exe',pe())}).json()['analysis_id']
    monkeypatch.setattr(storage,'put',lambda *a:(_ for _ in ()).throw(OSError('storage offline')))
    with pytest.raises(OSError):tasks.run.run(identifier)
    result=client.get('/api/analysis/'+identifier+'/report').json()
    assert result['status']=='FAILED' and result['final_status']=='FAILED'
    assert result['steps'][-1]['status']=='FAILED'
    assert result['approval']['recommendation']=='REVIEW_REQUIRED'
    assert all(s['status'] not in ['RUNNING','QUEUED'] for s in result['steps'])


def test_repeated_worker_loss_stops_retrying_and_closes_stages(client,monkeypatch):
    from app.models import Job
    class Lease:
        def acquire(self,**kw):return True
        def release(self):pass
    class LockStore:
        def lock(self,*a,**kw):return Lease()
    monkeypatch.setattr(tasks.Redis,'from_url',lambda *a,**kw:LockStore())
    identifier=client.post('/api/samples',files={'file':('recovery.exe',pe())}).json()['analysis_id']
    with tasks.Session.begin() as db:
        job=db.get(Job,identifier);job.status='RUNNING';job.attempts=3
    with pytest.raises(RuntimeError,match='recovery limit'):tasks.run.run(identifier)
    result=client.get('/api/analysis/'+identifier).json()
    assert result['status']=='FAILED' and result['completed_at']
    assert all(stage['status']=='FAILED' for stage in result['engines'])
    tasks.run.run(identifier)  # Redelivery of a terminal job is harmless.


def test_development_mode_requires_login(client):
    assert client.get('/api/samples').status_code==200
    assert client.get('/api/admin').status_code==200
    assert client.get('/api/settings').json()['authentication_required'] is True
    assert client.get('/api/auth/session').status_code==200
    client.cookies.clear()
    assert client.get('/api/samples').status_code==401


def test_lan_same_origin_upload_and_foreign_origin_rejection(client):
    headers={'Host':'172.20.10.3:3100','Origin':'http://172.20.10.3:3100'}
    assert client.post('/api/samples',headers=headers,files={'file':('lan.exe',pe())}).status_code==201
    headers['Origin']='http://other.invalid:3100'
    assert client.post('/api/samples',headers=headers,files={'file':('lan.exe',pe())}).status_code==403


def test_incomplete_analysis_cannot_be_approved_and_decisions_are_audited(client):
    identifier=client.post('/api/samples',files={'file':('review.exe',pe())}).json()['analysis_id']
    path='/api/analysis/'+identifier
    assert client.post(path+'/decision',json={'decision':'APPROVE','reason':'Please approve'}).status_code==409
    assert client.post(path+'/decision',json={'decision':'REVIEW_REQUIRED','reason':' '}).status_code==422
    assert client.post(path+'/decision',json={'decision':'REVIEW_REQUIRED','reason':'Waiting for sandbox evidence'}).status_code==201
    data=client.get(path).json()
    assert data['approval']['recommendation']=='REVIEW_REQUIRED'
    assert data['decisions'][0]['data']['assessment']['analysis_status']=='QUEUED'
    assert client.get('/api/admin').json()['audit_logs'][0]['action']=='analysis.decision'


@pytest.mark.parametrize('machine,flags',[(0xaa64,2),(0x8664,0x2002)])
def test_unsupported_executables_rejected(client,machine,flags):
    data=bytearray(pe());struct.pack_into('<H',data,132,machine);struct.pack_into('<H',data,150,flags)
    assert client.post('/api/samples',files={'file':('unsupported.exe',bytes(data))}).status_code==422


def test_final_report_appends_decision_history_without_changing_evidence(client):
    from app.models import Job, Engine
    from sqlalchemy import select
    identifier=client.post('/api/samples',files={'file':('failed.exe',pe())}).json()['analysis_id']
    with main.Session.begin() as db:
        db.get(Job,identifier).status='FAILED'
        for e in db.scalars(select(Engine).where(Engine.analysis_id==identifier)):
            e.status='FAILED';e.reason='Test of a failed execution'
    path='/api/analysis/'+identifier
    assert client.post(path+'/decision',json={'decision':'REVIEW_REQUIRED','reason':'Missing execution evidence'}).status_code==201
    assert client.post(path+'/decision',json={'decision':'REJECT','reason':'Workspace declines this submission'}).status_code==201
    response=client.get(path+'/report');result=response.json()
    assert 'attachment;' in response.headers['content-disposition']
    assert result['approval']['recommendation']=='REVIEW_REQUIRED'
    assert len(result['decisions'])==2 and result['decisions'][0]['data']['decision']=='REJECT'
    assert all(e['status']=='FAILED' for e in result['engines'])
    assert 'vulnerability_assessment' not in result


def test_certificate_feature_is_available_to_authorized_user(client):
    assert client.get('/api/ssl-checks').status_code==200
    result=client.post('/api/ssl-checks',files={'file':('domains.txt',b'example.org')})
    assert result.status_code==201 and result.json()['status']=='QUEUED'
    assert client.get('/api/ssl-checks/'+result.json()['id']).status_code==200
    assert 'app.tasks.ssl_run' in tasks.celery.tasks
    assert client.cookies


def test_presentation_mode_does_not_contact_sandbox(monkeypatch):
    from app import provider_status,providers
    monkeypatch.setattr(settings,'presentation_mode',True)
    monkeypatch.setattr(provider_status.httpx,'get',lambda *a,**k:pytest.fail('No sandbox request'))
    status=provider_status.check('sandbox')
    assert status['status']=='DISABLED' and status['execution_ready'] is False
    with pytest.raises(providers.Unavailable,match='presentation mode'):providers.sandbox_provider()


def test_multipart_accepts_name_version_without_changing_uploaded_sample(client):
    response=client.post('/api/samples',files={'file':('fixture.exe',pe())},data={'software_name':'7-Zip','software_version':'16.00'})
    assert response.status_code==201
    job=client.get('/api/analysis/'+response.json()['analysis_id']).json()
    assert job['software_identity']=={'name':'7-Zip','version':'16.00','vendor':''}
    assert response.json()['sha256']==hashlib.sha256(pe()).hexdigest()
    assert client.post('/api/samples',files={'file':('fixture.exe',pe())},data={'software_name':'7-Zip'}).status_code==422


def test_unavailable_provider_hidden_from_analysis_and_raw_routes(client):
    identifier=client.post('/api/samples',files={'file':('fixture.exe',pe())}).json()['analysis_id']
    tasks.update(identifier,'virustotal','UNAVAILABLE',data={'diagnostic':{'message':'private connection detail'}},reason='private connection detail')
    body=client.get('/api/analysis/'+identifier).json()
    assert 'private connection detail' not in json.dumps(body)
    assert 'virustotal' not in [e['name'] for e in body['engines']]
    assert client.get('/api/analysis/'+identifier+'/virustotal').status_code==404
    assert client.get('/api/analysis/'+identifier+'/virustotal/raw').status_code==404
    assert tasks.snapshot(identifier)['virustotal']['reason']=='private connection detail'


@pytest.mark.parametrize('old,new', [('INCONCLUSIVE','PARTIAL'),('MANUAL_REVIEW','PARTIAL'),('LIKELY_BENIGN','LEGITIMATE'),('LIKELY_MALICIOUS','MALICIOUS')])
def test_historical_verdict_projection_covers_samples_stream_and_saved_exports(client,old,new):
    from app.models import Job
    identifier=client.post('/api/samples',files={'file':('legacy.exe',pe())}).json()['analysis_id']
    with main.Session.begin() as db:
        db.get(Job,identifier).status='COMPLETED'
    tasks.update(identifier,'verdict','COMPLETED',data={'security':old,'score':0})
    tasks.update(identifier,'sandbox','UNAVAILABLE',data={'diagnostic':{'message':'offline-private-host'}},reason='offline-private-host')
    tasks.update(identifier,'ai','COMPLETED',data={'status':'INCONCLUSIVE','indicators':[]})
    tasks.update(identifier,'report','COMPLETED',data={'schema_version':'2.0'})
    saved={'schema_version':'2.0','analysis_id':identifier,'status':'COMPLETED','final_status':'COMPLETED_WITH_GAPS',
        'sample':{'filename':'legacy.exe'},'verdict':{'security':old},
        'engines':[{'name':name,**row} for name,row in tasks.snapshot(identifier).items()],
        'steps':[{'stage':'sandbox','status':'UNAVAILABLE','error':'offline-private-host'},
                 {'stage':'verdict','status':'COMPLETED','error':None}],
        'vulnerability_assessment':{'status':'NOT_PERFORMED'}}
    stored=json.dumps(saved).encode();storage.put('reports/'+identifier+'.json',stored)
    assert client.get('/api/samples').json()[0]['verdict']==new
    path='/api/analysis/'+identifier
    analysis=client.get(path).json()
    assert next(e for e in analysis['engines'] if e['name']=='verdict')['data']['security']==new
    assert not {'sandbox','ai'} & {e['name'] for e in analysis['engines']}
    exported=client.get(path+'/report').json()
    assert exported['verdict']['security']==new
    assert 'vulnerability_assessment' not in exported
    assert storage.get('reports/'+identifier+'.json')==stored  # Public projection does not rewrite history.
    assert client.get(path+'/sandbox/raw').status_code==404
    stream=client.get(path+'/events')
    assert stream.status_code==200
    streamed=json.loads(next(line[6:] for line in stream.text.splitlines() if line.startswith('data: ')))
    assert streamed==analysis
    for text in (json.dumps(analysis),json.dumps(exported),stream.text):
        assert 'offline-private-host' not in text and 'INCONCLUSIVE' not in text and 'MANUAL_REVIEW' not in text
    assert client.get(path+'/report.pdf').content.startswith(b'%PDF-')
    assert client.post(path+'/decision',json={'decision':'APPROVE','reason':'Hidden failures cannot be ignored'}).status_code==409


def test_settings_show_only_connected_integrations(client,monkeypatch):
    monkeypatch.setattr(settings,'virustotal_api_key','configured')
    monkeypatch.setattr(main,'check_provider',lambda name:{'name':name,'status':'CONNECTED' if name=='sandbox' else 'NETWORK_UNAVAILABLE'})
    assert client.get('/api/settings').json()['providers']==[{'name':'sandbox','status':'CONNECTED'}]
