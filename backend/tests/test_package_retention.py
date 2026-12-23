"""Use isolated real files and the same clock as the maintenance worker."""
from datetime import timedelta, timezone
import os
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from app import main, package_retention as packages, retention, storage
from app.models import Audit, Job, Sample, record_models
from conftest import sign_in_test_client
from test_retention import AT, seed, store, artifact
from test_uploads import environment, pe, write


def test_dry_run_boundary_repeat_and_assessment_history(store, caplog):
    job, sample, sha = seed(store, age=73)
    _, recent, keep = seed(store, age=71)
    _, _, busy = seed(store, age=80, status='RUNNING')
    with store() as db:
        audits = db.scalar(select(func.count()).select_from(Audit))
    plan = packages.expire_packages(store, AT.astimezone(timezone(timedelta(hours=5, minutes=30))))
    assert plan['eligible'] == 1 and plan['reclaimable_bytes'] == 7 and plan['active'] == 1
    assert plan['deleted'] == 0 and storage.get('samples/'+sha)
    assert retention.cleanup(AT)['failed'] == 0
    assert 'package_expiry deleted=1 bytes_freed=7 failed=0' in caplog.text
    assert not storage.local_path('samples/'+sha).exists()
    assert all(storage.get('samples/'+key) for key in (keep, busy))
    assert main.sample(sample)['binary_status'] == 'Expired'
    assert main.analysis_data(job)['sample']['binary_status'] == 'Expired'
    assert main.sample(recent)['binary_status'] == 'Available'
    assert storage.get('reports/'+job+'.json')
    with pytest.raises(HTTPException) as error:
        main.start(main.Start(sample_id=sample))
    assert error.value.status_code == 410
    assert packages.expire_packages(store, AT, dry_run=False)['deleted'] == 0
    assert retention.cleanup(AT)['failed'] == 0
    with store() as db:
        assert db.get(Job, job) and db.get(Sample, sample)
        for model in record_models.values():
            assert db.scalar(select(model.id).where(model.analysis_id == job))
        assert db.scalar(select(func.count()).select_from(Audit)) == audits
    assert packages.expire_packages(store, AT+timedelta(hours=1))['eligible'] == 1


def test_unknown_age_unclaimed_objects_and_mismatches_are_safe(store, tmp_path):
    _, identifier, sha = seed(store, age=90)
    with store.begin() as db:
        db.get(Sample, identifier).uploaded_at = None
    unclaimed = artifact('samples/'+'d'*64)
    legacy = artifact('uploads/old/unknown.exe')
    _, wrong, mismatch = seed(store, age=90)
    storage.put('samples/'+mismatch, b'swapped')
    _, linked, digest = seed(store, age=90)
    outside = tmp_path/'outside'
    os.link(storage.local_path('samples/'+digest), outside)
    plan = packages.expire_packages(store, AT)
    assert plan['eligible'] == 0
    assert set(plan['review']) == {'sample_id='+i for i in (identifier, wrong, linked)} | {'samples/'+'d'*64, 'uploads/old/unknown.exe'}
    assert retention.cleanup(AT)['failed'] == 0
    assert unclaimed.exists() and legacy.exists() and storage.get('samples/'+sha)
    assert storage.get('samples/'+digest) == outside.read_bytes()
    assert storage.get('samples/'+mismatch) == b'swapped'


def test_retry_deletion_without_double_counting(store, monkeypatch, caplog):
    job, identifier, sha = seed(store, age=72)
    delete = storage.delete
    def fail(_):
        raise OSError('sensitive-location')
    monkeypatch.setattr(storage, 'delete', fail)
    stats = packages.expire_packages(store, AT, dry_run=False)
    assert stats['failed'] == 1 and stats['deleted'] == stats['bytes_freed'] == 0
    assert 'sensitive-location' not in caplog.text
    with store() as db:
        assert db.get(Sample, identifier).binary_expired_at is None
    monkeypatch.setattr(storage, 'delete', delete)
    assert packages.expire_packages(store, AT+timedelta(minutes=1), dry_run=False)['deleted'] == 1
    assert packages.expire_packages(store, AT+timedelta(minutes=2), dry_run=False)['bytes_freed'] == 0


def test_both_upload_handlers_shared_hash_and_reupload(environment):
    with TestClient(main.app) as client:
        sign_in_test_client(client)
        direct = client.post('/api/samples', files={'file': ('first.exe', pe())}).json()
        row = client.post('/api/uploads', json={'filename': 'second.exe', 'size': 512}).json()
        write(environment, row['id'], 0, pe())
        second = client.post('/api/uploads/'+row['id']+'/complete').json()
        assert second['sample_id'] == direct['sample_id']
        with environment.begin() as db:
            first_job = db.get(Job, direct['analysis_id'])
            first_job.status = 'COMPLETED'
            first_job.created_at -= timedelta(hours=10)
            db.get(Job, second['analysis_id']).status = 'COMPLETED'
            uploaded = retention.utc(db.get(Sample, direct['sample_id']).uploaded_at)
        assert packages.expire_packages(environment, uploaded+timedelta(hours=71))['eligible'] == 0
        at = uploaded + timedelta(hours=72)
        retention.cleanup(at)
        for receipt in [direct['upload_id'], row['id']]:
            assert client.get('/api/uploads/'+receipt).json()['state'] == 'EXPIRED'
        assert client.get('/api/samples').json()[0]['binary_status'] == 'Expired'
        again = client.post('/api/samples', files={'file': ('again.exe', pe())}).json()
        assert again['duplicate'] and storage.get('samples/'+again['sha256']) == pe()
        assert client.get('/api/samples').json()[0]['binary_status'] == 'Available'
        assert client.get('/api/uploads/'+row['id']).json()['state'] == 'EXPIRED'


def test_crash_after_unlink_reconciles_missing_file_without_counting_twice(store, monkeypatch):
    job, identifier, sha = seed(store, age=75)
    real_delete = storage.delete

    def unlink_then_fail(key):
        real_delete(key)
        raise RuntimeError('crash')

    monkeypatch.setattr(storage, 'delete', unlink_then_fail)
    assert packages.expire_packages(store, AT, dry_run=False)['failed'] == 1
    assert not storage.local_path('samples/'+sha).exists()
    stats = packages.expire_packages(store, AT, dry_run=False)
    assert stats['missing'] == 1 and stats['deleted'] == stats['bytes_freed'] == 0
    assert main.sample(identifier)['binary_status'] == 'Expired'
    with store() as db:
        assert db.get(Job, job)


def test_reanalysis_does_not_renew_binary_clock(store):
    _, sample, sha = seed(store, age=71)
    new = main.start(main.Start(sample_id=sample))['analysis_id']
    with store.begin() as db:
        db.get(Job, new).status = 'COMPLETED'
    assert packages.expire_packages(store, AT+timedelta(hours=1), dry_run=False)['deleted'] == 1
    assert main.sample(sample)['binary_status'] == 'Expired'
