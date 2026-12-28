"""Exercise the regular Celery tasks, a real local Git remote and authenticated HTTP routes."""
from contextlib import contextmanager
from datetime import timedelta
import gzip
import json
import subprocess
from types import SimpleNamespace
import httpx
import pytest
from sqlalchemy import delete, select
from app import cve_git, cve_sources, cve_sync, main, tasks
from app.config import settings
from app.models import Audit, CVERecord, CVESync, GlobalCVE, User, now
from test_api import client

OLD, NEW = 'CVE-1999-1234', 'CVE-2026-4391'
NVD, CISA = settings.nvd_api_url, settings.cisa_kev_url
RSS = cve_sources.SOURCES['rss'][1]


def official(key, score=None, version='3.1', state='PUBLISHED'):
    dt = key[4:8] + '-01-10T12:00:00Z'
    cna = {'providerMetadata': {'shortName': 'Example CNA'}, 'title': 'Example disclosure',
           'descriptions': [{'lang': 'en', 'value': 'Widget maintenance'}],
           'affected': [{'vendor': 'Orbit', 'product': 'Engine',
                         'versions': [{'version': '1', 'lessThan': '2', 'status': 'affected'}]}],
           'problemTypes': [{'descriptions': [{'cweId': 'CWE-123'}]}],
           'references': [{'url': 'https://example.org/advisory'}],
           'solutions': [{'value': 'Update to 2.0'}]}
    if score is not None:
        cna['metrics'] = [{'cvssV3_1': {'version': version, 'baseScore': score, 'vectorString': 'test-vector'}}]
    return {'cveMetadata': {'cveId': key, 'datePublished': dt, 'dateUpdated': dt, 'state': state},
            'containers': {'cna': cna}}


def page(keys, offset=0, total=None):
    return {'startIndex': offset, 'totalResults': total if total is not None else len(keys),
            'vulnerabilities': [{'cve': {'id': key, 'published': '2025-02-05T10:00:00',
                'lastModified': '2026-06-01T10:00:00', 'configurations': [{'nodes': []}],
                'metrics': {'cvssMetricV40': [{'source': 'NVD', 'cvssData':
                    {'version': '4.0', 'baseScore': 5.1, 'vectorString': 'nvd-vector'}}]}}} for key in keys]}


def rss(key):
    return f'<rss><channel><item><title>{key}: Newly disclosed</title><pubDate>Mon, 05 Jan 2026 12:00:00 GMT</pubDate></item></channel></rss>'.encode()


@pytest.fixture
def feeds(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, 'nvd_api_key', '')
    monkeypatch.setattr(settings, 'vulncheck_api_token', '')
    monkeypatch.setattr(settings, 'worker_temp_path', str(tmp_path / 'work'))
    monkeypatch.setattr(cve_sources, 'time', SimpleNamespace(sleep=lambda seconds: None))
    monkeypatch.setattr(cve_sources, 'nvd_rate', lambda key: None)
    responses = {}

    def get(url, *, params=None, headers=None, **kwargs):
        req = httpx.Request('GET', url, params=params, headers=headers)
        value = responses[url]
        if callable(value):
            value = value(req)
        if isinstance(value, httpx.Response):
            return value
        if isinstance(value, bytes):
            return httpx.Response(200, content=value, request=req)
        return httpx.Response(200, json=value, request=req)

    @contextmanager
    def stream(method, url, **kwargs):
        yield get(url, **kwargs)
    monkeypatch.setattr(httpx, 'get', get)
    monkeypatch.setattr(httpx, 'stream', stream)
    return responses


@pytest.fixture
def publish(tmp_path, monkeypatch):
    remote = tmp_path / 'remote'
    remote.mkdir()

    def git(*args):
        return subprocess.check_output(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.org',
                                        *args], cwd=remote).decode().strip()
    git('init', '-b', 'main')
    monkeypatch.setattr(cve_git, 'UPSTREAM', remote.as_uri())

    def commit(*items):
        for item in items:
            key = item['cveMetadata']['cveId']
            path = remote / 'cves' / key[4:8] / '1xxx' / (key + '.json')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(item))
        git('add', 'cves')
        git('commit', '-m', 'Public disclosures')
        return git('rev-parse', 'HEAD')
    return commit


def collect(source, expected='ok'):
    # Make the next Beat tick due without sleeping through the real intervals.
    with main.Session.begin() as db:
        state = db.get(CVESync, source)
        if state:
            state.next_run = None
    assert tasks.collect_cves.run(source) == expected


def listing(client, **params):
    response = client.get('/api/cves', params=params)
    assert response.status_code == 200, response.text
    return response.json()


def detail(client, identifier):
    response = client.get('/api/cves/' + identifier)
    assert response.status_code == 200, response.text
    return response.json()


def status(client, name):
    return next(row for row in client.get('/api/cves/sources').json()['sources'] if row['source'] == name)


def test_publication_sort_priority_filters_and_rejections(client, feeds, publish):
    ids = [f'CVE-2025-{index}' for index in range(5000, 5006)]
    publish(official(NEW), *(official(k, n) for k, n in zip(ids, (9, 7, 0, 4, 3.9, 8.9))), official(OLD))
    collect('list')
    assert client.get('/api/cves/sources').json()['importing']
    collect('history')
    assert not client.get('/api/cves/sources').json()['importing']
    result = listing(client)
    assert result['items'][0]['id'] == NEW
    assert result['items'][0]['priority'] == 'Pending' and result['items'][0]['epss'] is None
    priorities = {r['id']: r['priority'] for r in result['items']}
    assert [priorities[k] for k in ids] == ['P1', 'P2', 'P4', 'P3', 'P4', 'P2']
    assert listing(client, sort='priority', limit=1)['items'][0]['cvss'] == 9
    assert listing(client, cvss_min=0, cvss_max=0)['items'][0]['cvss'] == 0.0
    assert listing(client, priority='P2', page=2, limit=1)['total'] == 2
    assert listing(client, pending=True, from_date='2026-01-01', to_date='2026-01-10')['total'] == 1
    for q in ('Orbit', 'engine', 'WIDGET', 'cwe-123'):
        assert listing(client, q=q)['total'] == 8
    first = detail(client, NEW)
    publish(official(NEW, 9.0), official(ids[0], state='REJECTED'))
    collect('list')
    assert detail(client, NEW)['priority'] == 'P1'
    assert detail(client, NEW)['first_seen'] == first['first_seen']
    assert listing(client, q=ids[0])['total'] == 0
    assert listing(client, status='rejected')['items'][0]['priority'] == 'Rejected'
    assert listing(client, status='all', priority='P1')['total'] == 1


def test_kev_older_cve_both_sources_withdrawal_and_partial_catalog(client, feeds, publish, monkeypatch):
    publish(official(OLD))
    collect('list')
    collect('history')
    assert detail(client, OLD)['priority'] == 'Pending'
    feeds[CISA] = {'vulnerabilities': [{'cveID': OLD, 'dateAdded': '2026-02-07', 'requiredAction': 'Patch'}]}
    collect('cisa')
    row = detail(client, OLD)
    assert (row['priority'], row['reason'], row['cvss']) == ('P1', 'CISA KEV', None)
    assert row['kev']['cisa']['action'] == 'Patch'
    monkeypatch.setattr(settings, 'vulncheck_api_token', 'sample-credential-for-tests')
    def catalog(req):
        assert req.headers['Authorization'] == 'Bearer sample-credential-for-tests'
        if 'cursor' in req.url.params:
            return {'_meta': {'total_count': 2}, 'data': [{'cve': [NEW]}]}
        return {'_meta': {'next_cursor': 'page2'}, 'data': [
            {'cve': [OLD], 'date_added': '2026-01-05', 'required_action': 'Upgrade'}]}
    feeds[cve_sources.VULNCHECK] = catalog
    collect('vulncheck')
    assert listing(client, kev='both')['total'] == 1
    row = detail(client, OLD)
    assert row['kev']['vulncheck']['added'] == '2026-01-05'
    assert row['kev']['cisa']['added'] == '2026-02-07'
    assert row['kev']['cisa']['url'] != row['kev']['vulncheck']['url']
    feeds[CISA] = {'count': 2, 'vulnerabilities': [{'cveID': NEW}]}
    collect('cisa', 'failed')
    assert detail(client, OLD)['cisa']
    feeds[CISA]['count'] = 1
    collect('cisa')
    assert detail(client, OLD)['reason'] == 'VulnCheck KEV'
    assert listing(client, kev='cisa')['total'] == 1
    feeds[cve_sources.VULNCHECK] = {'_meta': {}, 'data': [{'cve': [NEW]}]}
    collect('vulncheck')
    assert detail(client, OLD)['priority'] == 'Pending'
    assert detail(client, OLD)['kev']['cisa']['active'] is False
    assert detail(client, OLD)['kev']['vulncheck']['action'] == 'Upgrade'
    feeds[cve_sources.VULNCHECK] = catalog
    collect('vulncheck')
    assert detail(client, OLD)['reason'] == 'VulnCheck KEV'


def test_discovery_then_enrichment_raw_evidence_and_policy(client, feeds, publish):
    feeds[RSS] = rss(NEW)
    collect('rss')
    assert listing(client)['items'][0]['priority'] == 'Pending'
    feeds[cve_sources.EPSS_CSV] = gzip.compress(
        f'#model_version:v1,score_date:2026-01-10T00:00:00+0000\ncve,epss,percentile\n{NEW},0.12,0.78\n{OLD},0,0\n'.encode())
    collect('epss')
    enriched = detail(client, NEW)
    assert enriched['epss'] == .12 and enriched['percentile'] == .78 and enriched['score_date'] == '2026-01-10'
    assert enriched['priority'] == 'P2' and enriched['reason'] == 'EPSS ≥ 10%'
    assert listing(client, epss_min=12, epss_max=12, pending=True)['total'] == 1
    assert client.put('/api/cves/policy', json={'epss_percent': 13}).status_code == 200
    assert detail(client, NEW)['priority'] == 'Pending'
    with main.Session() as db:
        assert db.scalar(select(Audit).where(Audit.action == 'cves.policy.updated'))
    assert client.put('/api/cves/policy', json={'epss_percent': 101}).status_code == 422
    feeds[settings.cve_api_url + '/' + NEW] = official(NEW, 9.9)
    collect('services')
    assert detail(client, NEW)['priority'] == 'P1'
    record = official(NEW, 4.0, '4.0')
    record['containers']['adp'] = [{'providerMetadata': {'shortName': 'ADP'},
        'metrics': [{'cvssV4_0': {'version': '4.0', 'baseScore': 4.8, 'vectorString': 'adp'}}]}]
    publish(record, official(OLD, 0, '2.0'))
    collect('list')
    collect('history')
    feeds[NVD] = page([NEW])
    collect('nvd')
    final = detail(client, NEW)
    assert final['first_seen'] == enriched['first_seen']
    assert (final['cvss'], final['scorer'], final['version']) == (5.1, 'NVD', '4.0')
    assert [s['score'] for s in final['scores']] == [5.1, 4.8, 4.0, 9.9]
    assert final['scores'][0]['vector'] == 'nvd-vector'
    assert final['cwes'] == ['CWE-123'] and final['configurations'] and final['solutions'] == ['Update to 2.0']
    assert {s['source'] for s in final['sources'] if s['raw']} == {'nvd', 'rss', 'services', 'list', 'epss'}
    assert listing(client, q=NEW.lower())['total'] == 1
    assert detail(client, OLD)['epss'] == 0


def test_rss_outage_burst_and_reconciliation_repair(client, feeds, publish, monkeypatch):
    baseline = publish(official(OLD))
    collect('list')
    collect('history')
    with monkeypatch.context() as outage:
        outage.setattr(cve_git, 'UPSTREAM', '/missing/test/repository')
        collect('list', 'failed')
        feeds[RSS] = rss(NEW)
        collect('rss')
        assert listing(client, q=NEW)['items'][0]['priority'] == 'Pending'
        with main.Session() as db:
            assert db.get(CVESync, 'list').checkpoint['baseline'] == baseline
    burst = [official(f'CVE-2026-{6000+i}') for i in range(70)]
    publish(*burst[:35], official(OLD, 9))
    target = publish(*burst[35:], official(NEW, 7))
    collect('list')
    assert listing(client)['total'] == 72
    assert detail(client, OLD)['priority'] == 'P1'
    assert detail(client, NEW)['priority'] == 'P2'
    with main.Session.begin() as db:
        assert db.get(CVESync, 'list').checkpoint['commit'] == target
        db.execute(delete(CVERecord).where(CVERecord.cve_id == OLD))
        db.execute(delete(GlobalCVE).where(GlobalCVE.id == OLD))
    # Recovery overrides the ordinary daily interval.
    assert tasks.collect_cves.run('history') == 'ok'
    assert listing(client)['total'] == 72 and detail(client, OLD)['cvss'] == 9
    assert tasks.collect_cves.run('history') == 'waiting'
    assert not status(client, 'list')['failing']


def test_history_restart_cannot_overwrite_live_diff(client, feeds, publish, monkeypatch):
    publish(official(OLD), official(NEW))
    collect('list')
    with monkeypatch.context() as interrupted:
        interrupted.setattr(cve_git, 'BATCH', 1)
        interrupted.setattr(cve_sync.Job, 'yield_due', lambda self: True)
        collect('history')
    assert listing(client)['total'] == 1
    publish(official(OLD, 7))
    collect('list')
    assert tasks.collect_cves.run('history') == 'ok'
    assert listing(client)['total'] == 2
    assert detail(client, OLD)['cvss'] == 7


def test_nvd_restart_retry_after_window_and_fallback(client, feeds):
    requested = []
    def limited(req):
        offset = int(req.url.params['startIndex'])
        requested.append(offset)
        if offset:
            return httpx.Response(429, headers={'Retry-After': '3600'}, request=req)
        return page([OLD], total=2)
    feeds[NVD] = limited
    collect('nvd', 'failed')
    assert detail(client, OLD)['cvss'] == 5.1
    with main.Session() as db:
        state = db.get(CVESync, 'nvd')
        assert state.checkpoint['offset'] == 1 and not state.last_success
        assert state.next_run - state.failed_at >= timedelta(seconds=3599)
    assert tasks.collect_cves.run('nvd') == 'waiting'
    assert requested == [0, 1]
    def resumed(req):
        requested.append(int(req.url.params['startIndex']))
        return page([NEW], 1, 2)
    feeds[NVD] = resumed
    collect('nvd')
    assert requested == [0, 1, 1]
    assert listing(client)['total'] == 2
    with main.Session.begin() as db:
        item = db.get(CVESync, 'nvd')
        item.checkpoint = {'through': cve_sources.stamp(now() - timedelta(days=10))}
        before = item.checkpoint
    feeds[NVD] = lambda req: httpx.Response(503, request=req)
    collect('nvd', 'failed')
    def file(req):
        return gzip.compress(json.dumps(page(['CVE-2002-5555'])).encode())
    for suffix in ['modified', *range(2002, now().year+1)]:
        feeds[cve_sources.NVD_FEED.format(suffix)] = file
    collect('feeds')
    assert detail(client, 'CVE-2002-5555')['sources'][0]['transport'] == 'JSON 2.0'
    with main.Session() as db:
        assert db.get(CVESync, 'nvd').checkpoint == before
        assert db.get(CVESync, 'feeds').checkpoint['full']
    windows = []
    def window(req):
        params = req.url.params
        windows.append((cve_sources.utc(params['lastModStartDate']), cve_sources.utc(params['lastModEndDate'])))
        return page([])
    with main.Session.begin() as db:
        db.get(CVESync, 'nvd').checkpoint = {'through': cve_sources.stamp(now() - timedelta(days=245))}
    feeds[NVD] = window
    collect('nvd')
    assert len(windows) == 3 and all(end-start <= timedelta(days=120) for start, end in windows)
    assert windows[0][1] >= windows[1][0] and windows[1][1] >= windows[2][0]


def test_credentials_do_not_escape_and_public_data_continues(client, feeds, monkeypatch, caplog):
    assert 'missing' in status(client, 'nvd')['notice']
    assert 'missing' in status(client, 'vulncheck')['notice']
    collect('vulncheck', 'failed')
    nvd_key, token = 'test-only-not-a-real-nvd-key', 'test-only-not-a-real-vulncheck-token'
    monkeypatch.setattr(settings, 'nvd_api_key', nvd_key)
    monkeypatch.setattr(settings, 'vulncheck_api_token', token)
    def reject(req):
        if req.headers.get('apiKey') == nvd_key or req.headers.get('Authorization') == 'Bearer ' + token:
            return httpx.Response(403, request=req, text=nvd_key + token)
        return page([OLD])
    feeds[NVD] = feeds[cve_sources.VULNCHECK] = reject
    collect('vulncheck', 'failed')
    collect('nvd')
    assert status(client, 'vulncheck')['failing'] and '403' in status(client, 'vulncheck')['last_error']
    assert 'rejected' in status(client, 'nvd')['notice']
    assert listing(client)['total'] == 1
    for secret in (nvd_key, token):
        assert secret not in repr(settings) + caplog.text
        for path in ('/api/settings', '/api/cves', '/api/cves/sources', '/api/cves/' + OLD):
            assert secret not in client.get(path).text


def test_auth_and_policy_permissions(client):
    with main.Session.begin() as db:
        actor = db.scalar(select(User).where(User.username == 'fixture-admin'))
        actor.is_superadmin = False
        actor.permission_overrides = {'scan.view': True}
    assert client.get('/api/cves').status_code == 403
    with main.Session.begin() as db:
        db.get(User, actor.id).permission_overrides = {'cves.view': True}
    assert client.get('/api/cves').status_code == 200
    assert client.put('/api/cves/policy', json={'epss_percent': 1}).status_code == 403
    client.cookies.clear()
    assert client.get('/api/cves').status_code == 401


def test_epss_retry_only_skips_saved_rows_of_the_same_file(client, feeds, publish, monkeypatch):
    publish(official(OLD), official(NEW))
    collect('list')
    collect('history')
    assert listing(client, pending_epss=True)['total'] == 2
    def csv_file(first):
        return gzip.compress((
            '#model_version:v1,score_date:2026-02-01\ncve,epss,percentile\n'
            f'{NEW},{first},0.1\n{OLD},0.10,0.4\n').encode())
    feeds[cve_sources.EPSS_CSV] = csv_file('0.05')
    original = cve_sources.batches
    monkeypatch.setattr(cve_sources, 'batches', lambda seq, size: original(seq, 1))
    with monkeypatch.context() as paused:
        paused.setattr(cve_sync.Job, 'yield_due', lambda self: True)
        collect('epss')
        assert listing(client, pending_epss=True)['total'] == 1
        assert detail(client, NEW)['priority'] == 'Pending'
        # A corrected file must replace the first row even on the same date.
        feeds[cve_sources.EPSS_CSV] = csv_file('0.123')
        collect('epss')
        assert detail(client, NEW)['priority'] == 'P2'
        collect('epss')
        assert listing(client, pending_epss=True)['total'] == 0
    collect('epss')
    assert status(client, 'epss')['last_success']
    assert detail(client, OLD)['priority'] == 'P2'


def test_corrected_official_score_replaces_superseded_service_copy(client, feeds, publish):
    feeds[RSS] = rss(NEW)
    collect('rss')
    feeds[settings.cve_api_url + '/' + NEW] = official(NEW, 9.9)
    collect('services')
    assert detail(client, NEW)['priority'] == 'P1'
    correction = official(NEW, 0)
    correction['cveMetadata']['dateUpdated'] = '2026-03-01T12:00:00Z'
    publish(correction)
    collect('list')
    collect('history')
    row = detail(client, NEW)
    assert row['priority'] == 'P4' and row['cvss'] == 0
    assert {record['source'] for record in row['sources']} == {'list', 'services', 'rss'}


def test_failed_nvd_page_rolls_back_data_and_position(client, feeds, monkeypatch):
    old = page([OLD])
    invalid = page([NEW, 'invalid-id'])
    original = cve_sources.batches
    monkeypatch.setattr(cve_sources, 'batches', lambda seq: original(seq, 1))
    feeds[NVD] = old
    collect('nvd')
    with main.Session() as db:
        through = db.get(CVESync, 'nvd').checkpoint
    feeds[NVD] = invalid
    collect('nvd', 'failed')
    assert listing(client, q=NEW)['total'] == 0
    with main.Session() as db:
        assert db.get(CVESync, 'nvd').checkpoint == through
    feeds[NVD] = page([NEW])
    collect('nvd')
    assert listing(client)['total'] == 2
