"""Dashboard and detail integration tests using real authenticated routes."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app import auth, cve_overview, main
from app.config import settings
from app.cve_data import save_records
from app.models import CVEWork, GlobalCVE, User
from conftest import sign_in_test_client
from test_api import client
from test_auth import login, PASSWORD
from test_retention_postgres import postgres

DASH = '/api/dashboard/cves'
FEED = '/api/cves'
A, B, C, NEW, OLD, EARLIER, ARCHIVE = [f'CVE-2026-{n:04}' for n in range(1, 8)]
START = datetime(2026, 2, 28, 18, 30, tzinfo=timezone.utc)  # 1 March, Kolkata
DETECTED = 'Covered — Detected'
CLEAR = 'Covered — Not detected'
BLANK = 'Not yet checked'


def read(client, path=DASH, **params):
    response = client.get(path, params=params)
    assert response.status_code == 200, response.text
    return response.json()


def patch(client, key, version=0, **fields):
    response = client.patch(f'{FEED}/{key}/work', json=dict(version=version, **fields))
    assert response.status_code == 200, response.text
    return response.json()['version']


def seed(client, monkeypatch):
    monkeypatch.setattr(settings, 'workspace_timezone', 'Asia/Kolkata')
    monkeypatch.setattr(cve_overview, 'now', lambda: START + timedelta(hours=14))
    admin = read(client, '/api/auth/session')['user']['id']
    with main.Session.begin() as db:
        db.add(User(id='n', username='Nishanth', active=True, must_change_password=False,
                    password_hash=auth.hash_password(PASSWORD),
                    permission_overrides={'scan.view': True, 'scan.execute': True, 'cves.view': True, 'dashboard.view': True}))
        for key, delta in [(A, 0), (B, 1), (C, 2), (NEW, 3), (OLD, -1), (EARLIER, -7*86400), (ARCHIVE, -30*86400)]:
            db.add(GlobalCVE(id=key, first_seen=START+timedelta(seconds=delta), rejected=key == ARCHIVE))
        db.flush()
        for key in (A, B, C, OLD):
            db.add(CVEWork(cve_id=key, owner_id=admin if key == C else 'n'))
        save_records(db, 'cisa', {OLD: {'dateAdded': '2026-03-01'}})


def test_local_receipt_periods_and_refresh(client, monkeypatch):
    seed(client, monkeypatch)
    data = read(client)
    assert data['received_from'] == data['today'] == data['received_to'] == '2026-03-01'
    assert data['counts'] == dict(total=4, assigned=3, unassigned=1, outstanding=4, remediated=0, exposed=0, assets=0)
    assert read(client, FEED+'/'+NEW)['exposure'] == 'Not assessed'
    assert read(client, FEED+'/'+OLD)['exposure'] == 'Not assessed'
    for period, count, extra in [
        ('7d', 5, {}), ('30d', 6, {}), ('all', 7, {}),
        ('date', 1, {'anchor': '2026-02-28'}), ('week', 5, {'anchor': '2026-02-25'}),
        ('month', 2, {'anchor': '2026-02-01'}), ('year', 7, {'anchor': '2026-01-01'}),
        ('custom', 5, {'received_from': '2026-02-28', 'received_to': '2026-03-01'})
    ]:
        data = read(client, period=period, **extra)
        assert data['counts']['total'] == count
        scope = {k: data[k] for k in ('received_from', 'received_to') if data[k]}
        assert read(client, FEED, status='all', sort='received', **scope)['total'] == count
    assert read(client, period='date', anchor='2026-03-02')['counts']['total'] == 0
    for args in [dict(period='custom'), dict(period='week'),
                 dict(period='custom', received_from='2026-03-04', received_to='2026-03-03')]:
        assert client.get(DASH, params=args).status_code == 422
    assert client.get(FEED, params={'tool': 'Rapid7'}).status_code == 422


def test_dst_bounds(client, monkeypatch):
    monkeypatch.setattr(settings, 'workspace_timezone', 'America/New_York')
    monkeypatch.setattr(cve_overview, 'now', lambda: datetime(2026, 3, 8, 11, tzinfo=timezone.utc))
    with main.Session.begin() as db:
        db.add(GlobalCVE(id=A, first_seen=datetime(2026, 3, 8, 5, tzinfo=timezone.utc)))
        db.add(GlobalCVE(id=B, first_seen=datetime(2026, 3, 9, 4, tzinfo=timezone.utc)))
    assert read(client)['counts']['total'] == 1


def test_empty_check_values_and_missing_work_share_one_bucket(client, monkeypatch):
    seed(client, monkeypatch)
    with main.Session.begin() as db:
        db.get(CVEWork, A).checks = {'Rapid7': ''}
        db.get(CVEWork, B).checks = {'Rapid7': None}
    data = read(client)
    assert data['coverage'][2]['counts'][BLANK] == 4
    assert read(client, tool='Rapid7', result=BLANK)['counts']['total'] == 4
    assert read(client, FEED+'/'+A)['checks'] == {}


def check_drilldowns(client, monkeypatch):
    seed(client, monkeypatch)
    with TestClient(main.app) as member:
        assert login(member, 'Nishanth').is_success
        patch(member, A, exposure='Yes', asset_ids=[' X ', 'Y', 'x'], checks={'MDVM Device': DETECTED, 'Rapid7': CLEAR})
        patch(member, B, exposure='Yes', asset_ids=['X'], checks={'Rapid7': 'Not covered'}, workflow='Remediated')
    initial = read(client)['counts']
    assert (initial['exposed'], initial['assets']) == (2, 2)
    patch(client, C, exposure='Yes')
    assert read(client, FEED+'/'+C)['asset_ids'] == []
    exposed = read(client, FEED, exposed=True)['items']
    assert {r['id']: r['asset_details_pending'] for r in exposed} == {A: False, B: False, C: True}
    data = read(client)
    assert data['counts'] == dict(total=4, assigned=3, unassigned=1, outstanding=3, remediated=1, exposed=3, assets=2)
    scope = {k: data[k] for k in ('received_from', 'received_to')}
    links = read(client, DASH+'/assets', **scope)
    assert links['items'] == [dict(identifier='X', cves=[A, B]), dict(identifier='Y', cves=[A])]
    assert read(client, DASH+'/assets', limit=1, page=2, **scope)['items'] == links['items'][1:]
    assert read(client, DASH+'/assets', resolution='outstanding', **scope)['items'][0]['cves'] == [A]
    for person, expected in [({}, 4), ({'assignee': 'n'}, 2), ({'assignee': 'me'}, 1), ({'assignee': 'unassigned'}, 1)]:
        data = read(client, **person)
        counts = data['counts']
        assert counts['assigned'] + counts['unassigned'] == counts['total'] == expected
        assert counts['assets'] == read(client, DASH+'/assets', **scope, **person)['total']
        assert counts['assigned'] == sum(r['assigned'] for r in data['workload'])
        if person.get('assignee') == 'n':
            assert data['workload'] == [dict(id='n', name='Nishanth', assigned=2, remediated=1, outstanding=1, exposed=2)]
        assert [row['tool'] for row in data['coverage']] == ['MDVM Device', 'MDVM Cloud', 'Rapid7', 'CyCognito']
        for row in data['coverage']:
            assert sum(row['counts'].values()) == expected
            if row['tool'] == 'Rapid7' and not person:
                assert row['counts'] == {DETECTED: 0, CLEAR: 1, 'Not covered': 1, BLANK: 2}
            for result, count in row['counts'].items():
                page = read(client, FEED, **scope, **person, status='all', tool=row['tool'], result=result)
                assert len(page['items']) == page['total'] == count
        for field, filters in [('assigned', {'assignment': 'assigned'}), ('unassigned', {'assignment': 'unassigned'}),
                               ('outstanding', {'resolution': 'outstanding'}), ('remediated', {'resolution': 'remediated'}),
                               ('exposed', {'exposed': True})]:
            assert read(client, FEED, **scope, **person, status='all', **filters)['total'] == counts[field]
    filters = dict(assignee='n', resolution='outstanding', tool='MDVM Device', result=DETECTED)
    assert [i['id'] for i in read(client, FEED, **scope, **filters)['items']] == [A]
    assert read(client, DASH+'/assets', **scope, **filters)['items'] == [dict(identifier=k, cves=[A]) for k in 'XY']
    assert read(client, **filters)['counts']['total'] == 1


def test_counts_check_matrix_and_asset_links(client, monkeypatch):
    check_drilldowns(client, monkeypatch)


def test_postgres_counts_check_matrix_and_asset_links(postgres, monkeypatch):
    with TestClient(main.app) as browser:
        sign_in_test_client(browser)
        check_drilldowns(browser, monkeypatch)


def test_exposure_history_and_permissions(client, monkeypatch):
    seed(client, monkeypatch)
    with TestClient(main.app) as member:
        assert login(member, 'Nishanth').status_code == 200
        assert read(member, assignee='me')['counts']['assigned'] == 2
        assert member.patch(FEED+'/'+C+'/work', json={'version': 0, 'exposure': 'No'}).status_code == 403
        patch(member, A, exposure='Yes')
        patch(member, A, 1, asset_ids=['X', 'Y'])
        before = read(member, FEED+'/'+A)
        assert before['exposure_updated_by'] == 'Nishanth' and before['exposure_updated_at']
        with main.Session.begin() as db:
            save_records(db, 'cisa', {A: {'dateAdded': '2026-03-01'}})
        patch(member, A, 2, workflow='Remediated')
        after = read(member, FEED+'/'+A)
        assert after['work_version'] == 3 and after['workflow'] == 'Remediated'
        for field in ('exposure', 'exposure_updated_at', 'exposure_updated_by', 'asset_ids'):
            assert before[field] == after[field]
        assert after['history'][1:] == before['history']
        assert read(member, resolution='outstanding')['counts']['exposed'] == 0
        assert read(member, DASH+'/assets', resolution='outstanding')['total'] == 0
        assert read(member, DASH+'/assets')['total'] == 2
        patch(member, A, 3, workflow='Finding the owner')
        assert read(member, resolution='outstanding')['counts']['assets'] == 2
        for fields, code in [({'version': 3, 'exposure': 'No'}, 409), ({'exposure': 'No', 'asset_ids': ['Y']}, 422),
                             ({'asset_ids': ['  ']}, 422), ({'exposure': 'Unknown'}, 422)]:
            assert member.patch(FEED+'/'+A+'/work', json={'version': 4, **fields}).status_code == code
        patch(member, A, 4, exposure='No')
        final = read(member, FEED+'/'+A)
        assert final['asset_ids'] == [] and final['exposure'] == 'No'
        assert final['history'][0]['changes']['Affected asset IDs'] == [['X', 'Y'], []]
        patch(member, A, 5, exposure='Not assessed')
        for grant in ['cves.view', 'dashboard.view']:
            with main.Session.begin() as db:
                db.get(User, 'n').permission_overrides = {grant: True}
            for path in [DASH, DASH+'/assets']:
                assert member.get(path).status_code == 403
