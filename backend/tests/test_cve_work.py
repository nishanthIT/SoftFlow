from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from app import auth, cve_assign, main
from app.cve_data import save_records
from app.models import AssignmentBatch, CVEWork, GlobalCVE, User, Role, Audit
from test_api import client
from test_auth import login, PASSWORD
from test_retention_postgres import postgres

URL = '/api/cves/assignments'
IDS = [f'CVE-2026-{n:04}' for n in range(1, 62)]


def seed(session, extended=False):
    with session.begin() as db:
        db.add(Role(id='role', name='Analysts', permissions=['scan.view', 'scan.execute']))
        db.flush()
        for uid in 'abcde':
            db.add(User(id=uid, username='analyst-' + uid, active=uid != 'd', must_change_password=False,
                        role_id='role', password_hash=auth.hash_password(PASSWORD) if uid == 'a' else None,
                        permission_overrides={'scan.execute': False} if uid == 'e' else {}))
        for key, score in zip(IDS, [9]*5 + [7]*3 + [5] + ([2, None] + [7]*50 if extended else [])):
            db.add(GlobalCVE(id=key, cvss=score, search='match'))
        db.add(GlobalCVE(id='CVE-2025-9001', cvss=9, search='match', rejected=True))
        db.add(GlobalCVE(id='CVE-2025-9002', cvss=9, search='other'))


def preview(client, **kwargs):
    r = client.post(URL+'/preview', json={'analysts': ['a', 'b'], 'mode': 'equal', **kwargs})
    assert r.status_code == 200, r.text
    return r.json()


def confirm(client, batch):
    return client.post(f"{URL}/{batch['id']}/confirm")


def test_selected_equal_rotation_history_and_conflict(client):
    seed(main.Session)
    people = client.get(URL+'/analysts').json()
    assert {p['id'] for p in people if p['name'].startswith('analyst')} == set('abc')
    first = preview(client, ids=IDS[:8])
    assert [p['counts'] for p in first['rows']] == [{'P1': 3, 'P2': 1}, {'P1': 2, 'P2': 2}, {}]
    assert [p['total'] for p in first['rows']] == [4, 4, 0]
    stale = preview(client, ids=IDS[:9], analysts=['c'])
    assert confirm(client, first).json() == confirm(client, first).json() == {'changed': 8}
    assert confirm(client, stale).status_code == 409
    assert preview(client, ids=IDS[:9])['total'] == 1
    second = preview(client, ids=IDS[:8], reassign=True)
    assert second['rows'][0]['counts'] == {'P1': 2, 'P2': 2}
    assert confirm(client, second).json() == {'changed': 8}
    history = client.get('/api/cves/'+IDS[0]).json()['history']
    assert len(history) == 2 and history[0]['changes']['Analyst'] == ['analyst-a', 'analyst-b']
    assert history[0]['actor'] == 'fixture-admin' and history[0]['at']
    assert client.get('/api/cves/'+IDS[8]).json()['owner_id'] is None


def test_mapped_filters_all_pages_inspection_and_unmapped(client):
    seed(main.Session, True)
    filters = {'q': 'match', 'status': 'all'}
    assert client.post(URL+'/count', json={'filters': filters}).json()['total'] == 61
    args = dict(mode='mapped', filters=filters, mapping={'P1': ['a'], 'P2': ['b']})
    assert client.post(URL+'/preview', json={**args, 'analysts': ['a']}).status_code == 422
    proposal = preview(client, **args)
    assert [p['total'] for p in proposal['rows']] == [5, 53, 3]
    assert proposal['rows'][-1]['counts'] == {'P3': 1, 'P4': 1, 'Pending': 1}
    path = URL+'/'+proposal['id']+'/items'
    assert len(client.get(path+'?owner=b&page=2').json()) == 3
    assert len(client.get(path+'?owner=').json()) == 3
    with main.Session.begin() as db:
        db.add(GlobalCVE(id='CVE-2026-8888', search='match', cvss=9))
    assert confirm(client, proposal).json() == {'changed': 58}
    assert client.get('/api/cves/CVE-2026-8888').json()['analyst'] is None
    assert client.get('/api/cves/'+IDS[0]).json()['owner_id'] == 'a'
    assert client.get('/api/cves/'+IDS[-1]).json()['owner_id'] == 'b'


def test_analyst_work_persists_across_collection_and_reopen(client):
    seed(main.Session)
    key = IDS[0]
    url = '/api/cves/'+key
    assert confirm(client, preview(client, ids=[key], analysts=['a'])).status_code == 200
    with TestClient(main.app) as member:
        assert login(member, 'analyst-a').status_code == 200
        assert member.get(URL+'/analysts').status_code == member.post(URL+'/preview', json={}).status_code == 403
        assert member.get('/api/cves?mine=true').json()['total'] == 1
        assert member.patch('/api/cves/'+IDS[1]+'/work', json={'version': 0}).status_code == 403
        item = member.get(url).json()
        assert item['checks'] == {} and item['workflow'] == 'Advisory not sent'
        checks = {'MDVM Cloud': 'Not covered', 'Rapid7': 'Covered — Not detected'}
        data = {'version': item['work_version'], 'checks': checks, 'workflow': 'Advisory sent'}
        assert member.patch(url+'/work', json={**data, 'checks': {'Rapid7': 'Maybe'}}).status_code == 422
        assert member.patch(url+'/work', json=data).status_code == 200
        assert member.patch(url+'/work', json=data).status_code == 409
        with main.Session.begin() as db:
            save_records(db, 'cisa', {key: {'dateAdded': '2026-01-01'}})
        item = member.get(url).json()
        assert item['checks'] == checks and item['owner_id'] == 'a' and item['advisory_sent_at']
        for workflow, count in [('Remediated', 1), ('Remediated', 1), ('Finding the owner', 0)]:
            assert member.patch(url+'/work', json={'version': item['work_version'], 'workflow': workflow}).is_success
            after = member.get(url).json()
            assert after['advisory_sent_at'] == item['advisory_sent_at']
            assert bool(after['remediated_at']) == bool(count)
            assert client.get('/api/dashboard').json()['remediated_cves'] == count
            assert client.get('/api/cves?remediated=true&status=all').json()['total'] == count
            item = after
        assert len(item['history']) == 4 and item['history'][0]['actor'] == 'analyst-a'


def test_concurrent_confirmation_postgres(postgres):
    seed(postgres)
    actor = {'id': 'actor', 'username': 'LAN workspace', 'permissions': ['cves.view', 'cves.assign']}
    token = auth.actor_context.set(actor)
    try:
        proposal = cve_assign.preview(cve_assign.Plan(filters={'q': 'match'}, analysts=['a', 'b'], mode='equal'))
    finally:
        auth.actor_context.reset(token)

    def confirm_once(_):
        token = auth.actor_context.set(actor)
        try:
            return cve_assign.confirm(proposal['id'])
        finally:
            auth.actor_context.reset(token)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(confirm_once, range(2))) == [{'changed': 9}]*2
    with postgres() as db:
        assert db.scalar(select(func.count()).select_from(Audit).where(Audit.action=='cves.assigned')) == 1
        assert db.scalar(select(func.count()).select_from(CVEWork).where(CVEWork.owner_version == 1)) == 9
        assert db.get(AssignmentBatch, proposal['id']).committed_at


def test_live_permissions_owner_only_and_export_access(client):
    seed(main.Session)
    key, unrelated = IDS[:2]
    detail = '/api/cves/' + key
    exports = ['/advisory', '/advisory.txt', '/advisory.pdf']
    modules = client.get('/api/modules').json()
    assert [m for m in modules if m['key'] == 'cves'] == [
        dict(key='cves', label='Global CVE Feed', actions=['view', 'assign'])]
    assert {'cves.view', 'cves.assign'} <= set(client.get('/api/auth/session').json()['user']['permissions'])
    role = client.post('/api/admin/roles', json={'name': 'Coordinator', 'permissions': ['cves.view', 'cves.assign']}).json()
    with main.Session.begin() as db:
        pwd = db.get(User, 'a').password_hash
        db.get(User, 'b').password_hash = pwd
        db.add(User(id='lead', username='coordinator', active=True, role_id=role['id'],
                    password_hash=pwd, must_change_password=False))
    with TestClient(main.app) as lead, TestClient(main.app) as a, TestClient(main.app) as b:
        for browser, name in [(lead, 'coordinator'), (a, 'analyst-a'), (b, 'analyst-b')]:
            assert login(browser, name).is_success
        assert not client.get(detail).json()['editable']
        assert client.patch(detail+'/work', json={'version': 0, 'exposure': 'Yes'}).status_code == 403
        assert lead.post(URL+'/preview', json=dict(ids=[key], analysts=['d'], mode='equal')).status_code == 409
        proposal = preview(lead, ids=[key], analysts=['a'])
        assert confirm(lead, proposal).json() == {'changed': 1}
        assert not lead.get(detail).json()['editable']
        assert a.get('/api/cves?mine=true').json()['items'][0]['analyst'] == 'analyst-a'
        assert a.get('/api/cves?mine=true&q='+unrelated).json()['total'] == 0
        assert a.get('/api/cves?mine=true&assignee=b').json()['total'] == 0
        for path in ['/api/cves', '/api/cves/sources', '/api/cves?mine=false', '/api/dashboard/cves']:
            assert a.get(path).status_code == 403
        for suffix in ['', *exports]:
            assert a.get('/api/cves/'+unrelated+suffix).status_code == 404
        assert a.get(detail+'/advisory').json()['plain'].endswith('analyst-a')
        item = a.get(detail).json()
        assert item['editable']
        fields = dict(version=item['work_version'], exposure='Yes', asset_ids=['App-1'], checks={'Rapid7': 'Not covered'})
        for browser in [client, lead, b]:
            assert browser.patch(detail+'/work', json=fields).status_code == 403
        assert a.patch(detail+'/work', json={**fields, 'owner_id': 'b'}).status_code == 422
        assert a.patch(detail+'/work', json=fields).is_success
        version = a.get(detail).json()['work_version']
        pending = preview(lead, ids=[key], analysts=['b'], reassign=True)
        def grants(*permissions):
            nonlocal role
            role = client.patch('/api/admin/roles/'+role['id'], json=dict(name=role['name'], version=role['version'],
                                permissions=list(permissions))).json()
        grants('cves.assign')
        assert lead.get(detail).status_code == 404
        assert lead.post(URL+'/count', json={'ids': [key, unrelated], 'reassign': True}).json()['total'] == 0
        assert preview(lead, filters={'q': 'match'}, reassign=True)['total'] == 0
        assert lead.get(URL+'/'+pending['id']+'/items').status_code == 404
        assert confirm(lead, pending).status_code == 404
        grants('cves.view')
        assert lead.get(detail+'/advisory.txt').text.endswith('coordinator\n')
        assert lead.get(URL+'/analysts').status_code == 403
        assert confirm(lead, pending).status_code == 403
        assert lead.patch(detail+'/work', json={'version': version}).status_code == 403
        grants('cves.view', 'cves.assign')
        assert confirm(lead, pending).json() == {'changed': 1}
        assert a.patch(detail+'/work', json={'version': version, 'exposure': 'No'}).status_code == 403
        assert a.get('/api/cves?mine=true').json()['total'] == 0
        for suffix in ['', *exports]:
            assert a.get(detail+suffix).status_code == 404
        current = b.get(detail).json()
        assert current['editable'] and current['analyst'] == 'analyst-b'
        assert current['exposure'] == 'Yes' and current['asset_ids'] == ['App-1'] and current['checks'] == fields['checks']
        assert b.patch(detail+'/work', json={'version': current['work_version'], 'exposure': 'No'}).is_success
        events = client.get('/api/audit?action=cves.assignment.changed').json()['items']
        assert len(events) == 2 and events[0]['actor_name'] == 'coordinator' and events[0]['created_at']
        assert events[0]['data'] == dict(cve_id=key, previous_assignee='a', new_assignee='b',
                                         batch_id=pending['id'], timestamp=events[0]['data']['timestamp'])
        with main.Session.begin() as db:
            db.get(User, 'a').permission_overrides={'audit.view': True, 'audit.export': True, 'users.view': True}
        assert a.get('/api/audit?action=cves.').json()['total'] == 0
        assert key not in a.get('/api/audit/export?action=cves.').text
        assert key not in str(a.get('/api/admin').json()['audit_logs'])


def test_assign_without_view_can_only_transfer_own_and_unmapped_survives(client):
    seed(main.Session)
    key = IDS[0]
    assert confirm(client, preview(client, ids=[key], analysts=['a'])).is_success
    batch = preview(client, ids=[key], mode='mapped', mapping={'P2': ['b']}, reassign=True)
    assert batch['changed'] == 0
    assert confirm(client, batch).json() == {'changed': 0}
    assert len(client.get('/api/cves/'+key).json()['history']) == 1
    with main.Session.begin() as db:
        db.get(User, 'a').permission_overrides={'cves.assign': True}
    with TestClient(main.app) as member:
        assert login(member, 'analyst-a').is_success
        batch = preview(member, ids=IDS, analysts=['b'], reassign=True)
        assert batch['total'] == 1 and confirm(member, batch).json() == {'changed': 1}
        assert member.get(URL+'/'+batch['id']+'/items').status_code == 404
        assert member.get('/api/cves/'+key).status_code == 404
