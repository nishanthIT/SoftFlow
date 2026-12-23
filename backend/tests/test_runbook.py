from fastapi.testclient import TestClient

from app import main, runbook
from app.models import User
from test_api import client
from test_auth import create_member, login

URL = '/api/runbook'


def read(client):
    return client.get(URL).json()


def edit(row, **changes):
    return {'position': row['position'], 'version': row['version'],
            'content': {**{k: row[k] for k in runbook.Content.model_fields}, **changes}}


def test_seed_links_and_personal_progress_survive_edits(client):
    book = read(client)
    assert (len(book['items']), book['received'], book['total']) == (19, 0, 14)
    assert book['items'][0]['title'] == 'Virtual Desktop'
    assert book['items'][-1]['title'] == 'Azure App Request'
    assert book['items'][15]['review']
    assert book['items'][8]['paths'][0].startswith(r'\\ramchesun01')
    assert '#view/' in book['items'][4]['links'][1]['url']
    links = [l['url'] for b in book['items'] for l in b['links']]
    assert len(links) == 36 and all(')This' not in u and ')The' not in u for u in links)
    rapid = book['items'][2]
    assert rapid['links'][0]['url'] == 'https://insight.rapid7.com/login'
    uid = create_member(client, ['settings.manage'])
    with main.Session.begin() as db:
        db.get(User, uid).must_change_password = False
    with TestClient(main.app) as joiner:
        login(joiner, 'member')
        url = URL+'/'+rapid['id']
        assert joiner.put(url+'/access', json={'received': True, 'user_id': 'other'}).status_code == 422
        assert joiner.put(url+'/access', json={'received': True}).is_success
        assert joiner.put(url+'/access', json={'received': True}).is_success
        assert joiner.put(URL+'/guidelines/access', json={'received': True}).status_code == 404
        assert read(joiner)['received'] == 1 and read(client)['received'] == 0
        body = {**edit(rapid, purpose='Edited'), 'position': 1}
        assert joiner.put(url, json=body).status_code == joiner.post(URL, json=body).status_code == 403
        assert client.put(url, json=body).is_success
        assert client.put(url, json=body).status_code == 409
        with main.Session.begin() as db:
            runbook.seed(db)
            runbook.seed(db)
        assert len(read(client)['items']) == 19
        first = read(joiner)['items'][0]
        assert first['id'] == rapid['id'] and first['purpose'] == 'Edited' and first['received']
        assert not read(client)['items'][0]['received']
        assert client.put(url, json=edit(first, tracked=False)).is_success
        assert read(joiner)['total'] == 13 and not read(joiner)['received']
        assert client.put(url, json=edit(read(client)['items'][0], tracked=True)).is_success
        assert read(joiner)['received'] == 1
        assert joiner.put(url+'/access', json={'received': False}).is_success
        assert read(joiner)['received'] == 0


def test_insert_middle_and_link_validation(client):
    body = edit(read(client)['items'][6], title='New tool', links=[])
    assert client.post(URL, json=body).status_code == 201
    rows = read(client)['items']
    assert rows[6]['title'] == 'New tool' and rows[7]['id'] == 'servicenow'
    assert [r['position'] for r in rows] == list(range(1, 21))
    body['content']['links'] = [{'label': 'Unsafe', 'kind': 'Open tool', 'url': 'javascript:alert(1)'}]
    assert client.post(URL, json=body).status_code == 422
    client.cookies.clear()
    assert client.get(URL).status_code == 401
