from fastapi.testclient import TestClient
from sqlalchemy import select
from app import main
from app.models import User,Audit
from test_api import client
from test_auth import create_member,login
from test_team_requests import request

def test_dashboard_filtered_counts_and_audit_read_only(client):
    request(client,'asset-a');request(client,'example.com','domains')
    for kind,name in [('machines','asset-a'),('domains','example.com')]:assert client.post('/api/ownership/'+kind,json={'name':name,'emails':['poc@example.com'],'status':'Unknown'}).status_code==201
    uid=create_member(client,['dashboard.view','machines.view','requests.view'])
    with main.Session.begin() as db:db.get(User,uid).must_change_password=False
    with TestClient(main.app) as member:
        assert login(member,'member').status_code==200
        result=member.get('/api/dashboard').json()
        assert list(result['ownership'])==['machines']
        assert result['ownership']['machines']['unknown']==1 and result['requests']['open']==1
        assert all(a['kind']=='machines' for a in result['activity'])
        assert member.get('/api/audit').status_code==403
        assert member.get('/api/audit/export').status_code==403
    logs=client.get('/api/audit?action=ownership.created&actor=fixture-admin').json()
    assert logs['total']==2 and all(r['actor_name']=='fixture-admin' for r in logs['items'])
    assert client.get('/api/audit/export?action=ownership.created').status_code==200
    assert client.delete('/api/audit/'+logs['items'][0]['id']).status_code==403
