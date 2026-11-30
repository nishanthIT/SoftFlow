from fastapi.testclient import TestClient
from sqlalchemy import select
from app import main,auth
from app.models import User,Ownership,OwnershipHistory,OwnershipRequest,Contribution,Notification,Subscription
from test_api import client
from test_auth import create_member,login

def request(client,name='host-a',kind='machines'):
    response=client.post('/api/requests',json={'kind':kind,'names':[name],'purpose':'Find accountable owner','priority':'High'})
    assert response.status_code==201,response.text
    return response.json()['items'][0]

def proposal(client,row,owner='Alice',version=0):
    response=client.post('/api/requests/'+row['id']+'/contributions',json={'owner_name':owner,'emails':['a@example.com'],'evidence':'Service ticket #123','registry_version':version})
    assert response.status_code==201,response.text
    return response.json()

def test_duplicate_subscription_conflicts_verification_notifications(client):
    row=request(client);again=request(client,name='HOST-A.')
    assert again['id']==row['id'] and not again['created']
    a=proposal(client,row);b=proposal(client,row,'Bob')
    path='/api/requests/'+row['id'];detail=client.get(path).json()
    assert detail['status']=='Pending Verification' and len(detail['contributions'])==2
    assert client.get('/api/ownership/machines').json()['total']==0
    payload={'contribution_id':a['id'],'request_version':1,'registry_version':0}
    assert client.post(path+'/verify',json=payload).status_code==409
    payload['request_version']=detail['version'];result=client.post(path+'/verify',json=payload)
    assert result.status_code==200,result.text
    assert result.json()['status']=='Resolved' and result.json()['registry']['owner_name']=='Alice'
    detail=client.get(path).json();assert [c['status'] for c in detail['contributions']]==['Accepted','Superseded']
    assert client.post(path+'/verify',json=payload).status_code==409
    notifications=client.get('/api/notifications').json()
    assert notifications['unread']==3
    last=next(n for n in notifications['items'] if 'resolved' in n['message'])
    assert client.post('/api/notifications/'+last['id']+'/read').status_code==204
    assert client.get('/api/notifications').json()['unread']==2
    history=client.get('/api/ownership/machines/'+detail['registry']['id']+'/history').json()['items'][0]
    assert history['contributor_name']=='fixture-admin' and history['action']=='verified_contribution'

def test_registry_change_detected_and_direct_verification_resolves(client):
    row=request(client);a=proposal(client,row)
    asset=client.post('/api/ownership/machines',json={'name':'host-a','owner_name':'Other','emails':['other@example.com'],'status':'Unverified','evidence':'CMDB'}).json()
    detail=client.get('/api/requests/'+row['id']).json()
    assert client.post('/api/requests/'+row['id']+'/verify',json={'contribution_id':a['id'],'request_version':detail['version'],'registry_version':0}).status_code==409
    assert client.post('/api/ownership/machines/'+asset['id']+'/verify',json={'version':asset['version']}).status_code==200
    assert client.get('/api/requests/'+row['id']).json()['status']=='Resolved'
    assert client.post('/api/requests',json={'kind':'machines','names':['host-a'],'purpose':'x'}).status_code==409

def test_rejection_and_atomic_bulk(client):
    row=request(client);a=proposal(client,row)
    detail=client.get('/api/requests/'+row['id']).json()
    assert client.post('/api/requests/'+row['id']+'/verify',json={'contribution_id':a['id'],'request_version':detail['version'],'registry_version':0,'accept':False}).status_code==200
    assert client.get('/api/requests/'+row['id']).json()['status']=='In Progress'
    assert client.post('/api/requests',json={'kind':'domains','names':['good.com','bad/host'],'purpose':'x'}).status_code==422
    assert client.get('/api/requests?q=good.com').json()['total']==0

def test_module_permissions_filter_requests_notifications_and_verification(client):
    machine=request(client);domain=request(client,'example.com','domains')
    uid=create_member(client,['requests.view','requests.create','requests.edit','machines.view','machines.edit','machines.create'],name='reader')
    with main.Session.begin() as db:db.get(User,uid).must_change_password=False
    with TestClient(main.app) as member:
        assert login(member,'reader').status_code==200
        assert member.get('/api/requests').json()['total']==1
        assert member.get('/api/requests/'+domain['id']).status_code==404
        assert member.post('/api/requests',json={'kind':'domains','names':['private.com'],'purpose':'x'}).status_code==403
        a=proposal(member,machine)
        detail=member.get('/api/requests/'+machine['id']).json()
        assert member.post('/api/requests/'+machine['id']+'/verify',json={'contribution_id':a['id'],'request_version':detail['version'],'registry_version':0}).status_code==403
        assert member.post('/api/ownership/machines',json={'name':'host-a','owner_name':'Mallory','emails':['mallory@example.com'],'status':'Confirmed','evidence':'claim'}).status_code==403
        with main.Session.begin() as db:db.get(User,uid).permission_overrides={'requests.view':True}
        assert member.get('/api/requests').json()['total']==0
        assert member.get('/api/notifications').json()['total']==0
    assert client.delete('/api/admin/users/'+uid).status_code==204
    detail=client.get('/api/requests/'+machine['id']).json()
    result=client.post('/api/requests/'+machine['id']+'/verify',json={'contribution_id':a['id'],'request_version':detail['version'],'registry_version':0})
    assert result.status_code==200,result.text
    hist=client.get('/api/ownership/machines/'+result.json()['registry']['id']+'/history').json()['items'][0]
    assert hist['contributor_name']=='reader' and hist['contributor_id']==uid
