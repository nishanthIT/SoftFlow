"""Real password/session flows, permission boundaries and legacy attribution."""
from datetime import timedelta
from fastapi.testclient import TestClient
from sqlalchemy import select
from app import main,auth
from app.config import settings
from app.models import User,AuthSession,Audit,Role,Job,now
from test_api import client,pe

PASSWORD='fixture-password-123!'
NEW_PASSWORD='changed-fixture-password-456!'

def login(client,name,password=PASSWORD):
    response=client.post('/api/auth/login',json={'username':name,'password':password})
    if response.status_code==200:client.headers['X-CSRF-Token']=response.json()['csrf_token']
    return response

def create_member(client,grants=None,name='member'):
    response=client.post('/api/admin/users',json={'username':name,'password':PASSWORD,'permission_overrides':{p:True for p in grants or []}})
    assert response.status_code==201,response.text
    return response.json()['id']

def test_unauthorized_routes_and_registration(client):
    with TestClient(main.app) as anonymous:
        for path in ('/api/samples','/api/settings','/api/admin','/api/docs','/api/openapi.json','/health/providers','/api/ssl-checks'):
            assert anonymous.get(path).status_code==401,path
        assert anonymous.post('/api/auth/register',json={'username':'bad'}).status_code!=200
        assert anonymous.post('/api/samples',files={'file':('a.exe',pe())}).status_code==401
    assert client.get('/api/unregistered-future-module').status_code==403

def test_seed_idempotent_and_superadmin_does_not_require_password_change(client,monkeypatch):
    monkeypatch.setattr(settings,'super_admin_username','bootstrap')
    monkeypatch.setattr(settings,'super_admin_password',PASSWORD)
    with main.Session.begin() as db:
        user=db.scalar(select(User).where(User.username=='fixture-admin'));user.is_superadmin=False
        auth.seed(db)
    with main.Session.begin() as db:
        user=db.scalar(select(User).where(User.username=='bootstrap'))
        assert user.active and user.is_superadmin and not user.must_change_password
        assert user.password_hash!=PASSWORD and auth.verify_password(PASSWORD,user.password_hash)
        original=user.password_hash;auth.seed(db)
        assert user.password_hash==original

def test_forced_password_change_session_rotation_and_csrf(client):
    identifier=create_member(client,['scan.view'])
    with TestClient(main.app) as member:
        response=login(member,'member');assert response.status_code==200
        old=member.cookies.get(auth.COOKIE)
        assert response.json()['user']['must_change_password']
        assert member.get('/api/samples').status_code==403
        saved=member.headers.pop('X-CSRF-Token')
        assert member.post('/api/auth/password',json={'current_password':PASSWORD,'new_password':NEW_PASSWORD}).status_code==403
        member.headers['X-CSRF-Token']=saved
        change=member.post('/api/auth/password',json={'current_password':PASSWORD,'new_password':NEW_PASSWORD})
        assert change.status_code==200 and member.cookies.get(auth.COOKIE)!=old
        member.headers['X-CSRF-Token']=change.json()['csrf_token']
        assert member.get('/api/samples').status_code==200
        assert member.post('/api/samples',files={'file':('fixture.exe',pe())}).status_code==403
        assert member.get('/api/admin/users').status_code==403
        assert member.post('/api/auth/logout').status_code==204
        assert member.get('/api/samples').status_code==401
    with main.Session() as db:
        assert not db.get(AuthSession,auth.digest(old))
        assert auth.verify_password(NEW_PASSWORD,db.get(User,identifier).password_hash)

def test_rate_limit_and_cookie_security(client,monkeypatch):
    create_member(client)
    monkeypatch.setattr(settings,'login_max_attempts',3)
    with TestClient(main.app) as member:
        for _ in range(3):assert login(member,'member','wrong').status_code==401
        assert login(member,'member').status_code==429
    monkeypatch.setattr(settings,'session_cookie_secure',True)
    create_member(client,name='another')
    with TestClient(main.app,base_url='https://testserver') as member:
        response=login(member,'another')
        cookie=response.headers.get_list('set-cookie')[0].lower()
        assert 'secure' in cookie and 'httponly' in cookie and 'samesite=strict' in cookie

def test_roles_overrides_revocation_and_deleted_attribution(client):
    role=client.post('/api/admin/roles',json={'name':'Reader','permissions':['scan.view','ssl.view']}).json()
    identifier=create_member(client,['scan.view'])
    client.patch('/api/admin/users/'+identifier,json={'role_id':role['id'],'permission_overrides':{'ssl.view':False}})
    with main.Session.begin() as db:db.get(User,identifier).must_change_password=False
    with TestClient(main.app) as member:
        assert login(member,'member').status_code==200
        assert member.get('/api/samples').status_code==200 and member.get('/api/ssl-checks').status_code==403
        assert client.patch('/api/admin/roles/'+role['id'],json={'name':'Reader','permissions':['ssl.view'],'version':role['version']}).status_code==200
        assert member.get('/api/samples').status_code==403
        assert client.post('/api/admin/users/'+identifier+'/sessions/revoke').status_code==204
        assert member.get('/api/auth/session').status_code==401
        assert login(member,'member').status_code==200
        assert client.delete('/api/admin/users/'+identifier).status_code==204
        assert member.get('/api/auth/session').status_code==401
        assert login(member,'member').status_code==401
    with main.Session() as db:
        assert db.get(User,identifier).deleted_at and db.get(User,identifier).username=='member'
        assert db.scalar(select(Audit).where(Audit.action=='users.deleted')).data['user_id']==identifier
    assert PASSWORD not in client.get('/api/admin').text and 'password_hash' not in client.get('/api/admin').text

def test_superadmin_and_self_privileges_protected(client):
    user=client.get('/api/auth/session').json()['user']
    assert client.patch('/api/admin/users/'+user['id'],json={'active':False}).status_code==403
    assert client.delete('/api/admin/users/'+user['id']).status_code==403
    assert client.post('/api/admin/users',json={'username':'escalate','password':PASSWORD,'is_superadmin':True}).status_code==422
    identifier=create_member(client,['users.view','users.create','roles.view','roles.create'])
    with main.Session.begin() as db:db.get(User,identifier).must_change_password=False
    with TestClient(main.app) as member:
        login(member,'member')
        assert member.post('/api/admin/users',json={'username':'morepower','password':PASSWORD,'permission_overrides':{'scan.manage':True}}).status_code==403
        assert member.post('/api/admin/roles',json={'name':'Power','permissions':['audit.view']}).status_code==403

def test_scans_capture_authenticated_actor_and_preserve_legacy(client):
    identifier=client.post('/api/samples',files={'file':('fixture.exe',pe())}).json()['analysis_id']
    with main.Session() as db:
        user=db.get(User,db.get(Job,identifier).user_id)
        assert user.username=='fixture-admin'
        assert db.scalar(select(User).where(User.username=='LAN workspace')) is not None


def test_existing_superadmin_requirement_removed_without_session_churn(client,monkeypatch):
    monkeypatch.setattr(settings,'super_admin_username','fixture-admin')
    monkeypatch.setattr(settings,'super_admin_password',PASSWORD)
    with main.Session.begin() as db:
        user=db.scalar(select(User).where(User.username=='fixture-admin'))
        user.password_hash=auth.hash_password(PASSWORD);user.must_change_password=True
        original=user.password_hash
        auth.seed(db)
        assert user.password_hash==original and not user.must_change_password
    session=client.get('/api/auth/session')
    assert session.status_code==200 and not session.json()['user']['must_change_password']
    assert client.get('/api/dashboard').status_code==200
    assert client.post('/api/auth/password',json={'current_password':PASSWORD,'new_password':NEW_PASSWORD}).status_code==403
    with main.Session() as db:
        user=db.scalar(select(User).where(User.username=='fixture-admin'))
        assert user.password_hash==original
        event=db.scalar(select(Audit).where(Audit.action=='auth.superadmin_credentials_synced'))
        assert event.data['first_password_requirement_removed'] and not event.data['password_changed']
        assert PASSWORD not in str(event.data)


def test_environment_password_rotation_revokes_only_superadmin_sessions(client,monkeypatch):
    member_id=create_member(client,['scan.view'])
    monkeypatch.setattr(settings,'super_admin_username','fixture-admin')
    monkeypatch.setattr(settings,'super_admin_password',PASSWORD)
    with main.Session.begin() as db:auth.seed(db)
    with TestClient(main.app) as root,TestClient(main.app) as member:
        response=login(root,'fixture-admin');assert response.status_code==200
        assert not response.json()['user']['must_change_password']
        assert root.get('/api/dashboard').status_code==200
        assert login(member,'member').status_code==200
        with main.Session() as db:member_hash=db.get(User,member_id).password_hash
        monkeypatch.setattr(settings,'super_admin_password',NEW_PASSWORD)
        with main.Session.begin() as db:auth.seed(db)
        assert root.get('/api/auth/session').status_code==401
        assert login(root,'fixture-admin',PASSWORD).status_code==401
        assert login(root,'fixture-admin',NEW_PASSWORD).status_code==200
        assert root.post('/api/auth/password',json={'current_password':NEW_PASSWORD,'new_password':PASSWORD}).status_code==403
        assert member.get('/api/auth/session').status_code==200
        assert member.get('/api/auth/session').json()['user']['must_change_password']
        with main.Session.begin() as db:
            root_user=db.scalar(select(User).where(User.is_superadmin.is_(True)))
            original=root_user.password_hash;auth.seed(db)
            assert root_user.password_hash==original
            assert db.get(User,member_id).password_hash==member_hash
        assert root.get('/api/auth/session').status_code==200
        assert NEW_PASSWORD not in root.get('/api/audit').text


def test_production_superadmin_requires_environment_password_even_when_seeded(client,monkeypatch):
    import pytest
    monkeypatch.setattr(settings,'app_env','production')
    with main.Session.begin() as db:
        with pytest.raises(RuntimeError,match='Configure SUPER_ADMIN_USERNAME and SUPER_ADMIN_PASSWORD'):auth.seed(db)
