"""Isolate tests from the workstation's runtime and sandbox settings."""
import pytest
from app.config import settings

@pytest.fixture(autouse=True)
def isolated_runtime(monkeypatch):
    monkeypatch.setattr(settings,'app_env','development')
    monkeypatch.setattr(settings,'sandbox_enabled',True)
    monkeypatch.setattr(settings,'super_admin_username','')
    monkeypatch.setattr(settings,'super_admin_password','')
    monkeypatch.setattr(settings,'session_cookie_secure',False)

def sign_in_test_client(client):
    """Real stored session for scanner fixtures; auth flows have separate tests."""
    import secrets
    from datetime import timedelta
    from sqlalchemy import select
    from app import main,auth
    from app.models import User,AuthSession,now
    token,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    with main.Session.begin() as db:
        user=db.scalar(select(User).where(User.username=='fixture-admin'))
        if not user:
            user=User(username='fixture-admin',active=True,is_superadmin=True,must_change_password=False);db.add(user);db.flush()
        db.add(AuthSession(token_hash=auth.digest(token),csrf_hash=auth.digest(csrf),user_id=user.id,expires_at=now()+timedelta(hours=1)))
    client.cookies.set(auth.COOKIE,token);client.cookies.set(auth.CSRF,csrf)
    client.headers['X-CSRF-Token']=csrf
