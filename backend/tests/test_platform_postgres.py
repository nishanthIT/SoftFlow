"""Run with RETENTION_TEST_DATABASE_URL pointing to a disposable PostgreSQL DB."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from fastapi import HTTPException
from sqlalchemy import select,text
from alembic import command
from alembic.config import Config
from app import auth,ownership,team_requests,models
from app.models import User,Ownership,OwnershipRequest,Audit
from app.permissions import ALL
from app.config import settings
from test_retention_postgres import postgres


def actor_context(postgres):
    with postgres.begin() as db:
        user=db.scalar(select(User).where(User.username=='LAN workspace'));user.active=True;user.is_superadmin=True;user.must_change_password=False
        return {'id':user.id,'username':user.username,'permissions':sorted(ALL),'is_superadmin':True}

def test_simultaneous_ownership_edits_reject_stale_version(postgres):
    actor=actor_context(postgres)
    token=auth.actor_context.set(actor)
    try:row=ownership.create_asset('machines',ownership.AssetInput(name='race-host',emails=['original@example.com']))
    finally:auth.actor_context.reset(token)
    def edit(name):
        token=auth.actor_context.set(actor)
        try:return ownership.update_asset('machines',row['id'],ownership.AssetEdit(name='race-host',emails=[name.lower()+'@example.com'],status='Unverified',version=1))
        except HTTPException as e:return e.status_code
        finally:auth.actor_context.reset(token)
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(edit,['Alice','Bob']))
    assert sum(isinstance(r,dict) for r in results)==1 and 409 in results
    with postgres() as db:assert db.get(Ownership,row['id']).version==2

def test_simultaneous_duplicate_requests_subscribe_once(postgres):
    actor=actor_context(postgres)
    def create(_):
        token=auth.actor_context.set(actor)
        try:return team_requests.create_requests(team_requests.RequestInput(kind='domains',names=['EXAMPLE.COM.'],purpose='Find owner'))
        finally:auth.actor_context.reset(token)
    with ThreadPoolExecutor(max_workers=3) as pool:results=list(pool.map(create,range(3)))
    assert len({r['items'][0]['id'] for r in results})==1
    assert sum(r['items'][0]['created'] for r in results)==1
    with postgres() as db:assert len(list(db.scalars(select(OwnershipRequest))))==1

def test_auth_and_registry_migrations_preserve_legacy_rows_and_seed_once(postgres,monkeypatch):
    engine=postgres.kw['bind'];models.Base.metadata.drop_all(engine);monkeypatch.setattr(models,'engine',engine)
    config=Config();config.set_main_option('script_location',str(Path(__file__).resolve().parents[1]/'migrations'))
    command.upgrade(config,'0008')
    with engine.begin() as db:
        db.execute(text("INSERT INTO users (id,username,role) VALUES ('legacy','Historical analyst','admin')"))
        db.execute(text("INSERT INTO audit_logs (id,user_id,action,data,created_at) VALUES ('old','legacy','old.action','{}',CURRENT_TIMESTAMP)"))
    command.upgrade(config,'0014')
    with postgres.begin() as db:
        db.add(models.Role(id='reader', name='Reader', permissions=['scan.view']))
        db.flush()
        user=db.get(User,'legacy')
        user.role_id='reader'
        user.permission_overrides={'scan.view':False,'dashboard.view':True}
        db.add(models.GlobalCVE(id='CVE-2025-1000'))
        db.flush()
        db.execute(text("""INSERT INTO cve_work (cve_id,owner_id,owner_version,version,checks,workflow)
            VALUES ('CVE-2025-1000','legacy',1,4,'{"Rapid7":"Not covered"}','Advisory sent')"""))
    command.upgrade(config,'head');command.upgrade(config,'head')
    monkeypatch.setattr(settings,'super_admin_username','test-superadmin');monkeypatch.setattr(settings,'super_admin_password','test-migration-only-password')
    with postgres.begin() as db:auth.seed(db)
    with postgres.begin() as db:auth.seed(db)
    with postgres() as db:
        legacy=db.get(User,'legacy');assert not legacy.active and not legacy.password_hash
        assert db.get(models.Role,'reader').permissions==['cves.view','scan.view']
        assert legacy.permission_overrides=={'scan.view':False,'cves.view':False,'dashboard.view':True}
        assert auth.permissions(db,legacy)==['dashboard.view']
        work=db.get(models.CVEWork,'CVE-2025-1000')
        assert (work.exposure,work.workflow,work.owner_id,work.version)==('Not assessed','Advisory sent','legacy',4)
        assert work.checks=={'Rapid7':'Not covered'}
        assert db.get(Audit,'old').actor_name=='Historical analyst'
        roots=list(db.scalars(select(User).where(User.is_superadmin.is_(True))))
        assert len(roots)==1 and not roots[0].must_change_password
        assert auth.verify_password('test-migration-only-password',roots[0].password_hash)
        assert db.scalar(text('SELECT version_num FROM alembic_version'))=='0016'


def test_concurrent_imports_update_one_asset_with_complete_history(postgres):
    from app.models import OwnershipHistory
    actor=actor_context(postgres)
    def import_owner(email):
        token=auth.actor_context.set(actor)
        try:return ownership.import_items('machines',[ownership.AssetInput(name='import-race',emails=[email])])
        finally:auth.actor_context.reset(token)
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(import_owner,['first@example.com','second@example.com']))
    assert sum(r['created'] for r in results)==1 and sum(r['updated'] for r in results)==1
    with postgres() as db:
        rows=list(db.scalars(select(Ownership).where(Ownership.name=='import-race')))
        assert len(rows)==1 and rows[0].version==2
        history=list(db.scalars(select(OwnershipHistory).where(OwnershipHistory.ownership_id==rows[0].id).order_by(OwnershipHistory.created_at)))
        assert len(history)==2 and history[1].before['emails']==history[0].after['emails']
        assert history[1].after['emails']==rows[0].emails
