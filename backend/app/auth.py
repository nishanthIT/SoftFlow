"""Admin-created accounts, opaque server-side sessions and live permission checks."""
import hashlib
import hmac
import re
import secrets
from contextvars import ContextVar
from datetime import timedelta
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, delete, func, or_
from sqlalchemy.exc import IntegrityError
from .config import settings
from .models import User, Role, PermissionModule, AuthSession, LoginLimit, Audit, now
from .permissions import MODULES, ALL, route_permissions
from .retention import utc

router=APIRouter(prefix='/api',tags=['Accounts and permissions'])
actor_context=ContextVar('security_actor',default=None)
COOKIE='security_session'
CSRF='security_csrf'
def session_factory():
    from .main import Session
    return Session
def digest(value): return hashlib.sha256(value.encode()).hexdigest()
def username(value):
    value=value.strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_.@-]{2,127}',value):raise HTTPException(422,'Username must be 3–128 letters, numbers, dots, underscores, @ or hyphens')
    return value
def validate_password(value):
    if not 12<=len(value)<=256:raise HTTPException(422,'Use a password between 12 and 256 characters')
def hash_password(value):
    validate_password(value)
    salt=secrets.token_hex(16)
    value_hash=hashlib.scrypt(value.encode(),salt=bytes.fromhex(salt),n=32768,r=8,p=3,maxmem=128*1024*1024).hex()
    return 'scrypt$32768$8$3$'+salt+'$'+value_hash
def verify_password(value,encoded):
    try:
        kind,n,r,p,salt,expected=encoded.split('$')
        if kind!='scrypt' or (int(n),int(r),int(p))!=(32768,8,3):return False
        actual=hashlib.scrypt(value.encode(),salt=bytes.fromhex(salt),n=int(n),r=int(r),p=int(p),maxmem=128*1024*1024).hex()
        return hmac.compare_digest(actual,expected)
    except (ValueError,TypeError,AttributeError):return False
DUMMY_HASH='scrypt$32768$8$3$'+'00'*16+'$'+'00'*64

def audit(db,action,data=None,actor=None):
    actor=actor if actor is not None else actor_context.get()
    db.add(Audit(user_id=actor.get('id') if actor else None,actor_name=actor.get('username') if actor else None,action=action,data=data or {}))

def permissions(db,user):
    if user.is_superadmin:return sorted(ALL)
    role=db.get(Role,user.role_id) if user.role_id else None
    grants=set(role.permissions if role else []) & ALL
    for key,allow in (user.permission_overrides or {}).items():
        if key in ALL:
            if allow:grants.add(key)
            else:grants.discard(key)
    return sorted(grants)
def public_user(db,user,admin=False):
    result={'id':user.id,'username':user.username,'active':user.active,'is_superadmin':user.is_superadmin,
            'must_change_password':user.must_change_password and not user.is_superadmin,'permissions':permissions(db,user),'role_id':user.role_id,
            'deleted_at':user.deleted_at}
    if admin:result.update(permission_overrides=user.permission_overrides,created_at=user.created_at,updated_at=user.updated_at)
    return result
def seed(db):
    # Serialize startup across API instances without relying on a process lock.
    if db.bind.dialect.name=='postgresql':
        from sqlalchemy import text
        db.execute(text('SELECT pg_advisory_xact_lock(83246019)'))
    for key,(label,actions) in MODULES.items():
        row=db.get(PermissionModule,key)
        if row:row.label=label;row.actions=actions
        else:db.add(PermissionModule(key=key,label=label,actions=actions))
    user=db.scalar(select(User).where(User.is_superadmin.is_(True)).with_for_update())
    if not settings.super_admin_username or not settings.super_admin_password:
        if settings.app_env=='production':raise RuntimeError('Configure SUPER_ADMIN_USERNAME and SUPER_ADMIN_PASSWORD before starting')
        return
    if 'CHANGE_ME' in settings.super_admin_password:raise RuntimeError('Replace the placeholder SUPER_ADMIN_PASSWORD before starting')
    validate_password(settings.super_admin_password)
    name=username(settings.super_admin_username)
    if user:
        if user.username!=name:raise RuntimeError('SUPER_ADMIN_USERNAME must match the existing superadmin account')
        password_changed=not verify_password(settings.super_admin_password,user.password_hash)
        requirement_removed=user.must_change_password
        if password_changed:
            user.password_hash=hash_password(settings.super_admin_password)
            revoke(db,user.id)
        if password_changed or requirement_removed:
            user.must_change_password=False;user.updated_at=now()
            audit(db,'auth.superadmin_credentials_synced',{'user_id':user.id,'password_changed':password_changed,
                'first_password_requirement_removed':requirement_removed},actor={'id':user.id,'username':user.username})
        return
    if db.scalar(select(User.id).where(func.lower(User.username)==name)):
        raise RuntimeError('SUPER_ADMIN_USERNAME conflicts with an existing historical account; choose a distinct username')
    user=User(username=name,role='superadmin',password_hash=hash_password(settings.super_admin_password),active=True,is_superadmin=True,must_change_password=False)
    db.add(user);db.flush();audit(db,'auth.superadmin_seeded',{'user_id':user.id},actor={'id':user.id,'username':name})

def authenticate(request,check_csrf=True,touch=True):
    token=request.cookies.get(COOKIE,'')
    if not token or len(token)>256:raise HTTPException(401,'Sign in required')
    with session_factory().begin() as db:
        session=db.get(AuthSession,digest(token))
        if not session or utc(session.expires_at)<=now() or utc(session.last_seen_at)+timedelta(minutes=settings.session_idle_minutes)<=now():
            raise HTTPException(401,'Session expired; sign in again')
        user=db.get(User,session.user_id)
        if not user or not user.active or user.deleted_at:raise HTTPException(401,'Session revoked')
        if check_csrf and request.method not in ('GET','HEAD','OPTIONS'):
            csrf=request.headers.get('x-csrf-token','')
            if not csrf or not hmac.compare_digest(digest(csrf),session.csrf_hash):raise HTTPException(403,'CSRF validation failed')
        if touch and (now()-utc(session.last_seen_at)).total_seconds()>60:session.last_seen_at=now()
        return public_user(db,user)

def authorize(request):
    user=authenticate(request)
    request.state.actor=user
    allowed=route_permissions(request.url.path,request.method)
    if allowed is None:raise HTTPException(403,'This API is not registered for access')
    if user['must_change_password'] and request.url.path not in ('/api/auth/session','/api/auth/password','/api/auth/logout'):
        raise HTTPException(403,'Change your initial password before continuing')
    if not set(allowed)<=set(user['permissions']):raise HTTPException(403,'Permission denied')
    # Staged uploads are private to their submitting user, even when scans are team-visible.
    match=re.fullmatch(r'/api/uploads/([^/]+)(?:/.*)?',request.url.path)
    if match and not user['is_superadmin']:
        from .models import Upload
        with session_factory()() as db:
            row=db.get(Upload,match[1])
            if row and row.user_id!=user['id']:raise HTTPException(404,'Upload not found')
    return user

def require(permission):
    actor=actor_context.get()
    if not actor or permission not in actor['permissions']:raise HTTPException(403,'Permission denied')
    return actor
def revoke(db,identifier):db.execute(delete(AuthSession).where(AuthSession.user_id==identifier))

def rate_limit(db,keys):
    limited=False
    for key,maximum in keys:
        row=db.scalar(select(LoginLimit).where(LoginLimit.key==key).with_for_update())
        if row is None:
            try:
                with db.begin_nested():
                    row=LoginLimit(key=key,attempts=0,window_at=now());db.add(row);db.flush()
            except IntegrityError:row=db.scalar(select(LoginLimit).where(LoginLimit.key==key).with_for_update())
        if utc(row.window_at)+timedelta(minutes=15)<=now():row.attempts=0;row.window_at=now()
        if row.attempts>=maximum:limited=True
        else:row.attempts+=1
    return limited

class Input(BaseModel):
    model_config=ConfigDict(extra='forbid')
class Login(Input):
    username:str=Field(min_length=1,max_length=128)
    password:str=Field(min_length=1,max_length=256)
class Password(Input):
    current_password:str=Field(min_length=1,max_length=256)
    new_password:str=Field(min_length=12,max_length=256)

def issue_session(db,user,response):
    token,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
    db.add(AuthSession(token_hash=digest(token),csrf_hash=digest(csrf),user_id=user.id,expires_at=now()+timedelta(hours=settings.session_hours)))
    kwargs={'secure':settings.session_cookie_secure,'samesite':'strict','path':'/','max_age':settings.session_hours*3600}
    response.set_cookie(COOKIE,token,httponly=True,**kwargs)
    response.set_cookie(CSRF,csrf,httponly=False,**kwargs)
    return {'user':public_user(db,user),'csrf_token':csrf}

@router.post('/auth/login')
def login(body:Login,request:Request,response:Response):
    name=body.username.strip().lower();ip=request.client.host if request.client else 'unknown'
    # Forwarded IP headers are not trusted; throttling remains safe behind the proxy.
    with session_factory().begin() as db:
        # Check the bounded IP bucket before allocating an arbitrary account bucket.
        limited=rate_limit(db,[(digest('ip:'+ip),settings.login_max_attempts*10)])
        if not limited:limited=rate_limit(db,[(digest('account:'+name),settings.login_max_attempts)])
        if limited:audit(db,'auth.login_rate_limited',{'account':name})
    if limited:raise HTTPException(429,'Too many login attempts; retry in 15 minutes',headers={'Retry-After':'900'})
    failed=False
    with session_factory().begin() as db:
        user=db.scalar(select(User).where(func.lower(User.username)==name).with_for_update())
        valid=verify_password(body.password,user.password_hash if user and user.password_hash else DUMMY_HASH)
        if not user or not valid or not user.active or user.deleted_at:
            audit(db,'auth.login_failed',{'account':name});failed=True
        else:
            old=request.cookies.get(COOKIE)
            if old:db.execute(delete(AuthSession).where(AuthSession.token_hash==digest(old)))
            db.execute(delete(AuthSession).where(AuthSession.expires_at<now()))
            result=issue_session(db,user,response)
            audit(db,'auth.login',actor={'id':user.id,'username':user.username})
    if failed:raise HTTPException(401,'Invalid username or password')
    return result

@router.get('/auth/session')
def current_session(request:Request):return {'user':request.state.actor,'csrf_token':request.cookies.get(CSRF,'')}

@router.post('/auth/logout',status_code=204)
def logout(request:Request,response:Response):
    with session_factory().begin() as db:
        db.execute(delete(AuthSession).where(AuthSession.token_hash==digest(request.cookies.get(COOKIE,''))))
        audit(db,'auth.logout')
    response.delete_cookie(COOKIE,path='/');response.delete_cookie(CSRF,path='/')

@router.post('/auth/password')
def change_password(body:Password,response:Response):
    actor=actor_context.get()
    if actor['is_superadmin']:
        raise HTTPException(403,'Superadmin password is managed by SUPER_ADMIN_PASSWORD in .env. Update it there and restart the app.')
    with session_factory().begin() as db:
        user=db.scalar(select(User).where(User.id==actor['id']).with_for_update())
        limited=rate_limit(db,[(digest('password:'+user.id),settings.login_max_attempts)])
        valid=not limited and verify_password(body.current_password,user.password_hash)
        if not valid:audit(db,'auth.password_change_failed')
    if limited:raise HTTPException(429,'Too many password attempts; retry in 15 minutes')
    if not valid:raise HTTPException(400,'Current password is incorrect')
    if body.current_password==body.new_password:raise HTTPException(422,'Choose a different password')
    new_hash=hash_password(body.new_password)
    with session_factory().begin() as db:
        user=db.scalar(select(User).where(User.id==actor['id']).with_for_update())
        # A concurrent admin reset invalidates this authenticated password change.
        if not verify_password(body.current_password,user.password_hash):raise HTTPException(409,'Password changed concurrently; sign in again')
        user.password_hash=new_hash;user.must_change_password=False;user.updated_at=now();revoke(db,user.id)
        audit(db,'auth.password_changed')
        return issue_session(db,user,response)

@router.get('/modules')
def modules():return [{'key':key,'label':label,'actions':actions} for key,(label,actions) in MODULES.items()]

class UserCreate(Input):
    username:str
    password:str=Field(min_length=12,max_length=256)
    role_id:str|None=None
    permission_overrides:dict[str,bool]=Field(default_factory=dict)
class UserUpdate(Input):
    active:bool|None=None
    role_id:str|None=None
    permission_overrides:dict[str,bool]|None=None
class ResetPassword(Input):
    password:str=Field(min_length=12,max_length=256)
class RoleInput(Input):
    name:str=Field(min_length=1,max_length=80)
    permissions:list[str]=Field(max_length=200)
    version:int|None=None

def validate_grants(db,role_id,overrides):
    if not set(overrides)<=ALL:raise HTTPException(422,'Unknown permission')
    role=db.get(Role,role_id) if role_id else None
    if role_id and not role:raise HTTPException(422,'Role not found')
    actor=actor_context.get()
    grants=set(role.permissions if role else [])|{key for key,allow in overrides.items() if allow}
    if not grants<=set(actor['permissions']):raise HTTPException(403,'Cannot grant permissions you do not hold')
def target_user(db,identifier):
    user=db.scalar(select(User).where(User.id==identifier).with_for_update())
    if not user or user.deleted_at:raise HTTPException(404,'User not found')
    actor=actor_context.get()
    if user.is_superadmin or user.id==actor['id']:raise HTTPException(403,'Super-admin privileges and your own account cannot be changed here')
    if not set(permissions(db,user))<=set(actor['permissions']):raise HTTPException(403,'Cannot administer a more privileged user')
    return user

@router.get('/admin/users')
def users(q:str='',offset:int=0,limit:int=50):
    with session_factory()() as db:
        query=select(User).where(User.deleted_at.is_(None))
        if q:query=query.where(User.username.ilike('%'+q[:128]+'%'))
        return {'items':[public_user(db,u,True) for u in db.scalars(query.order_by(User.username).offset(max(0,offset)).limit(max(1,min(limit,100))))],
                'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@router.post('/admin/users',status_code=201)
def create_user(body:UserCreate):
    name=username(body.username);hashed=hash_password(body.password)
    try:
        with session_factory().begin() as db:
            validate_grants(db,body.role_id,body.permission_overrides)
            if db.scalar(select(User.id).where(func.lower(User.username)==name)):raise HTTPException(409,'Username already exists or is retained for history')
            user=User(username=name,role='member',password_hash=hashed,active=True,must_change_password=True,role_id=body.role_id,permission_overrides=body.permission_overrides)
            db.add(user);db.flush();audit(db,'users.created',{'user_id':user.id,'username':name,'role_id':body.role_id,'permission_overrides':body.permission_overrides})
            return public_user(db,user,True)
    except IntegrityError:raise HTTPException(409,'Username already exists')

@router.patch('/admin/users/{identifier}')
def update_user(identifier:str,body:UserUpdate):
    with session_factory().begin() as db:
        user=target_user(db,identifier)
        role_id=body.role_id if 'role_id' in body.model_fields_set else user.role_id
        overrides=body.permission_overrides if body.permission_overrides is not None else user.permission_overrides
        validate_grants(db,role_id,overrides)
        before=public_user(db,user,True)
        user.role_id=role_id;user.permission_overrides=overrides
        if body.active is not None:user.active=body.active
        user.updated_at=now();revoke(db,user.id)
        audit(db,'users.updated',{'user_id':user.id,'before':{'active':before['active'],'role_id':before['role_id'],'permission_overrides':before['permission_overrides']},'after':body.model_dump(exclude_unset=True)})
        return public_user(db,user,True)

@router.delete('/admin/users/{identifier}',status_code=204)
def delete_user(identifier:str):
    with session_factory().begin() as db:
        user=target_user(db,identifier);user.deleted_at=now();user.active=False;user.password_hash=None;user.updated_at=now()
        revoke(db,user.id);audit(db,'users.deleted',{'user_id':user.id,'username':user.username})

@router.post('/admin/users/{identifier}/password',status_code=204)
def reset_password(identifier:str,body:ResetPassword):
    with session_factory().begin() as db:
        user=target_user(db,identifier);user.password_hash=hash_password(body.password);user.must_change_password=True;user.updated_at=now()
        revoke(db,user.id);audit(db,'users.password_reset',{'user_id':user.id})

@router.post('/admin/users/{identifier}/sessions/revoke',status_code=204)
def revoke_sessions(identifier:str):
    with session_factory().begin() as db:
        user=target_user(db,identifier);revoke(db,user.id);audit(db,'users.sessions_revoked',{'user_id':user.id})

@router.get('/admin/roles')
def roles():
    with session_factory()() as db:return [{'id':r.id,'name':r.name,'permissions':r.permissions,'version':r.version} for r in db.scalars(select(Role).order_by(Role.name))]

def edit_role(db,identifier):
    role=db.scalar(select(Role).where(Role.id==identifier).with_for_update())
    if not role:raise HTTPException(404,'Role not found')
    actor=actor_context.get()
    if not actor['is_superadmin']:
        if role.id==actor['role_id'] or not set(role.permissions)<=set(actor['permissions']):raise HTTPException(403,'Cannot edit this role')
        for user in db.scalars(select(User).where(User.role_id==identifier)):
            if user.is_superadmin or not set(permissions(db,user))<=set(actor['permissions']):raise HTTPException(403,'Role is assigned to a more privileged user')
    return role

def save_role(body,identifier=None):
    if not body.name.strip():raise HTTPException(422,'Role name is required')
    if not set(body.permissions)<=ALL:raise HTTPException(422,'Unknown permission')
    if not set(body.permissions)<=set(actor_context.get()['permissions']):raise HTTPException(403,'Cannot grant permissions you do not hold')
    try:
        with session_factory().begin() as db:
            role=edit_role(db,identifier) if identifier else Role(name=body.name.strip(),permissions=[],version=0)
            if identifier and body.version!=role.version:raise HTTPException(409,'Role changed; reload before editing')
            before={'name':role.name,'permissions':role.permissions}
            role.name=body.name.strip();role.permissions=sorted(set(body.permissions));role.version+=1;db.add(role);db.flush()
            audit(db,'roles.updated' if identifier else 'roles.created',{'role_id':role.id,'before':before,'after':{'name':role.name,'permissions':role.permissions}})
            return {'id':role.id,'name':role.name,'permissions':role.permissions,'version':role.version}
    except IntegrityError:raise HTTPException(409,'Role name already exists')

@router.post('/admin/roles',status_code=201)
def create_role(body:RoleInput):return save_role(body)
@router.patch('/admin/roles/{identifier}')
def update_role(identifier:str,body:RoleInput):return save_role(body,identifier)
@router.delete('/admin/roles/{identifier}',status_code=204)
def delete_role(identifier:str):
    with session_factory().begin() as db:
        role=edit_role(db,identifier)
        if db.scalar(select(User.id).where(User.role_id==identifier).limit(1)):raise HTTPException(409,'Reassign users before deleting the role')
        audit(db,'roles.deleted',{'role_id':role.id,'name':role.name});db.delete(role)
