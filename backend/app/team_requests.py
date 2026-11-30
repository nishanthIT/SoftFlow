"""Team ownership discovery: proposals never overwrite verified ownership silently."""
from datetime import datetime
from typing import Literal
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select, func, or_
from sqlalchemy.exc import IntegrityError
from . import auth
from .models import Ownership,OwnershipRequest,Contribution,Subscription,Notification,User,now
from .ownership import Kind,AssetInput,normalize_name,lock_name,find_asset,new_asset,record_change,row_data
from .retention import utc

router=APIRouter(prefix='/api',tags=['Ask the Team'])

def visible_kinds():return [k for k in ('machines','domains') if k+'.view' in auth.actor_context.get()['permissions']]
def access_kind(kind):auth.require(kind+'.view')
def get_request(db,identifier,locked=False):
    row=db.get(OwnershipRequest,identifier)
    if not row or row.kind not in visible_kinds():raise HTTPException(404,'Request not found')
    if locked:
        lock_name(db,row.kind,row.name);db.refresh(row,with_for_update=True)
    return row

def subscribe(db,row,user_id):
    if not db.get(Subscription,(row.id,user_id)):
        try:
            with db.begin_nested():db.add(Subscription(request_id=row.id,user_id=user_id));db.flush()
        except IntegrityError:pass

def notify(db,row,message):
    for user_id in db.scalars(select(Subscription.user_id).where(Subscription.request_id==row.id)):
        user=db.get(User,user_id)
        if user and user.active and not user.deleted_at:
            db.add(Notification(user_id=user_id,request_id=row.id,message=message[:500]))

def resolve_asset(db,asset):
    """Called under the asset-name lock, in the registry change transaction."""
    request=db.scalar(select(OwnershipRequest).where(OwnershipRequest.active_key==asset.kind+':'+asset.name).with_for_update())
    if not request:return
    request.status='Resolved';request.active_key=None;request.resolved_at=now();request.updated_at=now();request.version+=1
    for pending in db.scalars(select(Contribution).where(Contribution.request_id==request.id,Contribution.status=='Pending')):pending.status='Superseded'
    notify(db,request,f'Ownership verified for {asset.name}. Your request is resolved.')
    auth.audit(db,'requests.resolved',{'request_id':request.id,'ownership_id':asset.id,'name':asset.name,'kind':asset.kind})

class Input(BaseModel):model_config=ConfigDict(extra='forbid')
class RequestInput(Input):
    kind:Kind
    names:list[str]=Field(min_length=1,max_length=100)
    purpose:str=Field(min_length=1,max_length=1000)
    priority:Literal['Low','Normal','High','Urgent']='Normal'
    deadline:datetime|None=None
    notes:str=Field(default='',max_length=4000)
    @field_validator('purpose')
    @classmethod
    def nonempty(cls,value):
        if not value.strip():raise ValueError('Purpose is required')
        return value.strip()
    @field_validator('deadline')
    @classmethod
    def aware(cls,value):
        if value and value.tzinfo is None:raise ValueError('Deadline must include a timezone')
        return value
class RequestEdit(Input):
    version:int=Field(ge=1)
    status:Literal['Open','In Progress','Pending Verification']
class Proposal(Input):
    owner_name:str=Field(default='',max_length=200)
    emails:list[str]=Field(default_factory=list,max_length=20)
    evidence:str=Field(default='',max_length=4000)
    comment:str=Field(default='',max_length=4000)
    registry_version:int=Field(ge=0)
    @field_validator('emails')
    @classmethod
    def emails_valid(cls,value):return AssetInput.valid_emails(value)
class Verification(Input):
    contribution_id:str
    request_version:int=Field(ge=1)
    registry_version:int=Field(ge=0)
    accept:bool=True

def request_query(q='',status=None,mine=False):
    query=select(OwnershipRequest).where(OwnershipRequest.kind.in_(visible_kinds()))
    if q:query=query.where(or_(OwnershipRequest.name.contains(q.strip().lower()[:253],autoescape=True),OwnershipRequest.purpose.contains(q[:200],autoescape=True)))
    if status:query=query.where(OwnershipRequest.status==status)
    if mine:query=query.where(OwnershipRequest.requester_id==auth.actor_context.get()['id'])
    return query

@router.get('/requests')
def requests(q:str='',status:Literal['Open','In Progress','Pending Verification','Resolved']|None=None,mine:bool=False,offset:int=Query(0,ge=0),limit:int=Query(30,ge=1,le=100)):
    with auth.session_factory()() as db:
        query=request_query(q,status,mine)
        return {'items':[row_data(r) for r in db.scalars(query.order_by(OwnershipRequest.created_at.desc(),OwnershipRequest.id).offset(offset).limit(limit))],
                'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@router.post('/requests',status_code=201)
def create_requests(body:RequestInput):
    access_kind(body.kind);names=sorted({normalize_name(body.kind,name) for name in body.names});actor=auth.actor_context.get()
    with auth.session_factory().begin() as db:
        result=[]
        for name in names:
            lock_name(db,body.kind,name)
            asset=find_asset(db,body.kind,name)
            if asset and not asset.deleted_at and asset.status=='Confirmed':raise HTTPException(409,'Ownership is already confirmed for '+name+'; review the registry')
            row=db.scalar(select(OwnershipRequest).where(OwnershipRequest.active_key==body.kind+':'+name))
            created=not row
            if not row:
                try:
                    with db.begin_nested():
                        row=OwnershipRequest(kind=body.kind,name=name,active_key=body.kind+':'+name,purpose=body.purpose,priority=body.priority,
                            deadline=body.deadline,notes=body.notes,requester_id=actor['id'],requester_name=actor['username'])
                        db.add(row);db.flush()
                except IntegrityError:
                    row=db.scalar(select(OwnershipRequest).where(OwnershipRequest.active_key==body.kind+':'+name));created=False
                    if not row:raise HTTPException(409,'Request changed concurrently; retry')
            subscribe(db,row,actor['id'])
            auth.audit(db,'requests.created' if created else 'requests.subscribed',{'request_id':row.id,'kind':row.kind,'name':name})
            result.append({**row_data(row),'created':created})
        return {'items':result,'total':len(result)}

@router.get('/requests/{identifier}')
def detail(identifier:str):
    with auth.session_factory()() as db:
        row=get_request(db,identifier)
        asset=db.scalar(select(Ownership).where(Ownership.kind==row.kind,Ownership.name==row.name))
        return {**row_data(row),'registry':row_data(asset) if asset else None,
            'contributions':[row_data(c) for c in db.scalars(select(Contribution).where(Contribution.request_id==identifier).order_by(Contribution.created_at))],
            'subscribed':bool(db.get(Subscription,(identifier,auth.actor_context.get()['id'])))}

@router.post('/requests/{identifier}/subscribe')
def add_subscription(identifier:str):
    with auth.session_factory().begin() as db:
        row=get_request(db,identifier,True);subscribe(db,row,auth.actor_context.get()['id'])
        auth.audit(db,'requests.subscribed',{'request_id':identifier});return {'subscribed':True}

@router.patch('/requests/{identifier}')
def change_status(identifier:str,body:RequestEdit):
    with auth.session_factory().begin() as db:
        row=get_request(db,identifier,True)
        if row.version!=body.version or row.status=='Resolved':raise HTTPException(409,'Request changed or is resolved; reload')
        before=row.status;row.status=body.status;row.version+=1;row.updated_at=now()
        auth.audit(db,'requests.status_changed',{'request_id':row.id,'before':before,'after':row.status});return row_data(row)

@router.post('/requests/{identifier}/contributions',status_code=201)
def contribute(identifier:str,body:Proposal):
    if not (body.owner_name.strip() or body.emails or body.comment.strip()):raise HTTPException(422,'Provide ownership details or a comment')
    if (body.owner_name.strip() or body.emails) and not body.evidence.strip():raise HTTPException(422,'Ownership proposals require source/evidence')
    with auth.session_factory().begin() as db:
        row=get_request(db,identifier,True)
        if row.status=='Resolved':raise HTTPException(409,'Request is already resolved')
        asset=find_asset(db,row.kind,row.name);version=asset.version if asset else 0
        if body.registry_version!=version:raise HTTPException(409,'Registry changed; reload before contributing')
        actor=auth.actor_context.get()
        item=Contribution(request_id=row.id,user_id=actor['id'],actor_name=actor['username'],owner_name=body.owner_name.strip(),emails=body.emails,
            evidence=body.evidence.strip(),comment=body.comment.strip(),registry_version=version,status='Pending' if body.owner_name.strip() or body.emails else 'Comment')
        db.add(item);db.flush();subscribe(db,row,actor['id'])
        if item.status=='Pending':row.status='Pending Verification'
        row.version+=1;row.updated_at=now()
        notify(db,row,f'New ownership contribution for {row.name} from {actor["username"]}.')
        auth.audit(db,'requests.contributed',{'request_id':row.id,'contribution_id':item.id,'kind':row.kind,'name':row.name})
        return row_data(item)

@router.post('/requests/{identifier}/verify')
def verify_contribution(identifier:str,body:Verification):
    with auth.session_factory().begin() as db:
        row=get_request(db,identifier,True);auth.require(row.kind+'.manage')
        if row.status=='Resolved' or row.version!=body.request_version:raise HTTPException(409,'Request changed; reload before verification')
        item=db.get(Contribution,body.contribution_id)
        if not item or item.request_id!=row.id or item.status!='Pending':raise HTTPException(422,'Select a pending ownership proposal')
        asset=find_asset(db,row.kind,row.name);current_version=asset.version if asset else 0
        if body.registry_version!=current_version:raise HTTPException(409,'Ownership changed; review the current registry before verification')
        if not body.accept:
            item.status='Rejected';row.version+=1;row.updated_at=now()
            pending=db.scalar(select(func.count()).select_from(Contribution).where(Contribution.request_id==row.id,Contribution.status=='Pending'))
            row.status='Pending Verification' if pending else 'In Progress'
            notify(db,row,f'An ownership proposal for {row.name} was rejected; discovery continues.')
            auth.audit(db,'requests.proposal_rejected',{'request_id':row.id,'contribution_id':item.id});return row_data(row)
        # A verifier explicitly reviews the latest registry version and proposed values.
        contributor={'id':item.user_id,'username':item.actor_name}
        if not asset or asset.deleted_at:
            asset=new_asset(db,row.kind,{'name':row.name,'owner_name':item.owner_name,'emails':item.emails,'status':'Confirmed','evidence':item.evidence,'notes':item.comment},'verified_contribution',contributor)
        else:
            before=row_data(asset);asset.owner_name=item.owner_name;asset.emails=item.emails;asset.evidence=item.evidence;asset.status='Confirmed'
            asset.last_verified_at=now();asset.version+=1;record_change(db,asset,before,'verified_contribution',contributor)
        item.status='Accepted'
        for alternative in db.scalars(select(Contribution).where(Contribution.request_id==row.id,Contribution.status=='Pending',Contribution.id!=item.id)):alternative.status='Superseded'
        resolve_asset(db,asset)
        auth.audit(db,'requests.proposal_verified',{'request_id':row.id,'contribution_id':item.id,'registry_version_reviewed':current_version,'proposal_registry_version':item.registry_version})
        return {**row_data(row),'registry':row_data(asset)}

@router.get('/notifications')
def notifications(offset:int=Query(0,ge=0),limit:int=Query(30,ge=1,le=100)):
    actor=auth.actor_context.get()
    if 'requests.view' not in actor['permissions']:return {'items':[],'total':0,'unread':0}
    with auth.session_factory()() as db:
        query=select(Notification).join(OwnershipRequest,OwnershipRequest.id==Notification.request_id).where(Notification.user_id==actor['id'],OwnershipRequest.kind.in_(visible_kinds()))
        return {'items':[row_data(n) for n in db.scalars(query.order_by(Notification.created_at.desc(),Notification.id).offset(offset).limit(limit))],
            'total':db.scalar(select(func.count()).select_from(query.subquery())),
            'unread':db.scalar(select(func.count()).select_from(query.where(Notification.read_at.is_(None)).subquery()))}

@router.post('/notifications/{identifier}/read',status_code=204)
def mark_read(identifier:str):
    auth.require('requests.view')
    with auth.session_factory().begin() as db:
        row=db.get(Notification,identifier)
        if not row or row.user_id!=auth.actor_context.get()['id']:raise HTTPException(404,'Notification not found')
        get_request(db,row.request_id);row.read_at=now()
