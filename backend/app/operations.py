"""Permission-filtered operations dashboard and read-only audit search."""
import json
from datetime import datetime
from typing import Literal
from fastapi import APIRouter,Query,HTTPException
from sqlalchemy import select,func,or_
from . import auth
from .models import Ownership,OwnershipHistory,OwnershipRequest,Audit,now,CVEWork
from .ownership import row_data,spreadsheet_response
from .team_requests import visible_kinds

router=APIRouter(prefix='/api',tags=['Operations'])

@router.get('/dashboard')
def dashboard():
    grants=set(auth.actor_context.get()['permissions']);kinds=visible_kinds();result={'ownership':{},'requests':None,'activity':[]}
    with auth.session_factory()() as db:
        if 'cves.view' in grants:
            result['remediated_cves'] = db.scalar(select(func.count()).select_from(CVEWork).where(CVEWork.workflow == 'Remediated'))
        for kind in kinds:
            counts=dict(db.execute(select(Ownership.status,func.count()).where(Ownership.kind==kind,Ownership.deleted_at.is_(None)).group_by(Ownership.status)).all())
            total=sum(counts.values());confirmed=counts.get('Confirmed',0)
            result['ownership'][kind]={'total':total,'confirmed':confirmed,'unverified':counts.get('Unverified',0),'unknown':counts.get('Unknown',0),'coverage_percent':round(100*confirmed/total,1) if total else 0}
        if 'requests.view' in grants:
            query=select(OwnershipRequest).where(OwnershipRequest.kind.in_(kinds))
            count=lambda clause:db.scalar(select(func.count()).select_from(query.where(clause).subquery()))
            result['requests']={'open':count(OwnershipRequest.status!='Resolved'),'resolved':count(OwnershipRequest.status=='Resolved'),
                'overdue':count((OwnershipRequest.status!='Resolved')&(OwnershipRequest.deadline<now())),'pending_verification':count(OwnershipRequest.status=='Pending Verification')}
        history=db.scalars(select(OwnershipHistory).join(Ownership,Ownership.id==OwnershipHistory.ownership_id).where(Ownership.kind.in_(kinds)).order_by(OwnershipHistory.created_at.desc()).limit(15))
        for h in history:result['activity'].append({'id':h.id,'at':h.created_at,'actor':h.actor_name,'message':h.action.replace('_',' ')+' ownership: '+h.after.get('name',''),'kind':h.after.get('kind'),'type':'ownership'})
        if 'requests.view' in grants:
            for r in db.scalars(select(OwnershipRequest).where(OwnershipRequest.kind.in_(kinds)).order_by(OwnershipRequest.created_at.desc()).limit(15)):
                result['activity'].append({'id':r.id,'at':r.created_at,'actor':r.requester_name,'message':'requested ownership: '+r.name,'kind':r.kind,'type':'request'})
        result['activity']=sorted(result['activity'],key=lambda r:r['at'],reverse=True)[:20]
        return result

def audit_query(q='',action='',actor='',after=None,before=None):
    query=select(Audit)
    if 'cves.view' not in auth.actor_context.get()['permissions']:
        # CVE assessments, batch counts and denied paths can disclose records.
        owned = select(CVEWork.cve_id).where(CVEWork.owner_id == auth.actor_context.get()['id'])
        query = query.where(or_(~Audit.action.startswith('cves.'), Audit.data['cve_id'].as_string().in_(owned)),
                            ~func.coalesce(Audit.data['path'].as_string(), '').startswith('/api/cves'))
    if q:query=query.where(or_(Audit.action.contains(q[:100],autoescape=True),Audit.actor_name.contains(q[:128],autoescape=True)))
    if action:query=query.where(Audit.action.contains(action[:100],autoescape=True))
    if actor:query=query.where(Audit.actor_name.contains(actor[:128],autoescape=True))
    if after:query=query.where(Audit.created_at>=after)
    if before:query=query.where(Audit.created_at<=before)
    return query

@router.get('/audit')
def audit_logs(q:str='',action:str='',actor:str='',after:datetime|None=None,before:datetime|None=None,offset:int=Query(0,ge=0),limit:int=Query(30,ge=1,le=100)):
    with auth.session_factory()() as db:
        query=audit_query(q,action,actor,after,before)
        return {'items':[row_data(a) for a in db.scalars(query.order_by(Audit.created_at.desc(),Audit.id).offset(offset).limit(limit))],
                'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@router.get('/audit/export')
def export_audit(q:str='',action:str='',actor:str='',after:datetime|None=None,before:datetime|None=None):
    with auth.session_factory().begin() as db:
        rows=list(db.scalars(audit_query(q,action,actor,after,before).order_by(Audit.created_at.desc()).limit(10001)))
        if len(rows)>10000:raise HTTPException(422,'Narrow filters to export at most 10,000 audit events')
        auth.audit(db,'audit.exported',{'count':len(rows)})
        return spreadsheet_response(['id','timestamp','actor','action','details'],[[a.id,a.created_at,a.actor_name,a.action,json.dumps(a.data,ensure_ascii=False)] for a in rows],'csv','security-scan-audit')
