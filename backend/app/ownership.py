"""Normalized ownership registry with bounded imports and durable change history."""
import csv
import hashlib
import io
import ipaddress
import re
import zipfile
from typing import Literal
from datetime import datetime
from fastapi import APIRouter, HTTPException, UploadFile, File, Query, Response
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select, func, or_, text, cast, String
from sqlalchemy.exc import IntegrityError
from . import auth
from .models import Ownership, OwnershipHistory, now

router=APIRouter(prefix='/api/ownership',tags=['Ownership registry'])
Kind=Literal['machines','domains']
Status=Literal['Unknown','Unverified','Confirmed']
HEADERS=['name','owner_name','emails','status','evidence','notes']
MAX_ROWS=500
MAX_COLUMNS=32

def normalize_name(kind,value):
    value=value.strip().rstrip('.').lower()
    try:value=value.encode('idna').decode('ascii')
    except UnicodeError:raise HTTPException(422,'Invalid hostname or domain')
    if not value or len(value)>253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',label) for label in value.split('.')):
        raise HTTPException(422,'Use a hostname or domain without a URL, path, port or wildcard')
    if kind=='domains' and '.' not in value:raise HTTPException(422,'Domains must include a suffix, such as example.com')
    try:ipaddress.ip_address(value)
    except ValueError:return value
    raise HTTPException(422,'Use a hostname or domain, not an IP address')

def lock_name(db,kind,name):
    # Shared by registry changes and request verification; serialize even absent rows.
    if db.bind.dialect.name=='postgresql':
        key=int.from_bytes(hashlib.sha256((kind+':'+name).encode()).digest()[:8],'big') & ((1<<63)-1)
        db.execute(text('SELECT pg_advisory_xact_lock(:key)'),{'key':key})

def row_data(row):return jsonable_encoder({c.name:getattr(row,c.name) for c in row.__table__.columns})
def find_asset(db,kind,name):return db.scalar(select(Ownership).where(Ownership.kind==kind,Ownership.name==name).with_for_update())
def existing(db,kind,identifier):
    row=db.scalar(select(Ownership).where(Ownership.id==identifier,Ownership.kind==kind,Ownership.deleted_at.is_(None)))
    if not row:raise HTTPException(404,'Ownership record not found')
    lock_name(db,kind,row.name)
    db.refresh(row,with_for_update=True)
    if row.deleted_at:raise HTTPException(404,'Ownership record not found')
    return row

def record_change(db,row,before,action,contributor=None):
    actor=auth.actor_context.get()
    row.updated_at=now();row.updated_by=actor['id'];row.updater_name=actor['username']
    db.flush();after=row_data(row)
    db.add(OwnershipHistory(ownership_id=row.id,user_id=actor['id'],actor_name=actor['username'],
        contributor_id=contributor['id'] if contributor else None,contributor_name=contributor['username'] if contributor else None,
        action=action,before=before,after=after))
    auth.audit(db,'ownership.'+action,{'kind':row.kind,'ownership_id':row.id,'before':before,'after':after,'contributor':contributor})

def new_asset(db,kind,values,action='created',contributor=None):
    actor=auth.actor_context.get();name=normalize_name(kind,values['name']);lock_name(db,kind,name)
    row=find_asset(db,kind,name)
    if row and not row.deleted_at:raise HTTPException(409,'This asset already exists; open its ownership record')
    before=row_data(row) if row else {}
    if row:
        row.deleted_at=None;row.version+=1
    else:
        row=Ownership(kind=kind,name=name,created_by=actor['id'],updated_by=actor['id'],creator_name=actor['username'],updater_name=actor['username'])
        db.add(row)
    for key in HEADERS[1:]:setattr(row,key,values[key])
    row.last_verified_at=now() if row.status=='Confirmed' else None
    record_change(db,row,before,action,contributor)
    return row

class AssetInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=1,max_length=253)
    owner_name:str=Field(default='',max_length=200)
    emails:list[str]=Field(min_length=1,max_length=20)
    status:Status='Unverified'
    evidence:str=Field(default='',max_length=4000)
    notes:str=Field(default='',max_length=4000)
    @field_validator('owner_name','evidence','notes')
    @classmethod
    def trim(cls,value):return value.strip()
    @field_validator('emails')
    @classmethod
    def valid_emails(cls,values):
        result=[]
        for value in values:
            value=value.strip().lower()
            if len(value)>254 or not re.fullmatch(r'[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+',value):raise ValueError('Invalid owner email address')
            if value not in result:result.append(value)
        return result
    @field_validator('status',mode='before')
    @classmethod
    def optional_status(cls,value):return value or 'Unverified'
class AssetEdit(AssetInput):
    version:int=Field(ge=1)
class VerifyInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    version:int=Field(ge=1)
class BulkInput(BaseModel):
    model_config=ConfigDict(extra='forbid')
    items:list[AssetInput]|None=Field(default=None,min_length=1,max_length=MAX_ROWS)
    text:str|None=Field(default=None,min_length=1,max_length=2*1024*1024)
    @model_validator(mode='after')
    def one_source(self):
        if (self.items is None)==(self.text is None):raise ValueError('Provide either items or CSV text')
        return self

def validate_ownership(values):
    if not values['emails']:raise HTTPException(422,'At least one POC email is required')
    if values['status']=='Confirmed':auth.require(values['kind']+'.manage')

def query_assets(kind,q='',status=None,owner=''):
    query=select(Ownership).where(Ownership.kind==kind,Ownership.deleted_at.is_(None))
    if q:query=query.where(Ownership.name.contains(q.strip().lower()[:253],autoescape=True))
    if status:query=query.where(Ownership.status==status)
    if owner:
        pattern='%'+owner.strip().lower()[:254].replace('%','\\%').replace('_','\\_')+'%'
        query=query.where(cast(Ownership.emails,String).ilike(pattern,escape='\\'))
    return query

@router.get('/{kind}')
def assets(kind:Kind,q:str='',status:Status|None=None,owner:str='',sort:Literal['name','updated_at','created_at']='name',descending:bool=False,offset:int=Query(0,ge=0),limit:int=Query(30,ge=1,le=100)):
    with auth.session_factory()() as db:
        query=query_assets(kind,q,status,owner);column=getattr(Ownership,sort)
        return {'items':[row_data(r) for r in db.scalars(query.order_by(column.desc() if descending else column,Ownership.id).offset(offset).limit(limit))],
                'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@router.get('/{kind}/lookup')
def lookup(kind:Kind,name:str):
    name=normalize_name(kind,name)
    with auth.session_factory()() as db:
        row=db.scalar(select(Ownership).where(Ownership.kind==kind,Ownership.name==name,Ownership.deleted_at.is_(None)))
        return {'name':name,'found':bool(row),'record':row_data(row) if row else None,'suggestion':'Ask the Team' if row and row.status=='Unknown' else 'Add ownership record' if not row else None}

def resolve_confirmed(db,row):
    if row.status=='Confirmed':
        from .team_requests import resolve_asset
        resolve_asset(db,row)

@router.post('/{kind}',status_code=201)
def create_asset(kind:Kind,body:AssetInput):
    values=body.model_dump();validate_ownership({**values,'kind':kind})
    try:
        with auth.session_factory().begin() as db:
            row=new_asset(db,kind,values);resolve_confirmed(db,row);return row_data(row)
    except IntegrityError:raise HTTPException(409,'This asset already exists')

@router.post('/{kind}/bulk',status_code=201)
def bulk_assets(kind:Kind,body:BulkInput):
    items=body.items if body.items is not None else parse_csv(kind,body.text)
    return import_items(kind,items,'bulk_imported')

def merge_asset(row,item):
    """Replace supplied contact emails, preserving omitted optional metadata."""
    values={key:getattr(row,key) for key in HEADERS}
    values.update(item.model_dump(exclude_unset=True,exclude={'name','version'}))
    emails_changed=set(values['emails'])!=set(row.emails)
    if not emails_changed:values['emails']=row.emails
    if emails_changed:
        if 'owner_name' not in item.model_fields_set:values['owner_name']=''
        if 'status' not in item.model_fields_set:values['status']='Unverified'
    return values,emails_changed

def import_items(kind,items,action='imported'):
    values=[];names=set()
    for item in items:
        value=item.model_dump();value['name']=normalize_name(kind,value['name']);validate_ownership({**value,'kind':kind})
        if value['name'] in names:raise HTTPException(422,'Duplicate names in batch: '+value['name'])
        names.add(value['name']);values.append((value,item))
    try:
        with auth.session_factory().begin() as db:
            # Stable ordering prevents deadlocks between concurrent batches.
            result=[];counts={'created':0,'updated':0,'unchanged':0,'owners_changed':0}
            for value,item in sorted(values,key=lambda pair:pair[0]['name']):
                lock_name(db,kind,value['name']);row=find_asset(db,kind,value['name'])
                if not row or row.deleted_at:
                    row=new_asset(db,kind,value,action);counts['created']+=1
                else:
                    merged,emails_changed=merge_asset(row,item)
                    if all(getattr(row,key)==merged[key] for key in HEADERS[1:]):
                        counts['unchanged']+=1;result.append(row_data(row));continue
                    auth.require(kind+'.edit')
                    if row.status=='Confirmed':auth.require(kind+'.manage')
                    validate_ownership({**merged,'kind':kind})
                    before=row_data(row)
                    for key in HEADERS[1:]:setattr(row,key,merged[key])
                    row.version+=1
                    if row.status!='Confirmed':row.last_verified_at=None
                    elif emails_changed or before['status']!='Confirmed':row.last_verified_at=now()
                    record_change(db,row,before,action+'_updated')
                    counts['updated']+=1;counts['owners_changed']+=int(emails_changed)
                resolve_confirmed(db,row);result.append(row_data(row))
            auth.audit(db,'ownership.'+action+'_batch',{'kind':kind,'count':len(result),**counts})
            return {'items':result,'total':len(result),**counts}
    except IntegrityError:raise HTTPException(409,'An asset was created concurrently; refresh and retry the batch')

def header_field(value):
    key=re.sub(r'[^a-z0-9]','',str(value or '').strip().lower())
    if key in {'name','machine','machines','machinename','machinenames','host','hostname','hostnames','computer','computername','asset','assetname','domain','domains','domainname','fqdn'}:return 'name'
    if key in {'ownername','pocname'}:return 'owner_name'  # Legacy files remain readable.
    if key in {'status','ownershipstatus'}:return 'status'
    if key in {'source','evidence','sourceevidence'}:return 'evidence'
    if key in {'note','notes'}:return 'notes'
    if key in {'creatorname','updatername','createdby','updatedby','createdat','updatedat','lastverifiedat'}:return 'ignore'
    # Remaining columns are contacts, including Email 1/2, Owner, POC, etc.
    return 'emails'

def parse_rows(kind,rows):
    numbered=[(index,row) for index,row in enumerate(rows,1) if any(str(v or '').strip() for v in row)]
    if not numbered:raise HTTPException(422,'Provide 1–500 rows with an asset name and POC email')
    first=numbered[0][1]
    fields=[header_field(v) for v in first]
    has_header=fields.count('name')==1 and not any('@' in str(v or '') for v in first)
    if has_header:
        fixed=[key for key in fields if key not in ('emails','ignore')]
        if len(fixed)!=len(set(fixed)):raise HTTPException(422,'Duplicate metadata columns in header')
        numbered=numbered[1:]
    if not numbered or len(numbered)>MAX_ROWS:raise HTTPException(422,'Import is limited to 1–500 data rows')
    items=[]
    for index,values in numbered:
        if len(values)>MAX_COLUMNS:raise HTTPException(422,f'Row {index}: too many columns (maximum {MAX_COLUMNS})')
        keys=(fields+['emails']*max(0,len(values)-len(fields))) if has_header else ['name']+['emails']*(len(values)-1)
        data={};emails=[]
        for key,value in zip(keys,values):
            value=str(value if value is not None else '').strip()
            if key=='emails':emails.extend(v for v in re.split(r'[;,\s]+',value) if v)
            elif key!='ignore' and value:data[key]=value
        data['emails']=emails
        if 'status' in data:data['status']=data['status'].title()
        try:
            item=AssetInput(**data);normalize_name(kind,item.name)
        except HTTPException as error:raise HTTPException(422,f'Row {index}: {error.detail}') from None
        except ValueError:
            message='asset name and at least one valid POC email are required; status, source and notes are optional'
            raise HTTPException(422,f'Row {index}: {message}') from None
        items.append(item)
    return items

def csv_rows(value):
    # Comma CSV, semicolon CSV and tabular clipboard rows use the same importer.
    # The first separator outside quotes follows the asset/header cell. Unlike
    # Sniffer, this handles rows containing different numbers of contact emails.
    first=next((line for line in value.splitlines() if line.strip()),'')
    quoted=False;delimiter=','
    for char in first:
        if char=='"':quoted=not quoted
        elif not quoted and char in ',;\t':delimiter=char;break
    return list(csv.reader(io.StringIO(value),delimiter=delimiter,strict=True,skipinitialspace=True))

def parse_csv(kind,value):
    try:rows=csv_rows(value.lstrip('\ufeff'))
    except (ValueError,csv.Error):raise HTTPException(422,'Invalid CSV text') from None
    return parse_rows(kind,rows)

@router.post('/{kind}/import',status_code=201)
async def import_file(kind:Kind,file:UploadFile=File(...)):
    raw=await file.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:raise HTTPException(413,'Import exceeds 2 MiB')
    filename=(file.filename or '').lower()
    try:
        if filename.endswith('.csv'):
            rows=csv_rows(raw.decode('utf-8-sig'))
        elif filename.endswith('.xlsx'):
            from openpyxl import load_workbook
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if sum(z.file_size for z in archive.infolist())>20*1024*1024 or len(archive.infolist())>200:raise ValueError('Expanded workbook exceeds limits')
            book=load_workbook(io.BytesIO(raw),read_only=True,data_only=False,keep_links=False)
            try:
                rows=[]
                if book.active.max_column and book.active.max_column>MAX_COLUMNS:raise ValueError('Too many import columns')
                for cells in book.active.iter_rows():
                    if any(c.data_type=='f' for c in cells):raise ValueError('Formulas are not accepted')
                    rows.append([c.value for c in cells])
                    if len(rows)>MAX_ROWS+1:raise ValueError('Import is limited to 500 rows')
            finally:book.close()
        else:raise ValueError('Use a UTF-8 CSV or XLSX file')
    except Exception as error:
        # ZIP/XML parsers use different exception types across supported engines.
        # Never expose parser internals or return a server error for an invalid import.
        message=str(error)[:300] if isinstance(error,ValueError) else 'Invalid or damaged CSV/XLSX file'
        raise HTTPException(422,message) from None
    return import_items(kind,parse_rows(kind,rows))

def safe_cell(value):
    value=str(value or '')
    return "'"+value if value.lstrip().startswith(('=','+','-','@','\t','\r')) else value

def spreadsheet_response(headers,rows,format,filename):
    rows=[[safe_cell(value) for value in row] for row in rows]
    if format=='xlsx':
        from openpyxl import Workbook
        book=Workbook(write_only=True);sheet=book.create_sheet('Records');sheet.append(headers)
        for row in rows:sheet.append(row)
        out=io.BytesIO();book.save(out);raw=out.getvalue();mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    else:
        out=io.StringIO();writer=csv.writer(out);writer.writerow(headers);writer.writerows(rows);raw=out.getvalue().encode('utf-8-sig');mime='text/csv; charset=utf-8'
    return Response(raw,media_type=mime,headers={'Content-Disposition':f'attachment; filename="{filename}.{format}"'})

@router.get('/{kind}/export')
def export_assets(kind:Kind,format:Literal['csv','xlsx']='csv',q:str='',status:Status|None=None,owner:str=''):
    with auth.session_factory().begin() as db:
        rows=list(db.scalars(query_assets(kind,q,status,owner).order_by(Ownership.name).limit(10001)))
        if len(rows)>10000:raise HTTPException(422,'Narrow the filters to export at most 10,000 records')
        auth.audit(db,'ownership.exported',{'kind':kind,'count':len(rows),'format':format})
        return spreadsheet_response(['hostname' if kind=='machines' else 'domain','emails','status','source','notes','creator_name','updater_name','created_at','updated_at','last_verified_at'],
            [[r.name,';'.join(r.emails),r.status,r.evidence,r.notes,r.creator_name,r.updater_name,r.created_at,r.updated_at,r.last_verified_at] for r in rows],format,'security-scan-'+kind)

@router.get('/{kind}/{identifier}/history')
def history(kind:Kind,identifier:str,offset:int=Query(0,ge=0),limit:int=Query(30,ge=1,le=100)):
    with auth.session_factory()() as db:
        row=db.get(Ownership,identifier)
        if not row or row.kind!=kind:raise HTTPException(404,'Record not found')
        query=select(OwnershipHistory).where(OwnershipHistory.ownership_id==identifier)
        return {'items':[row_data(r) for r in db.scalars(query.order_by(OwnershipHistory.created_at.desc(),OwnershipHistory.id).offset(offset).limit(limit))],
                'total':db.scalar(select(func.count()).select_from(query.subquery()))}

@router.patch('/{kind}/{identifier}')
def update_asset(kind:Kind,identifier:str,body:AssetEdit):
    with auth.session_factory().begin() as db:
        row=existing(db,kind,identifier)
        if row.version!=body.version:raise HTTPException(409,'Ownership changed; reload and review before saving')
        if normalize_name(kind,body.name)!=row.name:raise HTTPException(422,'Asset names cannot be changed; create the correct asset instead')
        values,emails_changed=merge_asset(row,body);validate_ownership({**values,'kind':kind})
        if row.status=='Confirmed':auth.require(kind+'.manage')
        before=row_data(row)
        for key in HEADERS[1:]:setattr(row,key,values[key])
        row.version+=1;row.last_verified_at=now() if row.status=='Confirmed' else None
        record_change(db,row,before,'updated');resolve_confirmed(db,row);return row_data(row)

@router.post('/{kind}/{identifier}/verify')
def verify_asset(kind:Kind,identifier:str,body:VerifyInput):
    with auth.session_factory().begin() as db:
        row=existing(db,kind,identifier)
        if row.version!=body.version:raise HTTPException(409,'Ownership changed; reload before verification')
        validate_ownership({**row_data(row),'status':'Confirmed'})
        before=row_data(row);row.status='Confirmed';row.last_verified_at=now();row.version+=1
        record_change(db,row,before,'verified');resolve_confirmed(db,row);return row_data(row)

@router.delete('/{kind}/{identifier}',status_code=204)
def delete_asset(kind:Kind,identifier:str,version:int=Query(...,ge=1)):
    with auth.session_factory().begin() as db:
        row=existing(db,kind,identifier)
        if row.version!=version:raise HTTPException(409,'Ownership changed; reload before deletion')
        if row.status=='Confirmed':auth.require(kind+'.manage')
        before=row_data(row);row.deleted_at=now();row.version+=1;record_change(db,row,before,'deleted')
