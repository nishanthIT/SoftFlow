import csv
import io
import pytest
from fastapi.testclient import TestClient
from openpyxl import Workbook,load_workbook
from app import main
from app.models import Ownership,OwnershipHistory,User
from sqlalchemy import select
from test_api import client
from test_auth import create_member,login


def upload(client,kind,contents,filename='owners.csv'):
    return client.post('/api/ownership/'+kind+'/import',files={'file':(filename,contents)})


@pytest.mark.parametrize('kind,name',[('machines','host-a'),('domains','example.com')])
def test_only_name_and_contact_emails_required(client,kind,name):
    path='/api/ownership/'+kind
    for body in ({'name':name},{'emails':['a@example.com']},{'name':name,'emails':[]},{'name':name,'emails':['@rambold.com']}):
        assert client.post(path,json=body).status_code==422
    response=client.post(path,json={'name':name,'emails':[' EXT.Contact@RAMBOLD.COM ','ext.contact@rambold.com','team@example.com']})
    assert response.status_code==201,response.text
    row=response.json()
    assert row['emails']==['ext.contact@rambold.com','team@example.com']
    assert row['status']=='Unverified' and row['owner_name']==row['evidence']==row['notes']==''
    assert row['last_verified_at'] is None
    confirmed=client.post(path+'/'+row['id']+'/verify',json={'version':row['version']})
    assert confirmed.status_code==200,confirmed.text
    assert confirmed.json()['status']=='Confirmed' and confirmed.json()['evidence']==''


def test_registry_normalization_search_duplicates_and_versions(client):
    a=client.post('/api/ownership/domains',json={'name':' ExAmple.COM. ','emails':['ext.team@rambold.com'],'status':'Unknown'})
    assert a.status_code==201,a.text
    row=a.json();assert row['name']=='example.com'
    assert client.post('/api/ownership/domains',json={'name':'example.com','emails':['team@example.com']}).status_code==409
    for name in ('https://example.com','127.0.0.1','bad/name','-bad.com','x'):
        assert client.post('/api/ownership/domains',json={'name':name,'emails':['team@example.com']}).status_code==422
    assert client.get('/api/ownership/domains?q=ample&status=Unknown').json()['total']==1
    assert client.get('/api/ownership/domains?owner=EXT.TEAM').json()['total']==1
    assert client.get('/api/ownership/domains?owner=%25').json()['total']==0
    assert client.get('/api/ownership/domains/lookup?name=EXAMPLE.COM.').json()['found']
    update={'name':row['name'],'emails':['team@example.com'],'version':row['version']}
    b=client.patch('/api/ownership/domains/'+row['id'],json=update);assert b.status_code==200,b.text
    assert b.json()['status']=='Unverified'
    assert client.patch('/api/ownership/domains/'+row['id'],json=update).status_code==409
    h=client.get('/api/ownership/domains/'+row['id']+'/history').json()['items']
    assert len(h)==2 and h[0]['before']['status']=='Unknown' and h[0]['actor_name']=='fixture-admin'
    assert client.delete('/api/ownership/domains/'+row['id']+'?version=1').status_code==409
    assert client.delete('/api/ownership/domains/'+row['id']+'?version=2').status_code==204
    assert client.get('/api/ownership/domains').json()['total']==0
    restored=client.post('/api/ownership/domains',json={'name':'example.com','emails':['ext.restored@rambold.com']}).json()
    assert restored['id']==row['id'] and restored['version']==4


@pytest.mark.parametrize('kind,contents',[
    ('machines',b'Host-A,ext.alice@rambold.com,team@example.com\nHost-B,ext.bob@rambold.com\n'),
    ('domains',b'Domain,Owner POC Email,Email 2\nEXAMPLE.COM,ext.alice@rambold.com,team@example.com\nother.example.com,ext.bob@rambold.com\n'),
    ('machines',b'Machine,POC Email\nhost-a,"ext.alice@rambold.com;team@example.com"\nhost-b,ext.bob@rambold.com\n'),
    ('machines',b'Machine\tOwner email\tEmail 2\nhost-a\text.alice@rambold.com\tteam@example.com\nhost-b\text.bob@rambold.com\t\n'),
    ('machines',b'Machine;Owner email;Email 2\nhost-a;ext.alice@rambold.com;team@example.com\nhost-b;ext.bob@rambold.com;\n'),
])
def test_import_first_column_asset_remaining_columns_contacts(client,kind,contents):
    response=upload(client,kind,contents)
    assert response.status_code==201,response.text
    result=response.json();assert result['created']==2 and result['updated']==0
    assert result['items'][0]['emails']==['ext.alice@rambold.com','team@example.com']
    assert all(r['status']=='Unverified' and r['owner_name']=='' for r in result['items'])
    again=upload(client,kind,contents).json()
    assert again['unchanged']==2 and again['updated']==again['created']==0
    assert all(r['version']==1 for r in again['items'])


@pytest.mark.parametrize('kind,name',[('machines','host-a'),('domains','example.com')])
def test_uploaded_contacts_take_priority_and_history_is_retained(client,kind,name):
    base='/api/ownership/'+kind
    original=client.post(base,json={'name':name,'owner_name':'Old POC','emails':['old@example.com'],'status':'Confirmed','evidence':'Original source','notes':'Keep this note'}).json()
    response=upload(client,kind,(name.upper()+',ext.new@rambold.com,new.team@example.com\n').encode())
    assert response.status_code==201,response.text
    result=response.json();row=result['items'][0]
    assert result['updated']==result['owners_changed']==1
    assert row['id']==original['id'] and row['version']==2 and row['creator_name']==original['creator_name']
    assert row['emails']==['ext.new@rambold.com','new.team@example.com'] and row['owner_name']==''
    assert row['status']=='Unverified' and row['last_verified_at'] is None
    assert row['notes']=='Keep this note' and row['evidence']=='Original source'
    history=client.get(base+'/'+row['id']+'/history').json()['items']
    assert len(history)==2 and history[0]['before']['emails']==['old@example.com']
    assert history[0]['after']['emails']==row['emails'] and history[0]['action']=='imported_updated'
    assert client.patch(base+'/'+row['id'],json={'name':name,'emails':['stale@example.com'],'version':1}).status_code==409
    final=upload(client,kind,('name,emails,status,source,notes\n'+name+',ext.verified@rambold.com,Confirmed,,New note\n').encode()).json()['items'][0]
    assert final['status']=='Confirmed' and final['last_verified_at'] and final['notes']=='New note'
    assert final['evidence']=='Original source'


def test_atomic_bulk_csv_excel_and_formula_safety(client):
    url='/api/ownership/machines'
    assert client.post(url+'/bulk',json={'items':[{'name':'one','emails':['a@example.com']},{'name':'ONE.','emails':['b@example.com']}]}).status_code==422
    initial=upload(client,'machines',b'name,owner_name,emails,status\nhost1,Alice,a@example.com,Unverified\nhost2,,b@example.com,Unknown\n')
    assert initial.status_code==201,initial.text
    assert upload(client,'machines',b'name,emails\nhost3,new@example.com\nhost1,not-email\n').status_code==422
    assert client.get(url+'/lookup?name=host3').json()['found'] is False
    assert client.get(url+'/lookup?name=host1').json()['record']['emails']==['a@example.com']
    book=Workbook();sheet=book.active;sheet.append(['Machine','POC Email','notes']);sheet.append(['excelhost','ext.xlsx@rambold.com','=BAD()']);out=io.BytesIO();book.save(out)
    assert upload(client,'machines',out.getvalue(),'a.xlsx').status_code==422
    sheet['C2']='@untrusted';out=io.BytesIO();book.save(out)
    assert upload(client,'machines',out.getvalue(),'a.xlsx').status_code==201
    exported=client.get(url+'/export');assert "'@untrusted" in exported.text
    assert list(csv.reader(io.StringIO(exported.content.decode('utf-8-sig'))))[0][:2]==['hostname','emails']
    excel=client.get(url+'/export?format=xlsx');assert excel.status_code==200
    book=load_workbook(io.BytesIO(excel.content));assert book.active.max_row==4
    assert upload(client,'machines',b'x'*(2*1024*1024+1)).status_code==413


def test_bulk_paste_and_row_number_errors(client):
    url='/api/ownership/machines'
    response=client.post(url+'/bulk',json={'text':'host-1\text.user@rambold.com\tteam@example.com\nhost-2\text.other@rambold.com'})
    assert response.status_code==201,response.text
    changed=client.post(url+'/bulk',json={'text':'host-1,new@example.com\n'}).json()
    assert changed['updated']==1 and changed['items'][0]['emails']==['new@example.com']
    malformed=upload(client,'machines',b'Machine,POC Email\nhost-3,ext.new@rambold.com\nhost-1,\n')
    assert malformed.status_code==422 and 'Row 3' in malformed.json()['detail']
    assert client.get(url+'/lookup?name=host-3').json()['found'] is False
    assert client.post(url+'/bulk',json={'items':[{'name':'missing-email'}]}).status_code==422
    assert client.post(url+'/bulk',json={'text':'host-a,a@example.com','items':[{'name':'host-b','emails':['b@example.com']}]}).status_code==422
    assert upload(client,'machines',b'\n'.join(f'host-{n},a@example.com'.encode() for n in range(501))).status_code==422
    assert upload(client,'machines',b'machine,ext.realhost@rambold.com').json()['items'][0]['name']=='machine'


def test_export_roundtrip_and_optional_fields(client):
    original=client.post('/api/ownership/domains',json={'name':'example.com','emails':['poc@example.com'],'status':'Confirmed'}).json()
    csv_export=client.get('/api/ownership/domains/export')
    result=upload(client,'domains',csv_export.content)
    assert result.status_code==201,result.text
    assert result.json()['unchanged']==1 and result.json()['items'][0]['version']==original['version']
    xlsx_export=client.get('/api/ownership/domains/export?format=xlsx')
    assert upload(client,'domains',xlsx_export.content,'owners.xlsx').json()['unchanged']==1


def test_import_update_permissions_and_atomicity(client):
    client.post('/api/ownership/machines',json={'name':'confirmed','emails':['old@example.com'],'status':'Confirmed'})
    client.post('/api/ownership/machines',json={'name':'unverified','emails':['old@example.com']})
    uid=create_member(client,['machines.view','machines.import'],name='importer')
    with main.Session.begin() as db:db.get(User,uid).must_change_password=False
    with TestClient(main.app) as member:
        assert login(member,'importer').status_code==200
        assert upload(member,'machines',b'newhost,ext.new@rambold.com\nunverified,new@example.com').status_code==403
        assert client.get('/api/ownership/machines/lookup?name=newhost').json()['found'] is False
        with main.Session.begin() as db:db.get(User,uid).permission_overrides={'machines.view':True,'machines.import':True,'machines.edit':True}
        assert upload(member,'machines',b'unverified,ext.new@rambold.com').status_code==201
        assert upload(member,'machines',b'confirmed,ext.new@rambold.com').status_code==403
        assert upload(member,'domains',b'example.com,ext.new@rambold.com').status_code==403
    assert client.get('/api/ownership/machines/lookup?name=confirmed').json()['record']['emails']==['old@example.com']


def test_malformed_workbook_returns_validation_error(client):
    import zipfile
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as archive:archive.writestr('[Content_Types].xml','<broken>')
    response=upload(client,'machines',out.getvalue(),'broken.xlsx')
    assert response.status_code==422 and 'Invalid or damaged' in response.json()['detail']
