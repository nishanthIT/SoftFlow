"""Exercise drafts through the authenticated API with controlled feed evidence."""
from datetime import date
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
import sys
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pytest

from app import auth, main
from app.cve_advisory import snapshot
from app.cve_data import save_records
from app.cve_email import BCC, SOP
from app.cve_pdf import W, word_document
from app.models import GlobalCVE, EPSS
from test_api import client

KEY = 'CVE-2024-41729'
ROOT = '/api/cves/'+KEY+'/advisory'
PATCH = 'https://example.org/updates?product=Cloud&release=3.2'
ROWS = ['CVE ID', 'Vulnerability Name', 'CVSS Score & Severity', 'Vulnerability Summary', 'Attack Vector',
        'Affected Products / Versions', 'Fixed Versions', 'Exploited in the Wild', 'Patch Availability',
        'Patch / Mitigation', 'References']


def seed(session):
    cna = dict(providerMetadata={'shortName': 'Orbit'}, title='Component permissions',
               descriptions=[dict(lang='en', value='Résumé — the component can expose private records.')],
               problemTypes=[dict(descriptions=[dict(cweId='CWE-200', description='Information disclosure')])],
               affected=[dict(vendor='Orbit', product='Cloud', versions=[
                   dict(version='3.0', lessThan='3.2', status='affected'), dict(version='3.2', status='unaffected')]),
                   dict(vendor='Orbit', product='Client', versions=[dict(version='2.1', status='affected')])],
               metrics=[dict(cvssV3_1=dict(version='3.1', baseScore=8.2, vectorString='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/C:H/I:N/A:N'))],
               solutions=[dict(value='Install the vendor update for Cloud.')],
               workarounds=[dict(value='Follow the vendor guidance for Client.')],
               references=[dict(name='Orbit release notes', url=PATCH, tags=['patch']), dict(url='javascript:ignore')])
    with session.begin() as db:
        save_records(db, 'services', {KEY:dict(cveMetadata=dict(cveId=KEY, state='PUBLISHED',
                     datePublished='2024-01-01', dateUpdated='2024-01-02'), containers=dict(cna=cna))})
        save_records(db, 'nvd', {KEY:dict(metrics=dict(cvssMetricV31=[
            dict(source='Other vendor', cvssData=dict(version='3.1', baseScore=7.5))]))})
        save_records(db, 'cisa', {KEY:dict(dateAdded='2024-02-03', dueDate='2024-03-03')})
        db.add(EPSS(cve_id=KEY, probability=.0234, percentile=.54, score_date=date(2024, 2, 2), raw={}))
        db.add(GlobalCVE(id='CVE-2024-41730', title='Another issue', product='Orbit / Cloud, Orbit / Client'))


def test_email_snapshot_and_formats(client):
    seed(main.Session)
    draft = client.get(ROOT).json()
    assert draft['subject'] == f'Security Advisory: Component permissions ({KEY})'
    plain, rich = draft['plain'], draft['html']
    assert plain.startswith('Hi Team,\n\nWe have identified '+KEY)
    assert plain.endswith('Thanks & Regards,\nfixture-admin')
    assert 'allow an attacker to compromise confidentiality and potentially compromise' in plain
    assert '<strong>'+KEY+'</strong>' in rich and '<strong>Orbit / Cloud, Orbit / Client</strong>' in rich
    assert rich.count('<tr>') == 12 and rich.count('<td ') == 22 and rich.count('<th ') == 2
    assert '<a ' in rich and 'vertical-align:top' in rich and 'border:1px solid' in rich
    assert BCC not in rich+plain and 'Advisory_SOP' not in rich+plain and 'javascript:' not in rich+plain
    assert 'Advisory_SOP.docx' in draft['preview']
    assert [line.split(' | ')[0] for line in plain.splitlines() if ' | ' in line and not line.startswith(' ')] == ['Field', *ROWS]
    for value in ['≥ 3.0 and < 3.2', 'Orbit / Cloud — 3.2','Orbit / Client — Unknown','Partial',
                  'Network, Authentication Required (low privileges), User Interaction Not required',
                  '8.2 / 10.0 (High)', 'Other vendor', '7.5 / 10.0', 'Yes — CISA KEV', '2. Install', PATCH]:
        assert value in plain
    easm = client.get(ROOT+'?easm=true').json()
    assert easm['revision'] == draft['revision'] and 'BCC' in str(easm['warnings'])
    assert easm['plain'].replace(BCC+'\n\n', '') == plain
    response = client.get(ROOT+'.txt?easm=true&revision='+draft['revision'])
    assert KEY+'_Security_Advisory.txt' in response.headers['content-disposition']
    text = response.content.decode('utf-8')
    assert text.startswith('1. Security Advisory\n\nSub Name: '+draft['subject']+'\n\nHi Team,')
    assert text.index('attached for your reference.') < text.index(SOP) < text.index('Vulnerability Details')
    assert 'Résumé' in text and BCC in text and 'BEGIN TEMPLATE' not in text
    with main.Session.begin() as db:
        save_records(db,'cisa',{KEY:None})
    for suffix in ['', '.txt', '.pdf']:
        assert client.get(ROOT+suffix+'?revision='+draft['revision']).status_code == 409
    assert 'Exploited in the Wild | Unknown' in client.get(ROOT).json()['plain']


def test_unknown_evidence_and_display_name(client):
    with main.Session.begin() as db:
        db.add(GlobalCVE(id=KEY, product='Desk <img onerror="oops">', title='Résumé'))
    draft = client.get(ROOT).json()
    assert 'Impact is unknown' in draft['warnings'][0]
    assert 'Exploited in the Wild | Unknown' in draft['plain'] and 'Patch Availability | Unknown' in draft['plain']
    assert '<img' not in draft['html'] and '&lt;img' in draft['html']
    token = auth.actor_context.set(dict(id='tester', display_name='Élodie', username='fallback', permissions=['cves.view']))
    try:
        with main.Session() as db:
            advisory = snapshot(db, KEY)
        assert advisory.sender == 'Élodie'
        with ZipFile(BytesIO(word_document(advisory))) as doc:
            assert b'ACTIVELY EXPLOITED' not in doc.read('word/document.xml')
    finally:
        auth.actor_context.reset(token)


def test_word_template_and_pdf(client, tmp_path):
    seed(main.Session)
    token = auth.actor_context.set(client.get('/api/auth/session').json()['user'])
    try:
        with main.Session() as db:
            advisory = snapshot(db, KEY)
        with ZipFile(BytesIO(word_document(advisory))) as doc:
            body = ET.fromstring(doc.read('word/document.xml'))
            assert len(list(body.iter(W+'tbl'))) == 5
            assert body.find('.//'+W+'pgSz').get(W+'w') == '12240'
            assert body.find('.//'+W+'pgSz').get(W+'h') == '15840'
            text = ''.join(node.text or '' for node in body.iter(W+'t'))
            assert all(s in text for s in ['1  EXECUTIVE SUMMARY','2  TECHNICAL DETAILS','4  REMEDIATION PLAN',
                       '6  REFERENCE', '2.34%', 'CVE-2024-41730', 'planned, completion unknown'])
            for file in ('word/header1.xml','word/footer2.xml'):
                assert KEY.encode() in doc.read(file) and b'CONFIDENTIAL' in doc.read(file)
            content = b''.join(doc.read(f) for f in doc.namelist())
            for example in [b'{{', b'68613', b'126983', b'n8n', b'GHSA-v98v', b'1.120.4', b'javascript:']:
                assert example not in content
    finally:
        auth.actor_context.reset(token)
    if not (shutil.which('libreoffice') or shutil.which('soffice') or (Path(sys.prefix)/'bin/libreoffice').exists()):
        pytest.skip('Install LibreOffice Writer to verify conversion')
    response = client.get(ROOT+'.pdf?revision='+advisory.revision)
    assert response.status_code == 200 and response.content.startswith(b'%PDF')
    assert KEY+'_Vulnerability_Advisory.pdf' in response.headers['content-disposition']
    if shutil.which('pdftotext'):
        pdf = tmp_path/'report.pdf'
        pdf.write_bytes(response.content)
        rendered = subprocess.check_output(['pdftotext','-layout',str(pdf),'-']).decode()
        assert '68613' not in rendered and 'n8n' not in rendered and 'EXECUTIVE SUMMARY' in rendered
        for page in rendered.strip().split('\f'):
            assert page.count(KEY) >= 2 and 'CONFIDENTIAL' in page


def test_patch_evidence_and_nvd_only_records(client):
    from app.cve_advisory import products, vector_facts
    affected = [dict(product='Widget', versions=[dict(version='1', lessThan='2.5', status='affected')])]
    only = products(affected, '', ['Do not upgrade to 2.5'])[0]
    assert only.fixed == only.patch == 'Unknown'
    assert products(affected, '', ['Upgrade to 2.5.'])[0].fixed == '2.5'
    assert products([dict(product='Widget', patchAvailable=False)], '', [])[0].patch == 'No'
    assert vector_facts('CVSS:4.0/AV:L/PR:N/UI:A/VC:N/VI:N/VA:H') == (
        'Local', 'Not required', 'Required (active)', 'disrupt availability')
    with main.Session.begin() as db:
        save_records(db, 'nvd', {KEY:dict(configurations=[dict(nodes=[dict(cpeMatch=[
            dict(vulnerable=True, criteria='cpe:2.3:a:example:Notes:*:*:*:*:*:*:*:*',
                 versionStartIncluding='3.0', versionEndIncluding='3.5'),
            dict(vulnerable=False, criteria='cpe:2.3:o:example:Platform:*:*:*:*:*:*:*:*')])])],
            references=[dict(url=PATCH, tags=['Patch'])])})
    draft = client.get(ROOT).json()
    assert 'example / Notes — ≥ 3.0 and ≤ 3.5' in draft['plain'] and 'Platform' not in draft['plain']
    assert 'Patch Availability | Yes' in draft['plain'] and 'Fixed Versions | example / Notes — Unknown' in draft['plain']
    assert 'Upgrade to' not in draft['plain']
