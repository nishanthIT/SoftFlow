"""Fill a de-identified copy of the Word master and render in an isolated Writer profile."""
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import os
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZIP_DEFLATED

from fastapi import HTTPException
from .cve_advisory import Advisory, UNKNOWN

MASTER = Path(__file__).with_name('templates') / 'vulnerability_advisory.docx'
W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
R = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
RELS = 'http://schemas.openxmlformats.org/package/2006/relationships'
ET.register_namespace('w', W[1:-1])
ET.register_namespace('r', R)
SLOTS = BoundedSemaphore(2)


def set_text(node, value):
    node.set('{http://www.w3.org/XML/1998/namespace}space', 'preserve')
    node.text = value


def fill(parent, values):
    for run in parent.iter(W+'r'):
        node = run.find(W+'t')
        if node is None or not (node.text or '').startswith('{{') or node.text[2:-2] not in values:
            continue
        lines = values[node.text[2:-2]].split('\n')
        set_text(node, lines[0])
        for line in lines[1:]:
            ET.SubElement(run, W+'br')
            set_text(ET.SubElement(run, W+'t'), line)


def matrix(table, name, rows):
    prototype = table.findall(W+'tr')[1]
    table.remove(prototype)
    for p in table.find(W+'tr').iter(W+'pPr'):
        ET.SubElement(p, W+'keepNext')
    for index, values in enumerate(rows):
        row = deepcopy(prototype)
        fill(row, {name+str(i): value for i, value in enumerate(values)})
        cells = row.findall(W+'tc')
        if name == 'timeline':
            event = values[1]
            color = 'FAD7D7' if 'KEV' in event else 'FEF9E7' if 'planned' in event else 'EBF5FB'
            cells[1].find('.//'+W+'shd').set(W+'fill', color)
        if name == 'related' and index:
            for cell in cells[1:3]:
                cell.find('.//'+W+'shd').set(W+'fill', 'FEF0E6' if index % 2 else 'EBF5FB')
        table.append(row)


def hyperlink(p, rels, name, url):
    rid = 'link' + str(len(rels))
    ET.SubElement(rels, 'Relationship', Id=rid, Type=R+'/hyperlink', Target=url, TargetMode='External')
    a = ET.SubElement(p, W+'hyperlink', {'{'+R+'}id': rid})
    run = ET.SubElement(a, W+'r')
    props = ET.SubElement(run, W+'rPr')
    for key, value in [('color', '2471A3'), ('u', 'single'), ('sz', '18')]:
        ET.SubElement(props, W+key, {W+'val': value})
    set_text(ET.SubElement(run, W+'t'), name)


def paragraphs(body, key, entries, rels, links=False):
    prototype = next(p for p in body.findall(W+'p') if p.findtext(W+'r/'+W+'t') == '{{'+key+'}}')
    position = list(body).index(prototype)
    body.remove(prototype)
    for i, (label, value) in enumerate(entries):
        p = deepcopy(prototype)
        set_text(p.find(W+'r/'+W+'t'), label + '  ' if label else '')
        if links:
            hyperlink(p, rels, value, value)
        else:
            set_text(ET.SubElement(ET.SubElement(p, W+'r'), W+'t'), value)
        body.insert(position+i, p)


def word_document(a: Advisory):
    with ZipFile(MASTER) as source:
        parts = {name: source.read(name) for name in source.namelist()}
    document = ET.fromstring(parts['word/document.xml'])
    body = document.find(W+'body')
    # Writer expects unprefixed relationships. Keep the default namespace local
    # to this part so other XML exporters in the API are unaffected.
    rels = ET.Element('Relationships', xmlns=RELS)
    for relation in ET.fromstring(parts['word/_rels/document.xml.rels']):
        ET.SubElement(rels, 'Relationship', relation.attrib)
    summary, _, versions, timeline, related = body.findall(W+'tbl')
    advisory_id = 'VA-' + a.id.removeprefix('CVE-')
    active = a.exploited.startswith('Yes') and not a.rejected
    banner = '⚠   ACTIVELY EXPLOITED  —  ' + a.exploited.removeprefix('Yes — ') if active else 'Exploitation status  —  Unknown'
    if a.rejected:
        banner = 'REJECTED CVE  —  Review the source record'
    if not active:
        body[4].find('.//'+W+'shd').set(W+'fill', 'EBF5FB')
        body[4].find('.//'+W+'color').set(W+'val', '1A3A5C')
    fields = dict(title=f'{a.id}  —  {a.product}', name=a.name,
                    severity_banner=f'●  {a.severity.upper()}  —  CVSS {a.score.split(" (")[0]}',
                    exploitation_banner=banner, advisory=advisory_id, id=a.id, severity=a.severity.upper(),
                    scores='\n'.join(a.scores), epss=a.epss, product=a.product,
                    affected=a.by_product('affected'), fixed=a.by_product('fixed'), patches='Not available',
                    disclosed=a.published, kev=a.kev, exploited=a.exploited, summary=a.summary,
                    context=f'Exploited in the wild — {a.exploited}. Patch availability — {a.patch.splitlines()[0]}.',
                    kind=a.kind, cwes=a.cwes, owasp=UNKNOWN, technique=UNKNOWN,
                    authentication=a.authentication, access=a.access,
                    related_heading=f'Related {a.product} Vulnerabilities (Same Product)')
    fill(body, fields)
    if a.patch_links:
        p = summary.findall(W+'tr')[8].findall(W+'tc')[1].find(W+'p')
        p.remove(p.find(W+'r'))
        for i, (name, url) in enumerate(a.patch_links):
            if i:
                ET.SubElement(ET.SubElement(p, W+'r'), W+'br')
            hyperlink(p, rels, name, url)
    matrix(versions, 'versions', [(p.name, p.affected, p.fixed if p.patch in ('Yes', UNKNOWN)
                                   else f'{p.fixed} · Patch availability — {p.patch}') for p in a.products])
    matrix(timeline, 'timeline', a.timeline)
    matrix(related, 'related', [(a.id, a.name, a.score, a.by_product('fixed')), *a.related])
    paragraphs(body, 'technical', [
        ('Affected scope', a.product),
        ('Prerequisites', f'Access — {a.access}. Authentication — {a.authentication}. User interaction — {a.interaction}.'),
        ('Potential impact', f'The vulnerability may allow an attacker to {a.impact}.' if a.impact else UNKNOWN),
    ], rels)
    paragraphs(body, 'remediation', [
        ('Check affected versions', 'Compare the deployed releases with the affected product versions above.'),
        *[('Vendor guidance' if step in a.solutions else 'Recommended action', step) for step in a.steps
          if step not in a.workarounds],
        ('Verify the fix', 'Confirm the deployed version and record the outcome with the application owner.')
    ], rels)
    paragraphs(body, 'workarounds', [('Vendor workaround', s) for s in a.workarounds] or [('', 'Not available')], rels)
    paragraphs(body, 'references', a.references, rels, links=True)
    parts['word/document.xml'] = ET.tostring(document, encoding='utf-8', xml_declaration=True)
    parts['word/_rels/document.xml.rels'] = ET.tostring(rels, encoding='utf-8', xml_declaration=True)
    short = a.product if len(a.product) <= 54 else a.product[:53]+'…'
    header = f'VULNERABILITY ADVISORY  |  {a.id}  |  {short}'
    footer = f'Security Operations  |  {a.id}  |  Advisory {advisory_id}  |  CONFIDENTIAL  |  {a.issued}'
    for file, key, value in [('word/header1.xml', b'{{header}}', header), ('word/footer2.xml', b'{{footer}}', footer)]:
        parts[file] = parts[file].replace(key, escape(value).encode())
    out = BytesIO()
    with ZipFile(out, 'w', ZIP_DEFLATED) as result:
        for name, data in parts.items():
            result.writestr(name, data)
    return out.getvalue()


def render(a: Advisory):
    writer = (shutil.which('libreoffice') or shutil.which('soffice')
              or shutil.which('libreoffice', path=str(Path(sys.prefix) / 'bin')))
    if not writer:
        raise HTTPException(503, 'PDF renderer unavailable. Install LibreOffice Writer on the API server.')
    with SLOTS, TemporaryDirectory(prefix='cve-advisory-') as directory:
        folder = Path(directory)
        docx = folder / 'advisory.docx'
        docx.write_bytes(word_document(a))
        try:
            subprocess.run([writer, '-env:UserInstallation='+(folder/'profile').as_uri(),
                            '--headless', '--norestore', '--convert-to', 'pdf:writer_pdf_Export',
                            '--outdir', directory, str(docx)], cwd=directory,
                           env={'HOME': directory, 'TMPDIR': directory, 'LANG': 'C.UTF-8', 'PATH': os.defpath},
                           capture_output=True, check=True, timeout=60)
            return docx.with_suffix('.pdf').read_bytes()
        except (OSError, subprocess.SubprocessError) as exc:
            raise HTTPException(503, 'PDF conversion failed. Check the Writer installation and retry.') from exc
