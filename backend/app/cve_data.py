"""Normalize public disclosures and retain the original evidence per provider."""
import re
from collections import defaultdict
from datetime import datetime, timezone
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from .models import CVERecord, GlobalCVE, now

CVE_ID = re.compile(r'CVE-[0-9]{4}-[0-9]{4,55}')
VERSIONS = ('4.0', '3.1', '3.0', '2.0')
SOURCES = {
    'list': ('CVE List', 'https://github.com/CVEProject/cvelistV5'),
    'history': ('CVE List reconciliation', 'https://github.com/CVEProject/cvelistV5'),
    'rss': ('CVEFeed.io RSS', 'https://cvefeed.io/rssfeed/latest.xml'),
    'services': ('CVE Services', 'https://www.cve.org/'),
    'nvd': ('NVD API 2.0', 'https://nvd.nist.gov/developers/vulnerabilities'),
    'feeds': ('NVD JSON 2.0', 'https://nvd.nist.gov/vuln/data-feeds'),
    'cisa': ('CISA KEV', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'),
    'vulncheck': ('VulnCheck KEV', 'https://www.vulncheck.com/kev'),
    'epss': ('FIRST EPSS', 'https://www.first.org/epss/'),
}


def utc(value):
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def insert(db, model):
    return (pg_insert if db.get_bind().dialect.name == 'postgresql' else sqlite_insert)(model)


def modified(source, data):
    if source in ('list', 'services'):
        return utc(data['cveMetadata'].get('dateUpdated'))
    if source == 'nvd':
        return utc(data.get('lastModified'))
    return utc(data.get('updated_at') or data.get('date_added') or data.get('dateAdded'))


def unique(items):
    return list(dict.fromkeys(item for item in items if item))


def score(scores, metric, source, origin):
    version = str(metric.get('version', ''))
    if version == '2':
        version = '2.0'
    try:
        value = float(metric['baseScore'])
    except (KeyError, TypeError, ValueError):
        return
    if version not in VERSIONS or not 0 <= value <= 10:
        return
    item = dict(version=version, score=value, vector=metric.get('vectorString'), source=source, origin=origin)
    if item not in scores:
        scores.append(item)


def describe(records):
    """Shared projection for detail and list. Compare versions before base scores."""
    data = {key: row.raw for key, row in records.items()}
    nvd, rss = data.get('nvd', {}), data.get('rss', {})
    official = sorted((s for s in ('list', 'services') if s in data),
                      key=lambda s: utc(records[s].modified) or datetime.min.replace(tzinfo=timezone.utc),
                      reverse=True)
    meta = data[official[0]]['cveMetadata'] if official else {}
    rejected = str(meta.get('state') or nvd.get('vulnStatus')).upper() == 'REJECTED'
    published = utc(meta.get('datePublished')) or utc(nvd.get('published')) or utc(rss.get('published'))
    descriptions, products, cwes, solutions, references, scores, titles, cpes = [], [], [], [], [], [], [], []
    for key in official:
        # Git and CVE Services distribute the same official document. A
        # superseded copy must not restore a score the CNA has corrected.
        # Its complete raw record remains available in the detail view.
        if key != official[0] and utc(records[key].modified) != utc(records[official[0]].modified):
            continue
        document = data[key]
        containers = document.get('containers', {})
        for container in [containers.get('cna', {}), *containers.get('adp', [])]:
            provider = container.get('providerMetadata', {})
            scorer = provider.get('shortName') or provider.get('orgId') or document['cveMetadata'].get('assignerShortName') or SOURCES[key][0]
            for metrics in container.get('metrics', []):
                for name, item in metrics.items():
                    if name.lower().startswith('cvss') and isinstance(item, dict):
                        score(scores, item, scorer, SOURCES[key][0])
            # A newer official record supersedes stale prose and affected ranges.
            if key != official[0]:
                continue
            titles.append(container.get('title'))
            for field in ('rejectedReasons', 'descriptions'):
                descriptions.extend(container.get(field, []))
            products.extend(container.get('affected', []))
            cpes.extend(container.get('cpeApplicability', []))
            for problem in container.get('problemTypes', []):
                for entry in problem.get('descriptions', []):
                    cwes.append(entry.get('cweId') or entry.get('description'))
            for field in ('solutions', 'workarounds'):
                solutions.extend(item.get('value') for item in container.get(field, []))
            references.extend(r.get('url') for r in container.get('references', []))
    for name, metrics in nvd.get('metrics', {}).items():
        if name.lower().startswith('cvss'):
            for item in metrics:
                score(scores, item.get('cvssData', {}), item.get('source') or 'NVD', 'NVD')
    descriptions.extend(nvd.get('descriptions', []))
    for weakness in nvd.get('weaknesses', []):
        cwes.extend(d.get('value') for d in weakness.get('description', []))
    for ref in nvd.get('references', []):
        references.append(ref.get('url'))
        if 'Patch' in (ref.get('tags') or []):
            solutions.append(ref.get('url'))
    cpes.extend(nvd.get('configurations', []))
    for key in ('cisa', 'vulncheck'):
        if key in data:
            entry = data[key]
            titles.append(entry.get('vulnerabilityName'))
            cwes.extend(entry.get('cwes') or [])
            if entry.get('shortDescription'):
                descriptions.append({'lang': 'en', 'value': entry['shortDescription']})
            if entry.get('vendorProject') or entry.get('product'):
                products.append({'vendor': entry.get('vendorProject'), 'product': entry.get('product')})
    descriptions.sort(key=lambda d: not str(d.get('lang')).lower().startswith('en'))
    texts = unique(d.get('value') for d in descriptions)
    names = unique(' / '.join(unique([p.get('vendor'), p.get('product'), p.get('packageName')]))
                   for p in products)
    titles = unique(titles + texts + [rss.get('title')])
    scores.sort(key=lambda x: (VERSIONS.index(x['version']), -x['score'], x['source']))
    return dict(title=(titles[0][:240] if titles else ''), product=', '.join(names)[:240],
                search=' '.join(titles + names + unique(cwes)).lower().replace('\x00', ''),
                descriptions=texts, affected=products, configurations=cpes, cwes=unique(cwes),
                solutions=unique(solutions), references=unique(references), scores=scores,
                published=published, rejected=rejected,
                modified=max((utc(records[s].modified) for s in (*official, 'nvd')
                              if s in records and records[s].modified), default=None))


def save_records(db, source, entries, *, generation=0, transport=None):
    """Serialize writers per ID, including concurrent first sightings. None withdraws a KEV entry."""
    if not entries:
        return
    ids = sorted(entries)
    if any(not CVE_ID.fullmatch(key) for key in ids):
        raise ValueError('Invalid CVE identifier')
    db.execute(insert(db, GlobalCVE).values([{'id': key} for key in ids]).on_conflict_do_nothing())
    rows = list(db.scalars(select(GlobalCVE).where(GlobalCVE.id.in_(ids)).order_by(GlobalCVE.id).with_for_update()))
    existing = defaultdict(dict)
    for item in db.scalars(select(CVERecord).where(CVERecord.cve_id.in_(ids))):
        existing[item.cve_id][item.source] = item
    for row in rows:
        records, payload = existing[row.id], entries[row.id]
        previous = records.get(source)
        if source in ('cisa', 'vulncheck'):
            # Withdraw the signal, retaining the last observed raw entry and
            # attribution. An identical entry can later become active again.
            active = getattr(row, source)
            setattr(row, source, payload is not None)
            if payload is None or (active and previous and previous.raw == payload):
                continue
        if payload is not None:
            raw, blob = payload if source == 'list' else (payload, None)
            if source in ('list', 'services'):
                meta = raw['cveMetadata']
                if meta['cveId'] != row.id or meta['state'] not in ('PUBLISHED', 'REJECTED'):
                    raise ValueError('Invalid official record')
            stamp = modified(source, raw)
            if previous:
                # A concurrent live poll can be ahead of the pinned history snapshot.
                if source == 'list' and previous.generation > generation:
                    continue
                if source in ('services', 'nvd') and previous.modified and (not stamp or stamp < utc(previous.modified)):
                    continue
                if source not in ('cisa', 'vulncheck') and previous.raw == raw and previous.blob == blob:
                    continue
            record = previous or CVERecord(source=source, cve_id=row.id)
            record.raw, record.modified, record.blob = raw, stamp, blob
            record.captured, record.generation, record.transport = now(), generation, transport
            records[source] = record
            db.add(record)
        details = describe(records)
        best = details['scores'][0] if details['scores'] else {}
        row.cvss, row.version, row.scorer = best.get('score'), best.get('version'), best.get('source')
        for field in ('title', 'product', 'search', 'published', 'modified', 'rejected'):
            setattr(row, field, details[field])
        if 'list' in records or 'services' in records or row.rejected:
            row.lookup_after = None
        elif source in ('rss', 'cisa', 'vulncheck') and row.lookup_after is None:
            row.lookup_after = now()
