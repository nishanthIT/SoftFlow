"""Public feed adapters. Checkpoint only committed batches, never an HTTP cursor alone."""
import csv
from datetime import date, timedelta
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import io
import itertools
from pathlib import Path
import re
import tempfile
import time
from contextlib import contextmanager
import httpx
import ijson
from defusedxml import ElementTree
from redis import Redis
from sqlalchemy import delete, select
from .config import settings
from .cve_data import CVE_ID, SOURCES, insert, save_records, utc
from .cve_sync import Unavailable
from .models import EPSS, GlobalCVE, now

VULNCHECK = 'https://api.vulncheck.com/v3/index/vulncheck-kev'
EPSS_CSV = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
NVD_FEED = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz'


def batches(sequence, size=400):
    iterator = iter(sequence)
    while batch := list(itertools.islice(iterator, size)):
        yield batch


def request(url, *, params=None, headers=None):
    # Never forward authenticated headers through a redirect. Reject credential
    # echoes before storing raw evidence or returning it through the workspace.
    response = httpx.get(url, params=params, headers=headers,
                         follow_redirects=not headers, timeout=settings.request_timeout)
    response.raise_for_status()
    if headers and any(secret and secret.encode() in response.content
                       for secret in (settings.nvd_api_key.strip(), settings.vulncheck_api_token.strip())):
        raise Unavailable('Source returned an unsafe response')
    return response


@contextmanager
def compressed(url):
    directory = Path(settings.worker_temp_path)
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=directory) as file:
        fingerprint = hashlib.sha256()
        with httpx.stream('GET', url, follow_redirects=True, timeout=settings.request_timeout) as response:
            response.raise_for_status()
            for part in response.iter_bytes(256 * 1024):
                file.write(part)
                fingerprint.update(part)
        file.seek(0)
        with gzip.GzipFile(fileobj=file) as decoded:
            yield decoded, fingerprint.hexdigest()


def rss(job):
    response = request(SOURCES['rss'][1])
    if len(response.content) > 8 * 1024 * 1024:
        raise ValueError('Unexpected RSS size')
    records = {}
    for item in ElementTree.fromstring(response.content).iter('item'):
        raw = {child.tag: child.text or '' for child in item}
        match = CVE_ID.search(raw.get('title', '') + ' ' + raw.get('link', ''))
        if match:
            raw['xml'] = ElementTree.tostring(item, encoding='unicode')
            try:
                raw['published'] = parsedate_to_datetime(raw.get('pubDate', '')).isoformat()
            except (ValueError, TypeError, OverflowError):
                pass
            records[match[0]] = raw
    if not records:
        raise ValueError('Empty RSS feed')
    with job.session.begin() as db:
        save_records(db, 'rss', records)
        job.complete(db, {'ids': sorted(records)}, f'{len(records)} IDs · XML fallback')


def services(job):
    # Lookups are queued durably on first RSS/KEV sighting. A 404 (publication
    # lag) must not starve every other newly published disclosure.
    with job.session() as db:
        ids = list(db.scalars(select(GlobalCVE.id).where(GlobalCVE.lookup_after <= now())
                              .order_by(GlobalCVE.lookup_after, GlobalCVE.id).limit(25)))
    for index, identifier in enumerate(ids):
        if index:
            time.sleep(1)
        try:
            record = request(settings.cve_api_url.rstrip('/') + '/' + identifier).json()
        except httpx.HTTPStatusError as error:
            if error.response.status_code != 404:
                raise
            with job.session.begin() as db:
                row = db.get(GlobalCVE, identifier, with_for_update=True)
                if row.lookup_after:
                    row.lookup_after = now() + timedelta(minutes=15)
            continue
        with job.session.begin() as db:
            save_records(db, 'services', {identifier: record})
            job.save(db, {'id': identifier}, f'{index + 1} / {len(ids)} lookups')
        if job.yield_due():
            return
    if ids:
        job.finish(job.cursor, 'Individual lookups complete')


def vulncheck_catalog():
    token = settings.vulncheck_api_token.strip()
    if not token:
        raise Unavailable('VulnCheck token missing')
    if not token.isascii() or not token.isprintable():
        raise Unavailable('Invalid VulnCheck token')
    cursor, seen, records, count = None, set(), {}, 0
    while True:
        params = {'limit': 500, **({'cursor': cursor} if cursor else {'start_cursor': ''})}
        page = request(VULNCHECK, headers={'Authorization': 'Bearer ' + token}, params=params).json()
        meta = page['_meta']
        for entry in page['data']:
            ids = entry['cve']
            if not ids:
                raise ValueError('Missing VulnCheck identifiers')
            for key in [ids] if isinstance(ids, str) else ids:
                records[key] = entry
            count += 1
        cursor = meta.get('next_cursor')
        if not cursor:
            if meta.get('truncated') or int(meta.get('total_count', count)) > count:
                raise ValueError('Truncated VulnCheck catalog')
            return records
        if cursor in seen or not page['data']:
            raise ValueError('Invalid VulnCheck pagination')
        seen.add(cursor)
        time.sleep(1)


def kev(job):
    if job.source == 'cisa':
        catalog = request(settings.cisa_kev_url).json()
        records = {item['cveID']: item for item in catalog['vulnerabilities']}
        if len(records) != int(catalog.get('count', len(records))):
            raise ValueError('Incomplete CISA catalog')
    else:
        records = vulncheck_catalog()
    if not records:
        raise ValueError('Empty KEV catalog')
    # Load the complete snapshot before withdrawing any previous matches.
    with job.session.begin() as db:
        existing = set(db.scalars(select(GlobalCVE.id).where(getattr(GlobalCVE, job.source))))
        changes = {**records, **dict.fromkeys(existing - records.keys())}
        for batch in batches(sorted(changes)):
            save_records(db, job.source, {key: changes[key] for key in batch})
        job.complete(db, {'count': len(records), 'as_of': now().isoformat()}, f'{len(records):,} active entries')


def epss(job):
    with compressed(EPSS_CSV) as (file, fingerprint):
        lines = io.TextIOWrapper(file, encoding='utf-8-sig', newline='')
        header = next(lines)
        match = re.search(r'score_date\s*:\s*(\d{4}-\d{2}-\d{2})', header)
        if not match:
            raise ValueError('Missing EPSS date')
        day = date.fromisoformat(match[1])
        # The current URL can switch days or be corrected during a retry.
        # Only skip committed rows of a byte-identical file.
        count = job.cursor.get('count', 0) if job.cursor.get('loading') == fingerprint else 0
        rows_to_read = itertools.islice(csv.DictReader(lines), count, None)
        for batch in batches(rows_to_read, 2000):
            rows = {}
            for raw in batch:
                key, probability, percentile = raw['cve'], float(raw['epss']), float(raw['percentile'])
                if not CVE_ID.fullmatch(key) or not 0 <= probability <= 1 or not 0 <= percentile <= 1:
                    raise ValueError('Invalid EPSS row')
                rows[key] = dict(cve_id=key, probability=probability, percentile=percentile,
                                 score_date=day, raw={**raw, 'metadata': header.strip()})
            count += len(batch)
            with job.session.begin() as db:
                stmt = insert(db, EPSS).values(list(rows.values()))
                db.execute(stmt.on_conflict_do_update(index_elements=['cve_id'],
                    set_={k: stmt.excluded[k] for k in ('probability', 'percentile', 'score_date', 'raw')},
                    where=EPSS.score_date <= day))
                job.save(db, {'loading': fingerprint, 'count': count}, f'{count:,} scores loaded')
            if job.yield_due():
                return
    if not count:
        raise ValueError('Empty EPSS file')
    with job.session.begin() as db:
        db.execute(delete(EPSS).where(EPSS.score_date < day))
        job.complete(db, {'date': day.isoformat(), 'count': count}, f'{count:,} scores · {day}')


def nvd_rate(key):
    # Share the existing scanner's NVD budget across all worker processes.
    with Redis.from_url(settings.redis_url, socket_connect_timeout=3, socket_timeout=3) as redis:
        while not redis.set('intelligence:nvd:rate', '1', nx=True, px=650 if key else 6200):
            time.sleep(.25)


def nvd_page(params, cursor):
    key = settings.nvd_api_key.strip()
    if key and (not key.isascii() or not key.isprintable()):
        cursor['invalid_key'] = True
    if key and not cursor.get('invalid_key'):
        nvd_rate(key)
        try:
            return request(settings.nvd_api_url, headers={'apiKey': key}, params=params).json()
        except httpx.HTTPStatusError as error:
            if error.response.status_code not in (400, 401, 403, 404) or 'Retry-After' in error.response.headers:
                raise
            cursor['invalid_key'] = True
    nvd_rate(None)
    return request(settings.nvd_api_url, params=params).json()


def save_nvd(db, records, transport):
    for group in batches(records):
        data = {}
        for item in group:
            cve = item['cve']
            if not utc(cve['lastModified']):
                raise ValueError('Missing NVD modification date')
            data[cve['id']] = cve
        save_records(db, 'nvd', data, transport=transport)


def stamp(value):
    return value.isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def nvd(job):
    cursor = dict(job.cursor)
    while True:
        if 'end' not in cursor:
            start = utc(cursor.get('through'))
            # Unfiltered first pass. Pin each later window and overlap boundaries.
            cursor = {'end': stamp(min(now(), start + timedelta(days=119)) if start else now()), 'offset': 0}
            if start:
                cursor.update(through=stamp(start), start=stamp(start - timedelta(minutes=5)))
        offset = cursor['offset']
        params = dict(startIndex=offset, resultsPerPage=2000)
        if 'start' in cursor:
            params.update(lastModStartDate=cursor['start'], lastModEndDate=cursor['end'])
        page = nvd_page(params, cursor)
        total, records = int(page['totalResults']), page['vulnerabilities']
        if offset and 'start' in cursor and cursor.get('total') != total:
            # A moving result set can shift records across page boundaries.
            cursor['offset'] = 0
            continue
        if (int(page['startIndex']) != offset or offset + len(records) > total
                or (not records and (offset < total or 'start' not in cursor))):
            raise ValueError('Incomplete NVD page')
        cursor.update(offset=offset + len(records), total=total)
        with job.session.begin() as db:
            save_nvd(db, records, 'API 2.0')
            if cursor['offset'] == total:
                # Commit the watermark with the final page. Never persist an
                # out-of-range startIndex if the process stops here.
                cursor = {'through': cursor['end'], 'invalid_key': cursor.get('invalid_key', False)}
                if now() - utc(cursor['through']) < timedelta(minutes=5):
                    job.complete(db, cursor, f'Up to date through {cursor["through"]}')
                    return
                job.save(db, cursor, f'Backfilled through {cursor["through"]}')
            else:
                job.save(db, cursor, f'{cursor["offset"]:,} / {total:,} records · through {cursor["end"]}')
        if job.yield_due():
            return


def load_feed(job, suffix):
    count = 0
    with compressed(NVD_FEED.format(suffix)) as (file, fingerprint):
        if job.cursor.get('loading') == fingerprint:
            count = job.cursor['count']
        records = ijson.items(file, 'vulnerabilities.item', use_float=True)
        for batch in batches(itertools.islice(records, count, None)):
            with job.session.begin() as db:
                save_nvd(db, batch, 'JSON 2.0')
                count += len(batch)
                job.save(db, {**job.cursor, 'loading': fingerprint, 'count': count}, f'{suffix} · {count:,} records')
    if not count:
        raise ValueError('Empty NVD feed')
    return count


def feeds(job):
    # The modified file covers eight days. Old CVEs can change today, so a
    # longer gap requires every CVE year, not just the year of the outage.
    cursor = dict(job.cursor)
    api = job.state('nvd')
    since = utc(api.checkpoint.get('through')) if api else None
    if not cursor.get('year'):
        # An earlier complete fallback can bridge a continuing API outage.
        covered = max((point for point in (since, utc(cursor.get('modified'))) if point), default=None)
        count = load_feed(job, 'modified')
        if covered and now() - covered < timedelta(days=7):
            job.finish({**cursor, 'modified': now().isoformat()}, f'{count:,} modified records')
            return
        cursor = {'year': now().year, 'modified': now().isoformat()}
    while cursor['year'] >= 2002:
        year = cursor['year']
        with job.session.begin() as db:
            job.save(db, cursor, f'Backfilling {year}')
        load_feed(job, year)
        cursor = {**cursor, 'year': year - 1}
        with job.session.begin() as db:
            job.save(db, cursor, f'Completed {year}')
        if job.yield_due():
            return
    load_feed(job, 'modified')
    # Never advance the API watermark from a fallback file.
    job.finish({'full': now().isoformat(), 'modified': now().isoformat()},
               'All annual feeds and modified feed loaded')
