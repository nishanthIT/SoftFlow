"""Durable per-source scheduling shared by Celery and the one-shot collector."""
import argparse
from datetime import timedelta
from email.utils import parsedate_to_datetime
import logging
import subprocess
import time
import httpx
from sqlalchemy import select, func
from .cve_data import SOURCES, utc
from .models import CVESync, now

log = logging.getLogger('sentinel.cve')
INTERVAL = {'list': 60, 'history': 86400, 'rss': 60, 'services': 60, 'nvd': 7200,
            'feeds': 7200, 'cisa': 900, 'vulncheck': 900, 'epss': 86400}
# Fetch fallback IDs before a potentially long first Git transfer.
ORDER = ('rss', 'list', 'services', 'cisa', 'vulncheck', 'nvd', 'feeds', 'history', 'epss')


class Unavailable(Exception):
    """Only fixed, non-secret messages may be exposed."""


def retry_seconds(value):
    try:
        if value.isdigit():
            return int(value)
        return max(0, (utc(parsedate_to_datetime(value)) - now()).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return 0


def failure(error):
    if isinstance(error, Unavailable):
        return str(error), 0
    if isinstance(error, httpx.HTTPStatusError):
        status = error.response.status_code
        message = 'Credential rejected or access denied' if status in (401, 403) else 'Source request failed'
        return f'{message} (HTTP {status})', retry_seconds(error.response.headers.get('Retry-After', ''))
    if isinstance(error, (subprocess.SubprocessError, FileNotFoundError)):
        return 'Git mirror unavailable. Check Git, disk space and repository access.', 0
    if isinstance(error, httpx.RequestError):
        return 'Network request failed or timed out', 0
    return 'Import failed (' + type(error).__name__ + ')', 0


class Job:
    def __init__(self, session, source):
        self.session, self.source = session, source
        self.started = time.monotonic()
        state = self.state(source)
        self.cursor = state.checkpoint if state else {}
        self.recovering = bool(state and state.failures)

    def state(self, source):
        with self.session() as db:
            return db.get(CVESync, source)

    def yield_due(self):
        return time.monotonic() - self.started >= 40

    def save(self, db, cursor, progress):
        row = db.get(CVESync, self.source)
        if not row:
            row = CVESync(source=self.source)
            db.add(row)
        row.checkpoint, row.progress = cursor, progress
        row.next_run = None
        self.cursor = cursor
        return row

    def complete(self, db, cursor, progress):
        row = self.save(db, cursor, progress)
        row.failures, row.last_success = 0, now()
        # Beat wakes on minute boundaries. A poll that took a few seconds
        # must not postpone the next check by a whole additional minute.
        started_at = now() - timedelta(seconds=time.monotonic() - self.started)
        row.next_run = started_at.replace(second=0, microsecond=0) + timedelta(seconds=INTERVAL[self.source])

    def finish(self, cursor, progress):
        with self.session.begin() as db:
            self.complete(db, cursor, progress)

    def failed(self, error):
        message, retry = failure(error)
        with self.session.begin() as db:
            row = db.get(CVESync, self.source)
            if not row:
                row = CVESync(source=self.source, failures=0)
                db.add(row)
            row.failures += 1
            row.failed_at, row.last_error = now(), message
            backoff = min(3600, 60 * 2 ** min(row.failures - 1, 6))
            if self.source in ('list', 'rss'):
                backoff = 0  # Next Beat tick, unless the source requested a longer wait.
            row.next_run = now() + timedelta(seconds=min(max(backoff, retry), 31536000))
        log.warning('CVE source %s: %s', self.source, message)

    def due(self):
        state = self.state(self.source)
        if self.source == 'rss':
            live = self.state('list')
            if live and not live.failures and live.last_success and utc(live.last_success) > now() - timedelta(minutes=3):
                return False
        if self.source == 'feeds':
            api = self.state('nvd')
            if not (api and api.failures) and not self.cursor.get('year'):
                return False
        if state and state.next_run and utc(state.next_run) > now():
            if state.failures:
                return False
            if self.source == 'history':
                live = self.state('list')
                rss = self.state('rss')
                if not live or live.failures or not live.last_success:
                    return False
                # Also cover an unclean shutdown where the failed poll had
                # no opportunity to record an error before RSS was used.
                return (live.checkpoint.get('reconcile') != self.cursor.get('reconcile')
                        or bool(rss and rss.last_success and state.last_success
                                and state.last_success < rss.last_success <= live.last_success))
            return False
        return True


def run(source, session, *, force=False):
    from . import cve_git, cve_sources
    handlers = {'list': cve_git.poll, 'history': cve_git.reconcile, 'rss': cve_sources.rss,
                'services': cve_sources.services, 'cisa': cve_sources.kev, 'vulncheck': cve_sources.kev,
                'epss': cve_sources.epss, 'nvd': cve_sources.nvd, 'feeds': cve_sources.feeds}
    with session() as guard:
        # Released on disconnect, even if a worker dies between committed batches.
        if guard.get_bind().dialect.name == 'postgresql' and not guard.scalar(
                select(func.pg_try_advisory_xact_lock(83246020, ORDER.index(source)))):
            return 'busy'
        job = Job(session, source)
        if not job.due() and (not force or job.recovering):
            return 'waiting'
        try:
            handlers[source](job)
            return 'ok'
        except Exception as error:
            job.failed(error)
            return 'failed'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', choices=['start', *SOURCES])
    args = parser.parse_args()
    if args.source == 'start':
        from .tasks import collect_cves
        for key in ORDER:
            collect_cves.delay(key)
        print('Queued CVE collection. The scheduler continues unfinished imports every minute.')
    else:
        from .models import Session
        result = run(args.source, Session, force=True)
        print(args.source, result)
        return int(result == 'failed')


if __name__ == '__main__':
    raise SystemExit(main())
