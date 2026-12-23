"""Binary-only expiry. The command line exposes read-only operations only."""
import argparse
from datetime import timedelta, timezone
import json
import logging
from pathlib import Path
import re

from sqlalchemy import or_, select, update

from . import storage
from .config import settings
from .lifecycle import storage_guard
from .models import Job, Sample, Session, Upload, now

log = logging.getLogger('sentinel.packages')
LIFETIME = timedelta(hours=72)
DIGEST = re.compile(r'[a-f0-9]{64}')


def deadline(sample):
    stamp = sample.uploaded_at
    if not stamp:
        return None
    if stamp.tzinfo is None:  # SQLite stores UTC without an offset.
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc) + LIFETIME


def describe(sample):
    return dict(binary_status='Expired' if sample.binary_expired_at else
                'Available' if sample.uploaded_at else 'Needs review', binary_expires_at=deadline(sample))


def review_inventory(db):
    """Report unclaimed keys without treating mtimes as proof of age or ownership."""
    samples = set(db.scalars(select(Sample.sha256).where(Sample.binary_expired_at.is_(None))))
    uploads = set(db.scalars(select(Upload.id)))
    uploads.update(db.scalars(select(Job.id)))  # Legacy per-analysis scratch
    for key, _ in storage.objects('samples/'):
        if key[8:] not in samples and not key.startswith('samples/.tmp-'):
            yield key
    for key, _ in storage.objects('uploads/'):
        if key.split('/')[1] not in uploads:
            yield key


def expire_one(db, identifier, at, dry_run):
    from .retention import FINISHED

    # Coordinate with new submissions, shared hashes and new analyses. Recheck
    # after acquiring the lock, since a newer upload may have replaced the file.
    storage_guard(db, shared=dry_run)
    sample = db.get(Sample, identifier, with_for_update=not dry_run)
    if not sample or sample.binary_expired_at:
        return 'skip', 0
    if not deadline(sample) or not DIGEST.fullmatch(sample.sha256) or sample.size < 1:
        return 'review', 0
    if deadline(sample) > at:
        return 'skip', 0
    jobs = select(Job.id).where(Job.sample_id == sample.id)
    if not db.scalar(jobs.limit(1)):
        return 'review', 0
    if db.scalar(jobs.where(Job.status.not_in(FINISHED)).limit(1)):
        return 'active', 0
    key = 'samples/' + sample.sha256
    try:
        amount = storage.package_bytes(key, sample.size)
    except ValueError:
        return 'review', 0
    if not dry_run:
        if amount is not None:
            storage.delete(key)
        # A failed delete or commit leaves the entire transaction retryable.
        sample.binary_expired_at = at
        db.execute(update(Upload).where(Upload.analysis_id.in_(jobs), Upload.state == 'COMPLETED')
                   .values(state='EXPIRED').execution_options(synchronize_session=False))
    return ('eligible' if amount else 'missing'), amount or 0


def expire_packages(session=Session, at=None, *, dry_run=True, inventory=False):
    from .retention import utc

    at = utc(at or now())
    stats = dict(eligible=0, reclaimable_bytes=0, deleted=0, bytes_freed=0, failed=0,
                 active=0, missing=0, review=[])
    with session() as db:
        ids = list(db.scalars(select(Sample.id).where(Sample.binary_expired_at.is_(None),
            or_(Sample.uploaded_at <= at - LIFETIME, Sample.uploaded_at.is_(None)))))
    for identifier in ids:
        try:
            with session.begin() as db:
                result, amount = expire_one(db, identifier, at, dry_run)
            if result == 'review':
                stats['review'].append('sample_id=' + identifier)
            elif result != 'skip':
                stats[result] += 1
                stats['reclaimable_bytes'] += amount
                if not dry_run and result == 'eligible':
                    stats['deleted'] += 1
                    stats['bytes_freed'] += amount
        except Exception as exc:
            stats['failed'] += 1
            log.error('package_expiry_failed sample_id=%s error=%s', identifier, type(exc).__name__)
    if inventory or dry_run:
        try:
            with session() as db:
                stats['review'].extend(review_inventory(db))
        except Exception as exc:
            stats['failed'] += 1
            log.error('package_inventory_failed error=%s', type(exc).__name__)
    if not dry_run and (ids or inventory or stats['failed']):
        log.warning('package_expiry deleted=%d bytes_freed=%d failed=%d active=%d missing=%d review=%d',
                    *(stats[k] for k in ('deleted', 'bytes_freed', 'failed', 'active', 'missing')),
                    len(stats['review']))
    return stats


def location():
    root = (str(Path(settings.local_storage_path).resolve()) if settings.storage_backend == 'filesystem'
            else 's3://' + settings.storage_bucket)
    return dict(backend=settings.storage_backend, packages=root + '/samples/<sha256>',
                chunks=root + '/uploads/<upload-id>/chunks/<offset>',
                scratch=str(Path(settings.worker_temp_path).resolve()), reserve_bytes=settings.storage_reserve_bytes)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--location', action='store_true', help='Show configured paths without credentials')
    action.add_argument('--dry-run', action='store_true', help='Estimate reclaimable bytes without changing files or rows')
    args = parser.parse_args()
    report = location() if args.location else expire_packages()
    print(json.dumps(report, indent=2))
    if report.get('failed'):
        raise SystemExit(1)
