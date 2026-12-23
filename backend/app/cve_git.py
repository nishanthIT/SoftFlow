"""A bare, shallow CVE List mirror. Never check out or execute repository contents."""
import json
import os
from pathlib import Path
import re
import subprocess
from sqlalchemy import select
from .config import settings
from .cve_data import CVE_ID, save_records
from .models import CVERecord, now

UPSTREAM = 'https://github.com/CVEProject/cvelistV5.git'
BATCH = 400


def git(*args, stdin=None, timeout=90):
    directory = Path(settings.worker_temp_path) / 'cvelist.git'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
    return subprocess.run(['git', *args], cwd=directory, env=env, timeout=timeout, check=True,
                          input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def available(sha):
    if not sha or not re.fullmatch('[0-9a-f]{40,64}', sha):
        return False
    try:
        git('cat-file', '-e', sha + '^{commit}')
        return True
    except subprocess.CalledProcessError:
        return False


def fetch():
    git('init', '--bare', '--quiet')
    git('fetch', '--quiet', '--no-tags', '--depth=1', '--force', UPSTREAM,
        'refs/heads/main:refs/heads/current', timeout=1800)
    return git('rev-parse', 'refs/heads/current').decode().strip()


def tree(commit, previous=None):
    if previous:
        raw = git('diff-tree', '-r', '--no-commit-id', '--no-renames', '--no-abbrev',
                  '--diff-filter=AMT', previous, commit, '--', 'cves/')
    else:
        raw = git('ls-tree', '-r', commit, '--', 'cves/')
    result = []
    for line in raw.splitlines():
        info, path = line.split(b'\t', 1)
        filename = path.rsplit(b'/', 1)[-1]
        if not filename.startswith(b'CVE-') or not filename.endswith(b'.json'):
            continue
        identifier = filename[:-5].decode('ascii')
        if not CVE_ID.fullmatch(identifier):
            raise ValueError('Unexpected CVE path')
        blob = info.split()[3 if previous else 2].decode('ascii')
        result.append((identifier, blob))
    if not result and not previous:
        raise ValueError('Empty CVE List')
    result.reverse()  # Most recent year first during the initial load.
    return result


def read_blobs(pairs):
    from io import BytesIO
    output = BytesIO(git('cat-file', '--batch', stdin=''.join(blob + '\n' for _, blob in pairs).encode()))
    for identifier, blob in pairs:
        sha, kind, size = output.readline().split()
        if sha.decode() != blob or kind != b'blob':
            raise ValueError('Missing CVE blob')
        record = json.loads(output.read(int(size)))
        if output.read(1) != b'\n':
            raise ValueError('Truncated CVE blob')
        yield identifier, (record, blob)


def poll(job):
    cursor = job.cursor
    previous = cursor.get('commit') or cursor.get('baseline')
    # Finish an interrupted diff against the exact same immutable target.
    head = cursor.get('target')
    if not available(head):
        if not previous:
            with job.session.begin() as db:
                job.save(db, cursor, 'Downloading the Git snapshot')
        head = fetch()
    if not available(previous):
        # The full snapshot has its own checkpoint. Live deltas can start
        # immediately, including after losing the local mirror.
        job.finish({'baseline': head, 'generation': cursor.get('generation', 0) + 1,
                    'reconcile': now().isoformat()}, 'Snapshot ready for reconciliation')
        return
    if head != previous:
        changes = tree(head, previous)
        generation = cursor['generation'] + 1
        start = cursor.get('offset', 0) if cursor.get('target') == head else 0
        for offset in range(start, len(changes), BATCH):
            batch = changes[offset:offset + BATCH]
            with job.session.begin() as db:
                save_records(db, 'list', dict(read_blobs(batch)), generation=generation)
                job.save(db, {**cursor, 'target': head, 'offset': offset + len(batch)},
                         f'{offset + len(batch):,} / {len(changes):,} changes')
        cursor = {'commit': head, 'generation': generation, 'reconcile': cursor['reconcile']}
    if job.recovering:
        cursor = {**cursor, 'reconcile': now().isoformat()}
    job.finish(cursor, 'Tracking ' + head[:10])


def reconcile(job):
    live = job.state('list')
    if not live or not live.checkpoint:
        return
    current = live.checkpoint
    cursor = job.cursor
    if not cursor.get('target') or not available(cursor['target']):
        target = current.get('commit') or current['baseline']
        if not available(target):
            return
        cursor = dict(target=target, generation=current['generation'], offset=0,
                      reconcile=current['reconcile'])
    entries = tree(cursor['target'])
    for offset in range(cursor['offset'], len(entries), BATCH):
        batch = entries[offset:offset + BATCH]
        with job.session.begin() as db:
            existing = dict(db.execute(select(CVERecord.cve_id, CVERecord.blob).where(
                CVERecord.source == 'list', CVERecord.cve_id.in_([key for key, _ in batch]))).all())
            missing = [(key, blob) for key, blob in batch if existing.get(key) != blob]
            if missing:
                save_records(db, 'list', dict(read_blobs(missing)), generation=cursor['generation'])
            done = offset + len(batch)
            job.save(db, {**cursor, 'offset': done}, f'{done:,} / {len(entries):,} records')
        if job.yield_due():
            return
    job.finish({'commit': cursor['target'], 'reconcile': cursor['reconcile']},
               f'{len(entries):,} records reconciled')
