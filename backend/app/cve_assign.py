"""Server-owned, paged assignment previews. Confirmation never reruns the filters."""
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import Field
from sqlalchemy import case, func, literal, or_, select, text, update
from sqlalchemy.orm import aliased

from . import auth
from .cve_api import Filters, feed_conditions, policy, signal
from .cve_data import insert, utc
from .cve_scope import global_view, visibility
from .models import (AssignmentBatch as Batch, AssignmentItem as Item, CVEWork as Work,
                     EPSS, GlobalCVE as CVE, User, now)

router = APIRouter(prefix='/api/cves/assignments', tags=['CVE assignments'])
Band = Literal['P1', 'P2', 'P3', 'P4', 'Pending']
PREVIEW_LIFETIME = timedelta(minutes=30)


class Selection(auth.Input):
    # Exactly one source is required, so an empty selection can never mean all.
    ids: list[str] | None = Field(None, min_length=1)
    filters: Filters | None = None
    reassign: bool = False


class Plan(Selection):
    analysts: list[str] = Field(min_length=1)
    mode: Literal['equal', 'mapped']
    mapping: dict[Band, list[str]] = Field(default_factory=dict)


def roster(db, selected=None):
    # This application has one workspace. Resolve effective role grants and
    # user-specific denials in exactly the same way as authentication.
    query = select(User).where(User.active, User.deleted_at.is_(None)).order_by(User.username)
    if selected is not None:
        query = query.where(User.id.in_(selected)).with_for_update(read=True)
    people = {}
    for user in db.scalars(query):
        grants = set(auth.permissions(db, user))
        if 'scan.view' in grants and grants.intersection({'scan.execute', 'scan.manage'}):
            people[user.id] = user.username
    if selected is not None and (not people or len(people) != len(selected)):
        raise HTTPException(409, 'Analyst eligibility changed. Check the available analysts again.')
    return people


@router.get('/analysts')
def analysts():
    with auth.session_factory()() as db:
        return [dict(id=key, name=name) for key, name in roster(db).items()]


def candidates(db, body):
    if (body.ids is None) == (body.filters is None):
        raise HTTPException(422, 'Choose selected rows or the filtered feed')
    rank = signal(policy(db))
    conditions = feed_conditions(body.filters, rank) if body.filters else [CVE.id.in_(body.ids)]
    if not body.reassign:
        conditions.append(Work.owner_id.is_(None))
    # The feed has additional P4 and Pending bands. Rejected is outside triage.
    band = case((rank == 'Pending', 'Pending'), else_=func.substr(rank, 1, 2))
    return (select(CVE.id, band.label('band'), Work.owner_id, func.coalesce(Work.owner_version, 0).label('revision'))
            .outerjoin(EPSS, EPSS.cve_id == CVE.id).outerjoin(Work, Work.cve_id == CVE.id)
            .where(~CVE.rejected, *visibility(), *conditions).subquery())


@router.post('/count')
def count(body: Selection):
    with auth.session_factory()() as db:
        rows = candidates(db, body)
        counts = dict(db.execute(select(rows.c.band, func.count()).group_by(rows.c.band)).all())
        return dict(total=sum(counts.values()), counts=counts)


def destination(rows, plan, people, rotation):
    # One ordinal across ordered bands carries the remainder forward (5 P1
    # and 3 P2 gives 3/2 then 1/2). Mapped bands use independent ordinals.
    def distribute(ids, partition=None):
        if not ids:
            return literal(None)
        position = func.row_number().over(partition_by=partition, order_by=(rows.c.band, rows.c.id))
        return case(dict(enumerate(ids)), value=(position - 1 + rotation) % len(ids))

    if plan.mode == 'equal':
        return distribute(list(people))
    routes = {}
    for band, ids in plan.mapping.items():
        if len(ids) != len(set(ids)) or not set(ids) <= people.keys():
            raise HTTPException(422, 'Map each priority only to selected analysts')
        if ids:
            routes[band] = distribute([key for key in people if key in ids], rows.c.band)
    return case(routes, value=rows.c.band) if routes else literal(None)


@router.post('/preview')
def preview(body: Plan):
    with auth.session_factory().begin() as db:
        people = roster(db, body.analysts)
        batch = Batch(actor_id=auth.actor_context.get()['id'], analysts=list(people))
        db.add(batch)
        db.flush()
        rotation = db.scalar(select(func.count()).select_from(Batch).where(Batch.committed_at.is_not(None)))
        rows = candidates(db, body)
        owner = destination(rows, body, people, rotation)
        # Materialize in SQL, even for the entire multi-page feed.
        db.execute(insert(db, Item).from_select(
            ['batch_id', 'cve_id', 'priority', 'previous_id', 'owner_id', 'owner_version'],
            select(literal(batch.id), rows.c.id, rows.c.band, rows.c.owner_id, owner, rows.c.revision)))
        summary = {key: dict(id=key, name=name, counts={}, total=0)
                   for key, name in [*people.items(), (None, 'Unassigned')]}
        groups = (select(Item.owner_id, Item.priority, func.count()).where(Item.batch_id == batch.id)
                  .group_by(Item.owner_id, Item.priority))
        for key, band, number in db.execute(groups):
            summary[key]['counts'][band] = number
            summary[key]['total'] += number
        batch.changed = db.scalar(select(func.count()).select_from(Item).where(*changed_items(batch.id)))
        return dict(id=batch.id, rows=list(summary.values()), total=sum(r['total'] for r in summary.values()),
                    changed=batch.changed, expires_at=batch.created_at + PREVIEW_LIFETIME)


def changed_items(identifier):
    # Unmapped bands are skipped, never used to clear an existing owner.
    return (Item.batch_id == identifier, Item.owner_id.is_not(None),
            Item.owner_id.is_distinct_from(Item.previous_id))


def own_batch(db, identifier, lock=False):
    batch = db.get(Batch, identifier, with_for_update=lock)
    if not batch or batch.actor_id != auth.actor_context.get()['id']:
        raise HTTPException(404, 'Preview unavailable. Create a new preview.')
    if not global_view():
        inaccessible = select(Item.cve_id).outerjoin(Work, Work.cve_id == Item.cve_id).where(
            Item.batch_id == identifier, Work.owner_id.is_distinct_from(batch.actor_id)).limit(1)
        if db.scalar(inaccessible):
            raise HTTPException(404, 'Preview unavailable. Create a new preview.')
    if not batch.committed_at and utc(batch.created_at) + PREVIEW_LIFETIME <= now():
        raise HTTPException(409, 'This preview expired. Review a new preview before saving.')
    return batch


@router.get('/{identifier}/items')
def inspect(identifier: str, owner: str | None = None, page: int = Query(1, ge=1)):
    with auth.session_factory()() as db:
        batch = own_batch(db, identifier)
        previous, proposed = aliased(User), aliased(User)
        query = (select(Item.cve_id, Item.priority, previous.username, proposed.username)
                 .outerjoin(previous, previous.id == Item.previous_id)
                 .outerjoin(proposed, proposed.id == Item.owner_id)
                 .where(Item.batch_id == batch.id).order_by(Item.priority, Item.cve_id))
        if owner is not None:
            query = query.where(Item.owner_id == (owner or None))
        return [dict(id=key, priority=band, previous=old, analyst=new)
                for key, band, old, new in db.execute(query.offset((page - 1) * 50).limit(50))]


@router.post('/{identifier}/confirm')
def confirm(identifier: str):
    with auth.session_factory().begin() as db:
        # Protect missing work rows as well as existing owners. All assignment
        # writes take this transaction lock, including overlapping previews.
        if db.bind.dialect.name == 'postgresql':
            db.execute(text('SELECT pg_advisory_xact_lock(83246020)'))
        batch = own_batch(db, identifier, lock=True)
        if batch.committed_at:
            return dict(changed=batch.changed)
        roster(db, batch.analysts)
        conflict = db.scalar(select(Item.cve_id).join(CVE, CVE.id == Item.cve_id)
            .outerjoin(Work, Work.cve_id == Item.cve_id).where(Item.batch_id == identifier,
                or_(CVE.rejected, Item.previous_id.is_distinct_from(Work.owner_id),
                    Item.owner_version != func.coalesce(Work.owner_version, 0))).limit(1))
        if conflict:
            raise HTTPException(409, f'Conflict on {conflict}. Ownership or status changed. No assignments saved.')
        # Once committed the items are the history. Record the unchanged owner for
        # skipped bands, including proposals created before the permission migration.
        db.execute(update(Item).where(Item.batch_id == identifier, Item.owner_id.is_(None),
                                      Item.previous_id.is_not(None)).values(owner_id=Item.previous_id))
        changes = select(Item.cve_id, Item.owner_id, Item.owner_version + 1, literal(1)).where(*changed_items(identifier))
        stmt = insert(db, Work).from_select(['cve_id', 'owner_id', 'owner_version', 'version'], changes)
        db.execute(stmt.on_conflict_do_update(index_elements=['cve_id'], set_={
            'owner_id': stmt.excluded.owner_id, 'owner_version': stmt.excluded.owner_version,
            'version': Work.version + 1}))
        batch.committed_at = now()
        events = select(Item.cve_id, Item.previous_id, Item.owner_id).where(*changed_items(identifier))
        batch.changed = 0
        for group in db.execute(events.execution_options(yield_per=500)).partitions():
            for cve, previous, owner in group:
                auth.audit(db, 'cves.assignment.changed', dict(batch_id=identifier, cve_id=cve,
                           previous_assignee=previous, new_assignee=owner, timestamp=batch.committed_at.isoformat()))
            batch.changed += len(group)
            db.flush()
        auth.audit(db, 'cves.assigned', {'batch_id': identifier, 'changed': batch.changed})
        return dict(changed=batch.changed)
