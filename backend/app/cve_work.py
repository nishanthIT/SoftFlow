"""Analyst-entered results, independent of all public source updates."""
from typing import Literal

from fastapi import HTTPException
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import aliased

from . import auth
from .cve_data import insert, utc
from .models import AssignmentBatch as Batch, AssignmentItem as Item, CVEChange, CVEWork, GlobalCVE, User, now

Tool = Literal['MDVM Device', 'MDVM Cloud', 'Rapid7', 'CyCognito']
Result = Literal['Covered — Detected', 'Covered — Not detected', 'Not covered']
Workflow = Literal['Advisory not sent', 'Finding the owner', 'Advisory sent', 'Remediated']


class WorkUpdate(auth.Input):
    version: int = Field(ge=0)
    checks: dict[Tool, Result] = Field(default_factory=dict)
    workflow: Workflow | None = None


def work_summary(work, analyst):
    return dict(analyst=analyst, owner_id=work.owner_id if work else None,
                workflow=work.workflow if work else 'Advisory not sent',
                remediated_at=utc(work.remediated_at) if work else None)


def can_edit(work):
    actor = auth.actor_context.get()
    return 'scan.manage' in actor['permissions'] or (
        work is not None and work.owner_id == actor['id'] and 'scan.execute' in actor['permissions'])


def work_detail(db, identifier, work):
    events = [dict(actor=name, at=utc(change.created_at), changes=change.changes)
              for change, name in db.execute(select(CVEChange, User.username).join(User)
                                             .where(CVEChange.cve_id == identifier))]
    before, after = aliased(User), aliased(User)
    assignments = (select(Batch.committed_at, User.username, before.username, after.username)
                   .select_from(Item).join(Batch).join(User, User.id == Batch.actor_id)
                   .outerjoin(before, before.id == Item.previous_id).outerjoin(after, after.id == Item.owner_id)
                   .where(Item.cve_id == identifier, Batch.committed_at.is_not(None),
                          Item.previous_id.is_distinct_from(Item.owner_id)))
    for at, actor, old, new in db.execute(assignments):
        events.append(dict(actor=actor, at=utc(at), changes={'Analyst': [old or 'Unassigned', new or 'Unassigned']}))
    return dict(work_version=work.version if work else 0, checks=work.checks if work else {},
                editable=can_edit(work), advisory_sent_at=utc(work.advisory_sent_at) if work else None,
                history=sorted(events, key=lambda e: e['at'], reverse=True))


def save_work(identifier, body):
    actor = auth.actor_context.get()
    with auth.session_factory().begin() as db:
        if not db.get(GlobalCVE, identifier):
            raise HTTPException(404, 'CVE not found')
        db.execute(insert(db, CVEWork).values(cve_id=identifier).on_conflict_do_nothing())
        row = db.get(CVEWork, identifier, with_for_update=True)
        if not can_edit(row):
            raise HTTPException(403, 'Only the assigned analyst or a manager can update this CVE')
        if body.version != row.version:
            raise HTTPException(409, 'This CVE changed. Reload the latest analyst updates before saving.')
        changes = {key: [row.checks.get(key), value] for key, value in body.checks.items()
                   if row.checks.get(key) != value}
        at = now()
        if body.workflow and body.workflow != row.workflow:
            changes['Workflow'] = [row.workflow, body.workflow]
            row.workflow = body.workflow
            if row.workflow == 'Advisory sent':
                row.advisory_sent_at = at
            row.remediated_at = at if row.workflow == 'Remediated' else None
        if changes:
            row.checks = {**row.checks, **body.checks}
            row.version += 1
            db.add(CVEChange(cve_id=identifier, actor_id=actor['id'], changes=changes, created_at=at))
            auth.audit(db, 'cves.work.updated', {'cve_id': identifier, 'changes': changes})
        return dict(version=row.version)
