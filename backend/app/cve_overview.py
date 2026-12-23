"""Workspace receipt periods, current analyst workload and affected assets."""
from calendar import monthrange
from datetime import date, timedelta
from typing import Annotated, Literal, get_args
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Query
from pydantic import Field, model_validator
from sqlalchemy import func, select

from . import auth
from .config import settings
from .cve_assign import roster
from .cve_scope import Scope, UNCHECKED, scope_conditions, tool_result
from .cve_work import Result, Tool
from .models import CVEAsset as Asset, CVEWork as Work, GlobalCVE as CVE, User, now

router = APIRouter(prefix='/api/dashboard/cves', tags=['CVE overview'])
TOOLS = get_args(Tool)
RESULTS = (*get_args(Result), UNCHECKED)


class Period(Scope):
    period: Literal['today', '7d', '30d', 'all', 'date', 'week', 'month', 'year', 'custom'] = 'today'
    anchor: date | None = None

    @model_validator(mode='after')
    def valid_period(self):
        if self.period == 'custom':
            if not (self.received_from and self.received_to):
                raise ValueError('Choose a start date and an end date')
        elif self.received_from or self.received_to:
            raise ValueError('Use a custom period with receipt dates')
        if self.period in ('date', 'week', 'month', 'year'):
            if not self.anchor or not 1 < self.anchor.year < 9999:
                raise ValueError('Choose a date in the selected period')
        elif self.anchor:
            raise ValueError('Choose a specific date, week, month or year to use an anchor')
        return self

    def bounds(self, today):
        if self.period == 'all':
            return None, None
        if self.period == 'custom':
            return self.received_from, self.received_to
        if self.period in ('today', '7d', '30d'):
            days = {'today': 1, '7d': 7, '30d': 30}[self.period]
            return today - timedelta(days=days - 1), today
        day = self.anchor
        if self.period == 'week':
            monday = day - timedelta(days=day.weekday())
            return monday, monday + timedelta(days=6)
        if self.period == 'month':
            return day.replace(day=1), day.replace(day=monthrange(day.year, day.month)[1])
        if self.period == 'year':
            return day.replace(month=1, day=1), day.replace(month=12, day=31)
        return day, day


def asset_links(scope):
    return (select(Asset.asset_key, Asset.identifier, Asset.cve_id)
            .join(Work, Work.cve_id == Asset.cve_id).join(CVE, CVE.id == Work.cve_id)
            .where(Work.exposure == 'Yes', *scope_conditions(scope)))


def asset_count(db, links):
    return db.scalar(links.with_only_columns(func.count(func.distinct(Asset.asset_key))))


def directory(db):
    people = roster(db)
    # Keep existing assignments reachable when an analyst is no longer eligible.
    owners = select(Work.owner_id).where(Work.owner_id.is_not(None))
    people.update(db.execute(select(User.id, User.username).where(User.id.in_(owners))).all())
    return [dict(id=key, name=name) for key, name in sorted(people.items(), key=lambda p: p[1].casefold())]


@router.get('')
def overview(f: Annotated[Period, Query()]):
    today = now().astimezone(ZoneInfo(settings.workspace_timezone)).date()
    start, end = f.bounds(today)
    scope = f.model_copy(update={'received_from': start, 'received_to': end})
    # Both sides are keyed by CVE ID. Joining assets here would multiply all counters.
    cells = [(tool, result) for tool in TOOLS for result in RESULTS]
    query = (select(Work.owner_id, func.count(), func.count().filter(Work.workflow == 'Remediated'),
                    func.count().filter(Work.exposure == 'Yes'),
                    *(func.count().filter(tool_result(tool) == result) for tool, result in cells))
             .select_from(CVE).outerjoin(Work, Work.cve_id == CVE.id)
             .where(*scope_conditions(scope)).group_by(Work.owner_id))
    coverage = {tool: dict.fromkeys(RESULTS, 0) for tool in TOOLS}
    counts = dict(total=0, assigned=0, unassigned=0, outstanding=0, remediated=0, exposed=0)
    by_owner = {}
    with auth.session_factory()() as db:
        for owner, total, done, exposed, *values in db.execute(query):
            counts['total'] += total
            counts['assigned' if owner is not None else 'unassigned'] += total
            counts['remediated'] += done
            counts['outstanding'] += total - done
            counts['exposed'] += exposed
            by_owner[owner] = dict(assigned=total, outstanding=total - done, remediated=done, exposed=exposed)
            for (tool, result), value in zip(cells, values):
                coverage[tool][result] += value
        counts['assets'] = asset_count(db, asset_links(scope)) if counts['exposed'] else 0
        analysts = directory(db)
    selected = auth.actor_context.get()['id'] if f.assignee == 'me' else f.assignee
    empty = dict(assigned=0, outstanding=0, remediated=0, exposed=0)
    workload = [{**person, **by_owner.get(person['id'], empty)} for person in analysts
                if not selected or person['id'] == selected]
    workload.sort(key=lambda row: -row['assigned'])
    return dict(timezone=settings.workspace_timezone, today=today, received_from=start, received_to=end,
                counts=counts, coverage=[dict(tool=key, counts=row) for key, row in coverage.items()],
                analysts=analysts, workload=workload)


class AssetPage(Scope):
    page: int = Field(1, ge=1, le=1000000)
    limit: int = Field(25, ge=1, le=100)


@router.get('/assets')
def assets(f: Annotated[AssetPage, Query()]):
    # Page by stable identity before reading links so shared assets never straddle pages.
    links = asset_links(f)
    page = (links.with_only_columns(Asset.asset_key, func.min(Asset.identifier))
            .group_by(Asset.asset_key).order_by(Asset.asset_key)
            .offset((f.page - 1) * f.limit).limit(f.limit))
    with auth.session_factory()() as db:
        total = asset_count(db, links)
        rows = {key: dict(identifier=name, cves=[]) for key, name in db.execute(page)}
        if rows:
            for key, _, cve in db.execute(links.where(Asset.asset_key.in_(rows.keys())).order_by(Asset.cve_id)):
                rows[key]['cves'].append(cve)
    return dict(items=list(rows.values()), total=total, page=f.page, limit=f.limit)
