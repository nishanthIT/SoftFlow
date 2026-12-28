"""Common predicates for CVE counts, the feed, assignments and affected assets."""
from datetime import date, datetime, time, timedelta, timezone
from typing import Literal
from zoneinfo import ZoneInfo

from pydantic import Field, model_validator
from sqlalchemy import func

from . import auth
from .config import settings
from .cve_work import Result, Tool
from .models import CVEWork as Work, GlobalCVE as CVE

UNCHECKED = 'Not yet checked'


def global_view():
    return 'cves.view' in auth.actor_context.get()['permissions']


def visibility():
    """The feed is workspace-wide. Without View, ownership is the only grant."""
    return [] if global_view() else [Work.owner_id == auth.actor_context.get()['id']]


class Scope(auth.Input):
    received_from: date | None = None
    received_to: date | None = None
    assignee: str | None = Field(None, min_length=1, max_length=36)
    assignment: Literal['assigned', 'unassigned'] | None = None
    resolution: Literal['outstanding', 'remediated'] | None = None
    exposed: bool = False
    tool: Tool | None = None
    result: Result | Literal['Not yet checked'] | None = None

    @model_validator(mode='after')
    def validate_scope(self):
        if bool(self.tool) != bool(self.result):
            raise ValueError('Select both the tool and its result')
        if self.received_from and self.received_to and self.received_from > self.received_to:
            raise ValueError('The end date must be on or after the start date')
        if self.received_from == date.min or self.received_to == date.max:
            raise ValueError('Date outside the supported range')
        return self

    def needs_work(self):
        return any((self.assignee, self.assignment, self.resolution, self.exposed, self.tool))


def midnight(day):
    return datetime.combine(day, time.min, ZoneInfo(settings.workspace_timezone)).astimezone(timezone.utc)


def tool_result(tool):
    return func.coalesce(func.nullif(Work.checks[tool].as_string(), ''), UNCHECKED)


def scope_conditions(scope):
    # Bound each local midnight separately. A DST change can make a day 23 or 25 hours.
    conditions = []
    if scope.received_from:
        conditions.append(CVE.first_seen >= midnight(scope.received_from))
    if scope.received_to:
        conditions.append(CVE.first_seen < midnight(scope.received_to + timedelta(days=1)))
    if scope.assignee == 'me':
        conditions.append(Work.owner_id == auth.actor_context.get()['id'])
    elif scope.assignee == 'unassigned':
        conditions.append(Work.owner_id.is_(None))
    elif scope.assignee:
        conditions.append(Work.owner_id == scope.assignee)
    if scope.assignment:
        conditions.append(Work.owner_id.is_not(None) if scope.assignment == 'assigned' else Work.owner_id.is_(None))
    if scope.resolution == 'remediated':
        conditions.append(Work.workflow == 'Remediated')
    elif scope.resolution == 'outstanding':
        conditions.append(Work.workflow.is_distinct_from('Remediated'))
    if scope.exposed:
        conditions.append(Work.exposure == 'Yes')
    if scope.tool:
        conditions.append(tool_result(scope.tool) == scope.result)
    return conditions
