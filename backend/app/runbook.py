"""Shared onboarding instructions, with confirmations scoped to the current login."""
import json
import re
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException
from pydantic import ConfigDict, Field, field_validator
from sqlalchemy import and_, select, text

from . import auth
from .models import RunbookAccess as Access, RunbookBlock as Block

router = APIRouter(prefix='/api/runbook', tags=['New Joiner Runbook'])


class Link(auth.Input):
    kind: Literal['Open tool', 'Request access', 'Reference ticket', 'Open document', 'Email']
    label: str = Field(min_length=1, max_length=240, pattern=r'\S')
    url: str = Field(min_length=1, max_length=4096)

    @field_validator('url')
    @classmethod
    def safe_link(cls, value):
        if re.search(r'[\s\\\x00-\x1f\x7f]', value):
            raise ValueError('Invalid link')
        parts = urlsplit(value)
        if parts.scheme == 'https' and parts.hostname and parts.username is None:
            return value  # Preserve the original query string, escapes and fragment.
        if re.fullmatch(r'mailto:[\w.+-]+@[\w.-]+', value):
            return value
        raise ValueError('Only HTTPS and email links are supported')


class Content(auth.Input):
    model_config = ConfigDict(str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=160)
    purpose: str = Field(min_length=1, max_length=2000)
    steps: str = Field(min_length=1, max_length=8000)
    tracked: bool
    review: str = Field('', max_length=1000)
    links: list[Link] = Field(default_factory=list, max_length=40)
    paths: list[Annotated[str, Field(min_length=1, max_length=2048)]] = Field(default_factory=list, max_length=20)


class Edit(auth.Input):
    position: int = Field(ge=1)
    version: int | None = Field(None, ge=1)
    content: Content


class Confirmation(auth.Input):
    received: bool


def lock_order(db):
    if db.bind.dialect.name == 'postgresql':
        db.execute(text('SELECT pg_advisory_xact_lock(83246021)'))


def seed(db):
    lock_order(db)
    rows = list(db.scalars(select(Block)))
    existing = {row.id for row in rows}
    position = max((row.position for row in rows), default=0)
    for item in json.loads(Path(__file__).with_name('runbook.json').read_text(encoding='utf-8')):
        identifier = item.pop('id')
        if identifier not in existing:
            position += 1
            db.add(Block(id=identifier, position=position, content=Content(**item).model_dump()))


@router.get('')
def read():
    user = auth.actor_context.get()['id']
    with auth.session_factory()() as db:
        records = db.execute(select(Block, Access.received_at).outerjoin(
            Access, and_(Access.block_id == Block.id, Access.user_id == user)).order_by(Block.position))
        entries = [dict(id=row.id, position=row.position, version=row.version,
                        received=bool(at and row.content['tracked']), **row.content) for row, at in records]
        return dict(items=entries, total=sum(entry['tracked'] for entry in entries),
                    received=sum(entry['received'] for entry in entries))


@router.put('/{identifier}/access')
def confirm(identifier: str, body: Confirmation):
    user = auth.actor_context.get()['id']
    with auth.session_factory().begin() as db:
        row = db.get(Block, identifier, with_for_update=True)
        if not row or not row.content['tracked']:
            raise HTTPException(404, 'Access item unavailable')
        previous = db.get(Access, (identifier, user))
        if bool(previous) != body.received:
            if body.received:
                db.add(Access(block_id=identifier, user_id=user))
            else:
                db.delete(previous)
            auth.audit(db, 'runbook.access', {'block_id': identifier, 'received': body.received})
        return dict(received=body.received)


def save(body, identifier=None):
    if not auth.actor_context.get()['is_superadmin']:
        raise HTTPException(403, 'Super Admin access required')
    with auth.session_factory().begin() as db:
        lock_order(db)
        rows = list(db.scalars(select(Block).order_by(Block.position).with_for_update()))
        if identifier:
            block = next((row for row in rows if row.id == identifier), None)
            if not block:
                raise HTTPException(404, 'Block not found')
            if block.version != body.version:
                raise HTTPException(409, 'This block changed. Close the editor and reopen the current version.')
            rows.remove(block)
            block.version += 1
        else:
            block = Block()
            db.add(block)
        if body.position > len(rows) + 1:
            raise HTTPException(422, 'Position out of range')
        block.content = body.content.model_dump()
        rows.insert(body.position - 1, block)
        for index, row in enumerate(rows, start=1):
            if row is not block and index != row.position:
                row.version += 1
            row.position = index
        db.flush()
        auth.audit(db, 'runbook.updated' if identifier else 'runbook.created',
                   {'block_id': block.id, 'version': block.version, 'position': block.position})
        return dict(id=block.id)


@router.post('', status_code=201)
def create(body: Edit):
    return save(body)


@router.put('/{identifier}')
def update(identifier: str, body: Edit):
    return save(body, identifier)
