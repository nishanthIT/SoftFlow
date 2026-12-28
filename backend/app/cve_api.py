"""Authenticated global feed. Priority is computed from the current shared policy."""
from datetime import date, datetime, time, timezone
from typing import Annotated, Literal
from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import defer
from . import auth
from .config import settings
from .cve_data import CVE_ID, SOURCES, describe, insert, utc
from .models import CVEPolicy, CVERecord, CVESync, EPSS, GlobalCVE as CVE
from .provider_status import sanitize
from .models import CVEAsset, CVEWork, User
from .cve_scope import Scope, scope_conditions, visibility
from .cve_work import work_summary, work_detail, save_work, WorkUpdate
from .cve_advisory import snapshot
from .cve_email import email
from .cve_pdf import render

router = APIRouter(prefix='/api/cves', tags=['Global CVE Feed'])


class Thresholds(BaseModel):
    urgent: float = Field(9, ge=0, le=10)
    high: float = Field(7, ge=0, le=10)
    medium: float = Field(4, ge=0, le=10)
    epss_percent: float = Field(10, ge=0, le=100)

    @model_validator(mode='after')
    def descending(self):
        if not self.urgent > self.high > self.medium:
            raise ValueError('CVSS thresholds must descend from P1 to P3')
        return self


def policy(db):
    row = db.get(CVEPolicy, 1)
    return Thresholds(**row.thresholds) if row else Thresholds()


@router.put('/policy')
def set_policy(body: Thresholds):
    with auth.session_factory().begin() as db:
        before = policy(db)
        stmt = insert(db, CVEPolicy).values(id=1, thresholds=body.model_dump())
        db.execute(stmt.on_conflict_do_update(index_elements=['id'], set_={'thresholds': stmt.excluded.thresholds}))
        auth.audit(db, 'cves.policy.updated', {'before': before.model_dump(), 'after': body.model_dump()})
    return body


@router.get('/sources')
def sources():
    with auth.session_factory()() as db:
        states = {s.source: s for s in db.scalars(select(CVESync))}
        results = []
        for source, (label, url) in SOURCES.items():
            row = states.get(source) or CVESync(source=source, checkpoint={})
            notice = None
            if source == 'nvd':
                if not settings.nvd_api_key.strip():
                    notice = 'API key missing · public access'
                elif row.checkpoint.get('invalid_key'):
                    notice = 'API key rejected · public access'
            if source == 'vulncheck' and not settings.vulncheck_api_token.strip():
                notice = 'Token missing'
            results.append(dict(source=source, name=label, url=url, notice=notice,
                                last_success=utc(row.last_success), last_error=row.last_error,
                                failed_at=utc(row.failed_at), retry_at=utc(row.next_run) if row.failures else None,
                                failing=bool(row.failures), progress=row.progress))
        return dict(sources=results, policy=policy(db),
                    importing=not (states.get('history') and states['history'].last_success))


def signal(policy):
    # One expression for row labels, filtering, sort order and details. Scores
    # arriving tomorrow or a changed threshold require no full-table rewrite.
    return case(
        (CVE.rejected, 'Rejected'),
        (CVE.cisa & CVE.vulncheck, 'P1-both'),
        (CVE.cisa, 'P1-cisa'),
        (CVE.vulncheck, 'P1-vulncheck'),
        (CVE.cvss >= policy.urgent, 'P1-score'),
        (CVE.cvss >= policy.high, 'P2-score'),
        (EPSS.probability >= policy.epss_percent / 100, 'P2-epss'),
        (CVE.cvss >= policy.medium, 'P3-score'),
        (CVE.cvss.is_not(None), 'P4-score'),
        else_='Pending')


def summary(row, probability, priority, thresholds):
    rank, _, reason = priority.partition('-')
    reasons = {'both': 'CISA + VulnCheck KEV', 'cisa': 'CISA KEV', 'vulncheck': 'VulnCheck KEV',
               'epss': f'EPSS ≥ {thresholds.epss_percent:g}%', '': 'Awaiting CVSS'}
    if reason == 'score':
        explanation = {'P1': f'CVSS ≥ {thresholds.urgent:.1f}', 'P2': f'CVSS ≥ {thresholds.high:.1f}',
                       'P3': f'CVSS ≥ {thresholds.medium:.1f}', 'P4': f'CVSS < {thresholds.medium:.1f}'}[rank]
    else:
        explanation = 'Outside triage' if row.rejected else reasons[reason]
    return dict(id=row.id, title=row.title, product=row.product, published=utc(row.published),
                modified=utc(row.modified), first_seen=utc(row.first_seen),
                status='Rejected' if row.rejected else 'Published',
                cvss=row.cvss, version=row.version, scorer=row.scorer, epss=probability,
                priority=rank, reason=explanation, cisa=row.cisa, vulncheck=row.vulncheck)


def query(thresholds):
    return (select(CVE, EPSS.probability, signal(thresholds), CVEWork, User.username)
            .outerjoin(EPSS, EPSS.cve_id == CVE.id).outerjoin(CVEWork, CVEWork.cve_id == CVE.id)
            .outerjoin(User, User.id == CVEWork.owner_id))


class Filters(Scope):
    q: str = Field('', max_length=200)
    priority: Literal['P1', 'P2', 'P3', 'P4', 'Pending'] | None = None
    status: Literal['active', 'rejected', 'all'] = 'active'
    sort: Literal['newest', 'priority', 'received'] = 'newest'
    cvss_min: float | None = Field(None, ge=0, le=10)
    cvss_max: float | None = Field(None, ge=0, le=10)
    epss_min: float | None = Field(None, ge=0, le=100)
    epss_max: float | None = Field(None, ge=0, le=100)
    kev: Literal['either', 'cisa', 'vulncheck', 'both', 'neither'] | None = None
    pending: bool = False
    pending_epss: bool = False
    from_date: date | None = None
    to_date: date | None = None
    mine: bool = False
    remediated: bool = False


class FeedPage(Filters):
    page: int = Field(1, ge=1, le=1000000)
    limit: int = Field(25, ge=1, le=100)


def feed_conditions(f, rank):
    conditions = scope_conditions(f)
    if f.status != 'all':
        conditions.append(CVE.rejected == (f.status == 'rejected'))
    if CVE_ID.fullmatch(f.q.strip().upper()):
        conditions.append(CVE.id == f.q.strip().upper())
    elif f.q.strip():
        conditions.append(or_(CVE.id.contains(f.q.strip().upper(), autoescape=True),
                              CVE.search.contains(f.q.strip().lower(), autoescape=True)))
    if f.priority:
        conditions.append(rank.startswith(f.priority))
    if f.kev:
        conditions.append({'cisa': CVE.cisa, 'vulncheck': CVE.vulncheck, 'either': CVE.cisa | CVE.vulncheck,
                           'both': CVE.cisa & CVE.vulncheck, 'neither': ~(CVE.cisa | CVE.vulncheck)}[f.kev])
    if f.pending:
        conditions.append(CVE.cvss.is_(None))
    if f.pending_epss:
        conditions.append(EPSS.probability.is_(None))
    for field, low, high, scale in ((CVE.cvss, f.cvss_min, f.cvss_max, 1), (EPSS.probability, f.epss_min, f.epss_max, 100)):
        if low is not None:
            conditions.append(field >= low / scale)
        if high is not None:
            conditions.append(field <= high / scale)
    if f.from_date:
        conditions.append(CVE.published >= datetime.combine(f.from_date, time.min, timezone.utc))
    if f.to_date:
        conditions.append(CVE.published <= datetime.combine(f.to_date, time.max, timezone.utc))
    if f.mine:
        conditions.append(CVEWork.owner_id == auth.actor_context.get()['id'])
    if f.remediated:
        conditions.append(CVEWork.workflow == 'Remediated')
    return conditions


@router.get('')
def listing(f: Annotated[FeedPage, Query()]):
    if not f.mine:
        auth.require('cves.view')
    with auth.session_factory()() as db:
        thresholds = policy(db)
        rank = signal(thresholds)
        conditions = feed_conditions(f, rank)
        count = select(func.count()).select_from(CVE)
        if f.priority or f.pending_epss or f.epss_min is not None or f.epss_max is not None:
            count = count.outerjoin(EPSS, EPSS.cve_id == CVE.id)
        if f.mine or f.remediated or f.needs_work():
            count = count.outerjoin(CVEWork, CVEWork.cve_id == CVE.id)
        total = db.scalar(count.where(*conditions))
        order = [func.substr(rank, 1, 2)] if f.sort == 'priority' else []
        if f.remediated:
            order.append(CVEWork.remediated_at.desc())
        if f.sort == 'received':
            order.extend([CVE.first_seen.desc(), CVE.id.desc()])
        else:
            order.extend([CVE.published.desc().nulls_last(), CVE.id.desc()])
        rows = db.execute(query(thresholds).options(defer(CVE.search)).where(*conditions).order_by(*order)
                          .offset((f.page - 1) * f.limit).limit(f.limit))
        items = [{**summary(*r[:3], thresholds), **work_summary(*r[3:])} for r in rows]
        pending = {item['id'] for item in items if item['exposure'] == 'Yes'}
        if pending:
            pending.difference_update(db.scalars(select(CVEAsset.cve_id).where(CVEAsset.cve_id.in_(pending)).distinct()))
        for item in items:
            item['asset_details_pending'] = item['id'] in pending
        return dict(items=items, total=total, page=f.page, limit=f.limit)


@router.patch('/{identifier}/work')
def update_work(identifier: str, body: WorkUpdate):
    return save_work(identifier, body)


@router.get('/{identifier}')
def detail(identifier: str):
    with auth.session_factory()() as db:
        thresholds = policy(db)
        result = db.execute(query(thresholds).where(CVE.id == identifier, *visibility())).one_or_none()
        if not result:
            raise HTTPException(404, 'CVE not found')
        records = {record.source: record for record in db.scalars(
            select(CVERecord).where(CVERecord.cve_id == identifier).order_by(CVERecord.source))}
        fields = describe(records)
        score = db.get(EPSS, identifier)
        urls = {'list': 'https://www.cve.org/CVERecord?id=' + identifier,
                'services': 'https://cveawg.mitre.org/api/cve/' + identifier,
                'nvd': 'https://nvd.nist.gov/vuln/detail/' + identifier,
                'cisa': SOURCES['cisa'][1] + '?search_api_fulltext=' + identifier}
        sources = [dict(name=SOURCES[key][0], source=key, url=urls.get(key, SOURCES[key][1]),
                        modified=utc(record.modified), captured=utc(record.captured),
                        transport=record.transport, raw=record.raw) for key, record in records.items()]
        if score:
            sources.append(dict(name=SOURCES['epss'][0], source='epss', url=SOURCES['epss'][1], raw=score.raw))
        kev = {}
        for key in ('cisa', 'vulncheck'):
            if key in records:
                entry = records[key].raw
                kev[key] = dict(active=getattr(result[0], key), added=entry.get('dateAdded') or entry.get('date_added'),
                                action=entry.get('requiredAction') or entry.get('required_action'),
                                due=entry.get('dueDate'), url=urls.get(key, SOURCES[key][1]))
        details = {k: fields[k] for k in ('descriptions', 'affected', 'configurations', 'cwes',
                                          'solutions', 'references', 'scores')}
        return sanitize(dict(**summary(*result[:3], thresholds), **work_summary(*result[3:]),
                             **work_detail(db, identifier, result[3]), **details, sources=sources, kev=kev,
                             percentile=score.percentile if score else None,
                             score_date=score.score_date if score else None))


def advisory_snapshot(identifier, revision):
    with auth.session_factory()() as db:
        advisory = snapshot(db, identifier)
    if revision and revision != advisory.revision:
        raise HTTPException(409, 'Advisory data changed. Review the refreshed draft and try again.')
    return advisory


@router.get('/{identifier}/advisory')
def advisory_preview(identifier: str, easm: bool = False, revision: str = ''):
    draft = email(advisory_snapshot(identifier, revision), easm)
    draft.pop('draft')
    return draft


@router.get('/{identifier}/advisory.txt')
def advisory_email(identifier: str, easm: bool = False, revision: str = ''):
    draft = email(advisory_snapshot(identifier, revision), easm)
    return Response(draft['draft'], media_type='text/plain; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{identifier}_Security_Advisory.txt"'})


@router.get('/{identifier}/advisory.pdf')
def advisory_pdf(identifier: str, revision: str = ''):
    data = render(advisory_snapshot(identifier, revision))
    return Response(data, media_type='application/pdf',
                    headers={'Content-Disposition': f'attachment; filename="{identifier}_Vulnerability_Advisory.pdf"'})
