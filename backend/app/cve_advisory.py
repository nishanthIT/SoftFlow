"""Defensive advisory facts derived exclusively from the selected workspace evidence."""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import select

from . import auth
from .cve_data import SOURCES, describe, unique, utc
from .cve_scope import visibility
from .models import CVERecord, CVEWork, EPSS, GlobalCVE as CVE, now
from .provider_status import sanitize

UNKNOWN = 'Unknown'


def clean(value):
    if not isinstance(value, (str, int, float)):
        return ''
    return ' '.join(re.sub(r'[\x00-\x1f\x7f-\x9f\ufffe\uffff]', ' ', str(value)).split())


def values(items):
    if not isinstance(items, list):
        items = [items]
    return unique(clean(x.get('value') if isinstance(x, dict) else x) for x in items)


def url_name(url):
    try:
        parsed = urlsplit(url)
        if (parsed.scheme in ('http', 'https') and parsed.hostname and parsed.username is None
                and not re.search(r'[\s\\<>"\x00-\x1f]', url)):
            return parsed.hostname.removeprefix('www.')
    except ValueError:
        pass
    return ''


def severity(score, version):
    if score is None:
        return UNKNOWN
    if score >= 9 and version != '2.0':
        return 'Critical'
    if score >= 7:
        return 'High'
    if score >= 4:
        return 'Medium'
    return 'Low' if score or version == '2.0' else 'None'


def score_text(score, version):
    return UNKNOWN if score is None else f'{score:.1f} / 10.0 ({severity(score, version)})'


def vector_facts(vector):
    metrics = dict(part.split(':', 1) for part in vector.strip('()').split('/') if ':' in part)
    access = {'N': 'Network', 'A': 'Adjacent', 'L': 'Local', 'P': 'Physical'}.get(metrics.get('AV'), UNKNOWN)
    privileges = {'N': 'Not required', 'L': 'Required (low privileges)', 'H': 'Required (high privileges)'}
    authentication = privileges.get(metrics.get('PR')) or {
        'N': 'Not required', 'S': 'Required (single)', 'M': 'Required (multiple)'}.get(metrics.get('Au'), UNKNOWN)
    interaction = {'N': 'Not required', 'R': 'Required', 'P': 'Required (passive)',
                   'A': 'Required (active)'}.get(metrics.get('UI'), UNKNOWN)
    impact = [phrase for key, phrase in [('C', 'compromise confidentiality'), ('I', 'affect data integrity'),
                                         ('A', 'disrupt availability')]
              if metrics.get('V'+key, metrics.get(key)) in ('L', 'H', 'P', 'C')]
    phrase = ' and '.join([', '.join(impact[:-1]), impact[-1]]) if len(impact) > 1 else ''.join(impact)
    return access, authentication, interaction, phrase


@dataclass
class Product:
    name: str
    affected: str
    fixed: str
    patch: str


def version_range(item):
    low = clean(item.get('version'))
    upper = clean(item.get('lessThan') or item.get('lessThanOrEqual'))
    if not upper:
        return low or UNKNOWN
    start = f'≥ {low} and ' if low and low != '*' else ''
    if upper == '*':
        return start.removesuffix(' and ') or 'All versions'
    return start + ('< ' if item.get('lessThan') else '≤ ') + upper


def products(affected, fallback, solutions, patch_reference=False):
    """An exclusive upper bound or an arbitrary unaffected release is not proof of a patch."""
    groups = {}
    for item in affected:
        parts = unique(clean(item.get(key)) for key in ('vendor', 'product', 'packageName'))
        name = ' / '.join(p for p in parts if p.lower() not in ('n/a', 'unknown'))
        if name:
            groups.setdefault(name, []).append(item)
    if not groups:
        groups[clean(fallback) or UNKNOWN] = affected
    result = []
    for name, entries in groups.items():
        ranges, fixed, statuses = [], [], set()
        for p in entries:
            versions = p.get('versions') or []
            bounds = {v.get('lessThan') for v in versions if v.get('status') == 'affected'}
            fixed.extend(values(p.get('fixedVersions') or p.get('fixedVersion')))
            patch = p.get('patchAvailable')
            if isinstance(patch, bool):
                statuses.add('Yes' if patch else 'No')
            elif clean(patch).title() in ('No', 'Yes', 'Partial'):
                statuses.add(clean(patch).title())
            for v in versions:
                status = v.get('status', 'unknown')
                changes = v.get('changes') or []
                if status == 'affected' or changes or p.get('defaultStatus') == 'affected':
                    line = version_range(v)
                    if status != 'affected':
                        line += ' (' + clean(status) + ')'
                    for change in changes:
                        line += f" · {clean(change.get('status'))} from {clean(change.get('at'))}"
                        if status == 'affected' and change.get('status') == 'unaffected':
                            fixed.extend(values(change.get('at')))
                        status = change.get('status')
                    ranges.append(line)
                if v.get('status') == 'fixed' or (v.get('status') == 'unaffected' and v.get('version') in bounds):
                    fixed.extend(values(v.get('version')))
                fixed.extend(values(v.get('fixedVersion')))
            if p.get('defaultStatus') == 'affected':
                ranges.append('Other versions affected by default')
        # Only attribute unqualified vendor guidance when it applies to one product.
        if len(groups) == 1:
            if patch_reference:
                statuses.add('Yes')
            for solution in solutions:
                match = re.match(r'(?:update to|upgrade to|fixed in|patched in) (?:version )?'
                                 r'(v?\d+(?:\.\d+)+)(?: or later)?\.?$', solution, re.I)
                if match:
                    fixed.append(match[1])
        if fixed:
            statuses.add('Yes')
        status = 'Partial' if len(statuses) > 1 else next(iter(statuses), UNKNOWN)
        result.append(Product(name, ' | '.join(unique(ranges)) or UNKNOWN, ', '.join(unique(fixed)) or UNKNOWN, status))
    return result


def cpe_products(configurations):
    """Fallback for NVD-only records. Only include explicitly vulnerable product matches."""
    for node in configurations or []:
        if node.get('negate'):
            continue
        yield from cpe_products(node.get('nodes') or node.get('children'))
        for match in node.get('cpeMatch') or []:
            parts = re.split(r'(?<!\\):', clean(match.get('criteria')))
            if not match.get('vulnerable') or len(parts) < 6:
                continue
            limits = [op + clean(match[k]) for k, op in [('versionStartIncluding', '≥ '), ('versionStartExcluding', '> '),
                      ('versionEndIncluding', '≤ '), ('versionEndExcluding', '< ')] if match.get(k)]
            version = ' and '.join(limits) or (parts[5] if parts[5] not in ('*', '-') else UNKNOWN)
            yield dict(vendor=parts[3], product=parts[4], versions=[dict(version=version, status='affected')])


def latest_containers(records):
    sources = [records[k] for k in ('list', 'services') if k in records]
    if not sources:
        return []
    latest = max(sources, key=lambda r: utc(r.modified) or datetime.min.replace(tzinfo=timezone.utc))
    containers = latest.raw.get('containers', {})
    return [containers.get('cna', {}), *containers.get('adp', [])]


def dated(value):
    stamp = utc(value)
    return stamp.strftime('%d-%b-%Y') if stamp else UNKNOWN


@dataclass
class Advisory:
    id: str
    name: str
    kind: str
    summary: str
    cwes: str
    scores: list[str]
    severity: str
    score: str
    epss: str
    access: str
    authentication: str
    interaction: str
    impact: str
    products: list[Product]
    exploited: str
    kev: str
    published: str
    issued: str
    timeline: list[tuple[str, str]]
    solutions: list[str]
    workarounds: list[str]
    references: list[tuple[str, str]]
    patch_links: list[tuple[str, str]]
    related: list[tuple[str, str, str, str]]
    sender: str
    rejected: bool

    @property
    def revision(self):
        return sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

    @property
    def product(self):
        return ', '.join(p.name for p in self.products)

    def by_product(self, field):
        return '\n'.join(f'{p.name} — {getattr(p, field)}' for p in self.products)

    @property
    def patch(self):
        statuses = {p.patch for p in self.products}
        overall = 'Partial' if len(statuses) > 1 and statuses.intersection({'Yes', 'Partial'}) else (
            next(iter(statuses)) if len(statuses) == 1 else UNKNOWN)
        return overall + '\n' + self.by_product('patch')

    @property
    def action(self):
        fixes = [p for p in self.products if p.fixed != UNKNOWN]
        if fixes:
            target = fixes[0].fixed if len(self.products) == 1 else ', '.join(f'{p.name} {p.fixed}' for p in fixes)
            return f'Upgrade to {target} or the latest vendor-supported release.'
        guidance = self.solutions or self.workarounds
        if guidance:
            return guidance[0]
        return 'Confirm remediation with the vendor. Fixed version and vendor guidance are unknown.'

    @property
    def steps(self):
        return unique([self.action, *self.solutions, *self.workarounds])


def references(identifier, fields, containers, records, flags):
    names, patch_urls = {}, set()
    patch = False
    for container in [*containers, records['nvd'].raw if 'nvd' in records else {}]:
        for ref in container.get('references', []):
            url = clean(ref.get('url'))
            if not url_name(url):
                continue
            names.setdefault(url, sanitize(clean(ref.get('name') or ref.get('source'))) or url_name(url))
            tags = {clean(t).lower() for t in ref.get('tags') or []}
            if 'patch' in tags:
                patch = True
            if tags.intersection({'patch', 'workaround', 'vendor-advisory', 'vendor advisory', 'mitigation'}):
                patch_urls.add(url)
    links = {}
    for url in fields['references']:
        url = clean(url)
        if url_name(url):
            links[url] = names.get(url) or url_name(url)
    for text in fields['solutions']:
        for url in re.findall(r'https?://[^\s<>"\']+', text):
            url = url.rstrip('.,)')
            if url_name(url):
                links.setdefault(url, url_name(url))
                patch_urls.add(url)
    links['https://www.cve.org/CVERecord?id=' + identifier] = 'CVE.org Record'
    if 'nvd' in records:
        links['https://nvd.nist.gov/vuln/detail/' + identifier] = 'NVD'
    for key in flags:
        url = SOURCES[key][1] + ('?search_api_fulltext='+identifier if key == 'cisa' else '')
        links[url] = SOURCES[key][0]
    refs = [(name, url) for url, name in links.items()]
    return refs, [(name, url) for name, url in refs if url in patch_urls], patch


def related(db, row, items):
    # Require a matching complete vendor/product projection, never a keyword match.
    if not row.product or len(row.product) >= 240 or not any(' / ' in p.name for p in items):
        return []
    matches = (select(CVE.id).outerjoin(CVEWork, CVEWork.cve_id == CVE.id)
             .where(CVE.product == row.product, CVE.id != row.id, ~CVE.rejected, *visibility())
             .order_by(CVE.published.desc().nulls_last(), CVE.id).limit(5))
    query = (select(CVE, CVERecord).outerjoin(CVERecord, CVERecord.cve_id == CVE.id)
             .where(CVE.id.in_(matches)).order_by(CVE.published.desc().nulls_last(), CVE.id, CVERecord.source))
    grouped = {}
    for other, record in db.execute(query):
        sources = grouped.setdefault(other, {})
        if record:
            sources[record.source] = record
    result = []
    for other, records in grouped.items():
        fields = describe(records)
        versions = products(fields['affected'], other.product, fields['solutions'])
        fixed = '\n'.join(f'{p.name} — {p.fixed}' for p in versions if p.fixed != UNKNOWN)
        result.append((other.id, clean(sanitize(other.title)) or UNKNOWN, score_text(other.cvss, other.version),
                       sanitize(fixed) or UNKNOWN))
    return result


def snapshot(db, identifier):
    # Select the current owner, score and all public records in one database snapshot.
    query = (select(CVE, EPSS, CVERecord).outerjoin(CVEWork, CVEWork.cve_id == CVE.id)
             .outerjoin(EPSS, EPSS.cve_id == CVE.id).outerjoin(CVERecord, CVERecord.cve_id == CVE.id)
             .where(CVE.id == identifier, *visibility()).order_by(CVERecord.source))
    rows = db.execute(query).all()
    if not rows:
        raise HTTPException(404, 'CVE not found')
    row, epss, _ = rows[0]
    records = {r.source: r for _, _, r in rows if r and (r.source not in ('cisa','vulncheck') or getattr(row, r.source))}
    fields = sanitize(describe(records))
    containers = sanitize(latest_containers(records))
    summary = clean(next(iter(fields['descriptions']), '')) or UNKNOWN
    if len(summary) > 480:
        summary = summary[:477].rsplit(' ', 1)[0] + '…'
    types = unique(clean(entry.get('description')) for c in containers for problem in c.get('problemTypes', [])
                   for entry in problem.get('descriptions', []))
    kind = next(iter(types or fields['cwes']), UNKNOWN)
    if types and fields['cwes'] and fields['cwes'][0].startswith('CWE-') and fields['cwes'][0] not in kind:
        kind = f"{fields['cwes'][0]} ({kind})"
    solutions = unique(s for c in containers for s in values(c.get('solutions')))
    workarounds = unique(s for c in containers for s in values(c.get('workarounds')))
    flags = [key for key in ('cisa', 'vulncheck') if getattr(row, key)]
    evidence, events = [], []
    if row.published:
        events.append((utc(row.published), 'CVE published'))
    if row.modified and row.modified != row.published:
        events.append((utc(row.modified), 'Source record updated'))
    kev = UNKNOWN
    for key in flags:
        entry = sanitize(records[key].raw) if key in records else {}
        added = utc(entry.get('dateAdded') or entry.get('date_added'))
        label = SOURCES[key][0]
        evidence.append(label + (' (added ' + dated(added) + ')' if added else ''))
        if added:
            events.append((added, 'Added to ' + label))
        action = clean(entry.get('requiredAction') or entry.get('required_action'))
        if action:
            solutions.append(action)
        if key == 'cisa':
            kev = dated(added)
            due = utc(entry.get('dueDate'))
            if due:
                kev += '  —  Federal deadline ' + dated(due)
                events.append((due, 'CISA remediation deadline (planned, completion unknown)'))
    for c in containers:
        for metric in c.get('metrics', []):
            other = metric.get('other') or {}
            if clean(other.get('type')).lower() == 'ssvc' and isinstance(other.get('content'), dict):
                for option in other['content'].get('options') or []:
                    if isinstance(option, dict) and option.get('Exploitation') == 'active':
                        evidence.append('SSVC active exploitation')
    exploited = 'Yes — ' + ', '.join(unique(evidence)) if evidence else UNKNOWN
    affected = fields['affected']
    if not any(p.get('versions') for p in affected):
        affected = [*affected, *cpe_products(fields['configurations'])]
    refs, patch_links, patch = references(identifier, fields, containers, records, flags)
    items = products(affected, sanitize(row.product), solutions, patch)
    scores = unique(f"{clean(s['source'])} · CVSS v{s['version']} · {score_text(s['score'], s['version'])}"
                    + (f" · {clean(s['vector'])}" if s['vector'] else '') for s in fields['scores'])
    if not scores and row.cvss is not None:
        scores.append(f'{row.scorer or UNKNOWN} · {score_text(row.cvss, row.version)}')
    vector = next((clean(s['vector']) for s in fields['scores'] if s['vector']), '')
    access, authentication, interaction, impact = vector_facts(vector)
    actor = auth.actor_context.get()
    return Advisory(
        id=identifier, name=clean(sanitize(row.title)) or UNKNOWN, kind=clean(kind), summary=summary,
        cwes=', '.join(fields['cwes']) or UNKNOWN, scores=scores or [UNKNOWN],
        severity=severity(row.cvss, row.version), score=score_text(row.cvss, row.version),
        epss=(f'{epss.probability:.2%} · Percentile {epss.percentile:.2%} · {epss.score_date}' if epss else UNKNOWN),
        access=access, authentication=authentication, interaction=interaction, impact=impact, products=items,
        exploited=exploited, kev=kev, published=dated(row.published), issued=dated(now()),
        timeline=[(dated(stamp), event) for stamp, event in sorted(events)] or [(UNKNOWN, 'Disclosure date unavailable')],
        solutions=unique(solutions), workarounds=workarounds, references=refs, patch_links=patch_links,
        related=related(db, row, items), sender=clean(actor.get('display_name')) or actor['username'], rejected=row.rejected)
