"""Optional VirusTotal behavior evidence. Never submit files or infer observations."""
from urllib.parse import urlsplit, parse_qs
import httpx
from .provider_status import diagnostic

GROUPS = {
    'processes': ('Process execution', ('processes_created', 'processes_tree', 'processes_terminated', 'processes_killed', 'processes_injected')),
    'commands': ('Command execution', ('command_executions',)),
    'files': ('File activity and modifications', ('files_opened', 'files_written', 'files_deleted', 'files_dropped', 'files_copied', 'files_moved', 'files_attribute_changed')),
    'registry': ('Registry activity and changes', ('registry_keys_opened', 'registry_keys_set', 'registry_keys_deleted')),
    'network': ('Network activity', ('dns_lookups', 'ip_traffic', 'http_conversations', 'tls', 'ja3_digests')),
    'contacts': ('Contacted IPs and domains', ('contacted_ips', 'contacted_domains')),
    'mitre': ('MITRE ATT&CK techniques', ('mitre_attack_techniques',)),
    'verdicts': ('Sandbox verdicts', ('sandbox_verdicts', 'verdicts', 'verdict', 'verdict_confidence')),
    'suspicious': ('Provider highlights and suspicious activities', ('signature_matches', 'sigma_analysis_results', 'ids_results', 'calls_highlighted', 'text_highlighted', 'tags')),
    'services': ('Services and synchronization', ('services_created', 'services_started', 'services_stopped', 'services_deleted', 'mutexes_created', 'mutexes_opened')),
}
MAX_PAGES = 5


def access(endpoint, status, message, **extra):
    return {'endpoint': endpoint, 'status': status, 'message': message, **extra}


def fetch(client, sha256, raw, file_attributes):
    """Bound pagination; reconstruct paths so upstream links cannot leak the API key."""
    states, reports, summary = [], [], {}
    rate_limit = None
    for endpoint in ('behaviour_summary', 'behaviours'):
        if rate_limit:
            states.append(access(endpoint, 'RATE_LIMITED', 'Not requested after VirusTotal rate limiting; retry a new analysis later.', **rate_limit))
            continue
        path = f'/files/{sha256}/{endpoint}'
        pages, cursor, seen = [], None, set()
        try:
            for page in range(MAX_PAGES):
                params = {'limit': 40, **({'cursor': cursor} if cursor else {})} if endpoint == 'behaviours' else None
                response = client.get(path, params=params)
                if response.status_code in (202, 204):
                    states.append(access(endpoint, 'PENDING' if response.status_code == 202 else 'UNAVAILABLE',
                                         'Behavior report is pending.' if response.status_code == 202 else 'No behavior report was returned.'))
                    break
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict):
                    raise ValueError('Invalid behavior response')
                value = payload.get('data')
                # The live API also returns HTTP 200 with data:null for a
                # known file that has no behavior summary (e.g. an empty file).
                if 'data' in payload and value is None:
                    raw[endpoint] = payload
                    states.append(access(endpoint, 'UNAVAILABLE', 'No behavior data is available for this file; this does not establish safety.'))
                    break
                if endpoint == 'behaviour_summary':
                    if not isinstance(value, dict):
                        raise ValueError('Invalid behavior summary')
                    # The summary API returns attributes directly in data.
                    summary = value
                    raw[endpoint] = payload
                    states.append(access(endpoint, 'COMPLETED' if value else 'UNAVAILABLE',
                                         'Aggregated behavior retrieved.' if value else 'No aggregated behavior is available; it may not have been generated yet.'))
                    break
                if not isinstance(value, list) or any(not isinstance(r, dict) or not isinstance(r.get('attributes'), dict) for r in value):
                    raise ValueError('Invalid sandbox behavior reports')
                if any(r.get('id') and not str(r['id']).lower().startswith(sha256.lower() + '_') for r in value):
                    raise ValueError('Behavior report belongs to another file')
                pages.append(payload)
                raw[endpoint] = pages
                reports.extend(value)
                next_link = payload.get('links', {}).get('next')
                if not next_link:
                    states.append(access(endpoint, 'COMPLETED' if reports else 'UNAVAILABLE',
                                         'Sandbox behavior reports retrieved.' if reports else 'No sandbox behavior reports are available; this does not establish safety.'))
                    break
                link = urlsplit(next_link)
                if link.scheme not in ('', 'https') or link.netloc not in ('', 'www.virustotal.com') or link.path != '/api/v3' + path:
                    raise ValueError('Unexpected behavior pagination link')
                cursor = parse_qs(link.query).get('cursor', [None])[0]
                if not cursor or cursor in seen:
                    raise ValueError('Invalid behavior pagination cursor')
                seen.add(cursor)
            else:
                states.append(access(endpoint, 'PARTIAL', f'Pagination stopped after {MAX_PAGES} pages; retrieved reports are preserved.'))
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as error:
            detail = diagnostic('virustotal', error)
            code = detail['code']
            message = detail['message']
            if code == 'ANALYSIS_UNAVAILABLE':
                message = 'No behavior report is available for this hash; it may be pending or unsupported by the sandbox.'
            extra = {'retry_after_seconds': detail['retry_after_seconds']}
            states.append(access(endpoint, code, message, **extra))
            if code == 'RATE_LIMITED':
                rate_limit = extra
    groups = {key: {'title': title, 'entries': []} for key, (title, _) in GROUPS.items()}
    sources = [('VirusTotal aggregate', summary)]
    sources += [(r['attributes'].get('sandbox_name') or r.get('id') or 'Unnamed VirusTotal sandbox', r['attributes']) for r in reports]
    if file_attributes.get('sandbox_verdicts'):
        sources.append(('VirusTotal file report', {'sandbox_verdicts': file_attributes['sandbox_verdicts']}))
    review = False
    for source, attrs in sources:
        for key, (_, fields) in GROUPS.items():
            for field in fields:
                value = attrs.get(field)
                if value is None or value == [] or value == {} or value == '':
                    continue
                values = value if isinstance(value, list) else [value]
                groups[key]['entries'].extend({'source': source, 'field': field, 'value': item} for item in values)
        # Contacts are derived only from captured DNS/traffic/HTTP fields, not static strings.
        contacts = []
        for dns in attrs.get('dns_lookups', []) or []:
            if isinstance(dns, dict):
                if dns.get('hostname'): contacts.append(('domain', dns['hostname']))
                contacts.extend(('resolved_ip', ip) for ip in dns.get('resolved_ips', []) or [])
        for traffic in attrs.get('ip_traffic', []) or []:
            if isinstance(traffic, dict) and traffic.get('destination_ip'): contacts.append(('destination_ip', traffic['destination_ip']))
        for http in attrs.get('http_conversations', []) or []:
            if isinstance(http, dict) and isinstance(http.get('url'), str):
                try:
                    hostname = urlsplit(http['url']).hostname
                    if hostname: contacts.append(('http_host', hostname))
                except ValueError: pass
        for field, value in dict.fromkeys(contacts):
            groups['contacts']['entries'].append({'source': source, 'field': field, 'value': value})
        verdicts = attrs.get('sandbox_verdicts', {})
        verdicts = list(verdicts.values()) if isinstance(verdicts, dict) else []
        review |= any(isinstance(v, dict) and v.get('category') in ('malicious', 'suspicious') for v in verdicts)
        review |= attrs.get('verdict') in ('malicious', 'suspicious')
        review |= bool(attrs.get('mitre_attack_techniques') or attrs.get('signature_matches') or attrs.get('sigma_analysis_results') or attrs.get('ids_results'))
    available = any(group['entries'] for group in groups.values())
    complete = all(state['status'] == 'COMPLETED' for state in states)
    incomplete = next((state['status'] for state in states if state['status'] != 'COMPLETED'), 'UNAVAILABLE')
    return {'source': 'virustotal', 'status': 'COMPLETED' if complete else 'PARTIAL' if available else incomplete,
            'access': states, 'report_count': len(reports), 'categories': groups, 'has_review_findings': review,
            'limitations': 'Provider observations may include child processes or background activity. Missing fields do not mean that no activity occurred. Sandbox verdicts and confidence are provider findings, not AI-generated assessments. Results are a retrieval-time snapshot; start a new analysis to retry pending or restricted results.'}
