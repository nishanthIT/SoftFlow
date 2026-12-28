"""Single module/action registry. Unregistered API routes are denied."""
import re

MODULES = {
    'dashboard': ('Operations dashboard', ['view']),
    'machines': ('Machine ownership', ['view','create','edit','delete','import','export','manage']),
    'domains': ('Domain ownership', ['view','create','edit','delete','import','export','manage']),
    'requests': ('Ask the Team', ['view','create','edit','delete','manage']),
    'cves': ('Global CVE Feed', ['view', 'assign']),
    'scan': ('Security Scan', ['view','create','execute','export','manage']),
    'ssl': ('SSL Analysis', ['view','create','execute','export']),
    'settings': ('Integrations and rules', ['view','manage']),
    'users': ('User administration', ['view','create','edit','delete','manage']),
    'roles': ('Role administration', ['view','create','edit','delete','manage']),
    'audit': ('Audit logs', ['view','export']),
}
ALL = frozenset(f'{key}.{action}' for key, (_, actions) in MODULES.items() for action in actions)

def route_permissions(path, method):
    """None = unregistered/deny; [] = authenticated self-service only."""
    if path in ('/api/auth/session','/api/auth/password','/api/auth/logout','/api/auth/sessions'):
        return []
    if path == '/api/runbook' and method in ('GET', 'POST'): return []  # Edits also require is_superadmin.
    if method == 'PUT' and re.fullmatch(r'/api/runbook/[^/]+(?:/access)?', path): return []
    if path == '/api/modules': return []
    if re.fullmatch(r'/api/notifications(?:/[^/]+/read)?',path): return []
    if ((method == 'GET' and re.fullmatch(r'/api/cves/assignments/(analysts|[^/]+/items)', path))
            or (method == 'POST' and re.fullmatch(r'/api/cves/assignments/(count|preview|[^/]+/confirm)', path))):
        return ['cves.assign']  # Each candidate must also be visible to this actor.
    if method == 'PATCH' and re.fullmatch(r'/api/cves/CVE-[0-9]{4}-[0-9]{4,55}/work', path):
        return []  # Current owner only, under row lock.
    if path == '/api/cves/policy' and method == 'PUT': return ['cves.view','settings.manage']
    if path == '/api/cves/sources' and method == 'GET': return ['cves.view']
    if method == 'GET' and re.fullmatch(r'/api/cves(?:/CVE-[0-9]{4}-[0-9]{4,55}(?:/advisory(?:\.txt|\.pdf)?)?)?',path):
        return []  # View or current assignment, checked in the SQL query.
    if path == '/api/dashboard': return ['dashboard.view']
    if method == 'GET' and path in ('/api/dashboard/cves', '/api/dashboard/cves/assets'):
        return ['dashboard.view', 'cves.view']
    if path == '/api/audit': return ['audit.view']
    if path == '/api/audit/export': return ['audit.view','audit.export']
    if path.startswith('/api/admin/users'):
        action='view' if method=='GET' else 'delete' if method=='DELETE' else 'create' if path=='/api/admin/users' and method=='POST' else 'manage' if path.endswith(('/password','/sessions/revoke')) else 'edit'
        return ['users.view','users.'+action]
    if path.startswith('/api/admin/roles'):
        action={'GET':'view','POST':'create','PATCH':'edit','DELETE':'delete'}.get(method)
        return ['roles.view','roles.'+action] if action else None
    if path == '/api/admin': return ['users.view','audit.view','scan.view']
    if path.startswith('/api/ownership/'):
        parts=path.split('/'); module=parts[3]
        if module not in ('machines','domains'): return None
        action='view' if method=='GET' else {'POST':'create','PATCH':'edit','DELETE':'delete'}.get(method)
        if path.endswith('/export'): action='export'
        elif path.endswith('/import'): action='import'
        elif path.endswith('/verify'): action='manage'
        return [module+'.view',module+'.'+action] if action else None
    if path.startswith('/api/requests'):
        action='view' if method=='GET' else 'manage' if path.endswith('/verify') else 'delete' if method=='DELETE' else 'edit' if method=='PATCH' or path.endswith('/contributions') else 'view' if path.endswith('/subscribe') else 'create'
        return ['requests.view','requests.'+action]
    if path.startswith('/api/ssl-checks'):
        return ['ssl.view','ssl.export'] if path.endswith('/report.xlsx') else ['ssl.view','ssl.create','ssl.execute'] if method=='POST' else ['ssl.view']
    if path == '/api/settings': return []  # bounded upload options; no credentials
    if path in ('/api/providers/health','/health/providers','/api/rules','/api/docs','/api/openapi.json','/docs/oauth2-redirect'):
        return ['settings.view']
    if path.startswith('/api/uploads'):
        return ['scan.view','scan.create','scan.execute']
    if path.startswith('/api/analysis'):
        if path.endswith('/decision'): return ['scan.view','scan.manage']
        if '/artifacts/' in path or path.endswith(('/report','/report.pdf','/raw')): return ['scan.view','scan.export']
        return ['scan.view','scan.create','scan.execute'] if method=='POST' else ['scan.view']
    if path.startswith('/api/samples'):
        return ['scan.view','scan.create','scan.execute'] if method=='POST' else ['scan.view']
    return None
