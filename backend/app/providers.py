"""Real provider clients. No synthetic success paths."""
import time
import json
import gzip
import io
import hashlib
import re
from .provider_status import diagnostic
from .sandbox_auth import headers as sandbox_headers
from . import sample_io
from abc import ABC, abstractmethod
import httpx
from .config import settings as cfg

class Unavailable(Exception): pass
class ProviderTimeout(Exception): pass
class ProviderFailure(Exception): pass

def windows_available(payload):
    """Cuckoo 3 returns {platform: [versions]}, not a machine count."""
    if not isinstance(payload, dict):
        raise ValueError('Invalid Cuckoo platforms response')
    versions = payload.get(cfg.sandbox_platform, [])
    return isinstance(versions, list) and cfg.sandbox_os_version in versions

def poll(fetch, done):
    deadline = time.monotonic() + cfg.provider_timeout
    while time.monotonic() < deadline:
        result = fetch()
        if done(result): return result
        time.sleep(min(cfg.provider_poll_interval,max(0,deadline-time.monotonic())))
    raise ProviderTimeout('Provider did not finish within configured deadline')

def checked(response):
    response.raise_for_status()
    return response.json()

def virustotal(data, sha256, consent, checkpoint=lambda d: None, filename='sample.exe'):
    raw = {}
    def save(phase):checkpoint({'phase':phase,'raw_responses':raw})
    if not cfg.virustotal_api_key: raise Unavailable('API credentials are not configured')
    if not re.fullmatch(r'[a-fA-F0-9]{64}', sha256): raise ValueError('Invalid SHA-256')
    with httpx.Client(base_url='https://www.virustotal.com/api/v3',headers={'x-apikey':cfg.virustotal_api_key},timeout=cfg.request_timeout) as c:
        response = c.get('/files/'+sha256)
        if response.status_code == 404:
            if not (consent and cfg.external_uploads_enabled): raise Unavailable('Hash not found; external upload not permitted')
            target = '/files'
            if sample_io.length(data)>32*1024*1024: target = checked(c.get('/files/upload_url'))['data']
            if sample_io.length(data)>cfg.external_provider_max_upload_mb*1024*1024:raise Unavailable('File exceeds the configured external-provider upload limit; hash lookup was performed')
            raw['submission']=checked(sample_io.post(c,target,data,filename=sample_io.provider_filename(filename)))
            task = raw['submission']['data']['id']
            save('Submitted to VirusTotal; awaiting analysis')
            def state():
                raw['analysis']=checked(c.get('/analyses/'+task));save('VirusTotal analysis '+raw['analysis']['data']['attributes']['status']);return raw['analysis']
            poll(state,lambda r:r['data']['attributes']['status']=='completed')
            response = c.get('/files/'+sha256)
        raw['file_report']=checked(response);save('VirusTotal report retrieved')
        attrs = raw['file_report']['data']['attributes']
        if attrs.get('sha256') and attrs['sha256'].lower() != sha256.lower():
            raise ProviderFailure('VirusTotal report hash does not match the submitted sample')
        from . import vt_behavior
        try:
            behavioral = vt_behavior.fetch(c, sha256, raw, attrs)
        except (ValueError, TypeError, KeyError, AttributeError):
            # Optional malformed telemetry must not discard valid vendor detections.
            behavioral = {'status': 'INVALID_RESPONSE', 'access': [], 'categories': {},
                          'message': 'VirusTotal behavior data could not be decoded; vendor results are preserved.'}
        save('VirusTotal antivirus and available behavioral reports retrieved')
        stats = attrs.get('last_analysis_stats',{})
        return {'source':'virustotal','sha256':sha256,'stats':stats,'total':sum(stats.values()),'reputation':attrs.get('reputation'),
                'threat_labels':attrs.get('popular_threat_classification',{}),'engines':attrs.get('last_analysis_results',{}),'analysis_date':attrs.get('last_analysis_date'),'behavioral':behavioral,'raw':raw['file_report'],'raw_responses':raw}

def hybrid_search(c, sha256):
    response = c.get('/search/hash', params={'hash': sha256})
    if response.status_code == 404:
        try: message = response.json().get('message', '')
        except (ValueError, AttributeError): message = ''
        # A route-level 404 is still a failure. Only the provider's explicit
        # missing-hash response is equivalent to an empty search result.
        if message.strip().lower() == 'requested hash not found': return []
    payload = checked(response)
    hits = payload.get('reports') if isinstance(payload, dict) else payload
    if not isinstance(hits, list) or any(not isinstance(hit, dict) for hit in hits):
        raise ProviderFailure('Hybrid Analysis returned an unsupported search response')
    return hits

def hybrid(data, sha256, consent, checkpoint=lambda d: None, filename='sample.exe'):
    raw = {}
    def save(phase):checkpoint({'phase':phase,'raw_responses':raw})
    if not cfg.hybrid_analysis_api_key: raise Unavailable('API credentials are not configured')
    with httpx.Client(base_url='https://hybrid-analysis.com/api/v2',headers={'api-key':cfg.hybrid_analysis_api_key,'User-Agent':'Falcon Sandbox','accept':'application/json'},timeout=cfg.request_timeout) as c:
        hits = hybrid_search(c, sha256)
        raw['search_reports']=hits;save('Hybrid Analysis hash lookup completed')
        def finished(r):
            state = str(r.get('state', '')).upper()
            if state in ['ERROR','FAILED']:
                raise ProviderFailure('Hybrid Analysis reports that sandbox execution failed ('+state+')')
            return state in ['SUCCESS','COMPLETED']
        def state(task):
            raw['state']=checked(c.get(f'/report/{task}/state'));save('Hybrid Analysis '+str(raw['state'].get('state','pending')));return raw['state']
        if hits:
            # Prefer a successful execution over failed historic submissions.
            report = next((r for r in hits if str(r.get('state','')).upper() in ['SUCCESS','COMPLETED']), hits[0])
            task = report.get('job_id') or report.get('id')
            if not task: raise ProviderFailure('Hybrid Analysis search result has no report identifier')
            response = c.get(f'/report/{task}/summary')
            if response.status_code == 404:
                raise Unavailable('Hybrid Analysis found the hash, but its report summary is no longer available')
            report = checked(response)
            raw['summary']=report;save('Hybrid Analysis report '+str(report.get('state','unknown')))
            if not finished(report):
                poll(lambda:state(task),finished)
                report = checked(c.get(f'/report/{task}/summary'))
        else:
            if not (consent and cfg.external_uploads_enabled):
                raise Unavailable('No existing Hybrid Analysis report for this hash. File submission requires administrator enablement and consent on a new analysis.')
            if sample_io.length(data)>cfg.external_provider_max_upload_mb*1024*1024:raise Unavailable('File exceeds the configured external-provider upload limit; hash lookup was performed')
            submitted = checked(sample_io.post(c,'/submit/file',data,filename=sample_io.provider_filename(filename),data={'environment_id':str(cfg.hybrid_environment_id)}))
            raw['submission']=submitted;save('Submitted to Hybrid Analysis; awaiting execution')
            task = submitted.get('job_id') or submitted.get('id')
            if not task: raise ProviderFailure('Hybrid Analysis submission returned no task identifier')
            poll(lambda:state(task),finished)
            report = checked(c.get(f'/report/{task}/summary'))
        if not finished(report):
            raise ProviderFailure('Hybrid Analysis final report is not marked successful')
        if report.get('sha256') and report['sha256'].lower() != sha256.lower():
            raise ProviderFailure('Hybrid Analysis report hash does not match the submitted sample')
        raw['summary']=report;save('Hybrid Analysis summary retrieved')
        # Raw report access is account-dependent. Keep every available summary
        # field even when the optional full-report download is denied.
        try:
            full=c.get(f'/report/{task}/file/json');full.raise_for_status()
            content=full.content
            if content.startswith(b'\x1f\x8b'):
                with gzip.GzipFile(fileobj=io.BytesIO(content)) as f:content=f.read(50*1024*1024+1)
            if len(content)>50*1024*1024:raise ValueError('Report exceeds decoding limit')
            raw['full_report']=json.loads(content)
            raw['full_report_access']={'status':'COMPLETED'}
        except Exception as e:
            raw['full_report_access']=diagnostic('hybrid-analysis',e)
        save('Hybrid Analysis available reports retrieved')
        return {'source':'hybrid-analysis','task_id':task,'state':report.get('state'),'verdict':report.get('verdict'),'threat_score':report.get('threat_score'),
                'malware_family':report.get('vx_family'),'processes':report.get('processes',[]),'domains':report.get('domains',[]),
                'hosts':report.get('hosts',[]),'signatures':report.get('signatures',[]),'mitre_attcks':report.get('mitre_attcks',[]),
                'dropped_files':report.get('extracted_files',[]),'raw':report,'raw_responses':raw}

class SandboxProvider(ABC):
    @abstractmethod
    def submit(self, data): ...
    @abstractmethod
    def get_status(self, task_id): ...
    @abstractmethod
    def get_report(self, task_id): ...

class CuckooCapeProvider(SandboxProvider):
    def __init__(self):
        if not cfg.cuckoo_api_url: raise Unavailable('No isolated Cuckoo server is connected. Configure CUCKOO_API_URL and CUCKOO_API_TOKEN after preparing a Windows analysis VM.')
        if not cfg.sandbox_isolation_confirmed: raise Unavailable('Administrator must attest sandbox isolation and snapshot restoration')
        self.cape = cfg.sandbox_kind == 'cape'
        self.filename = 'sample.exe'
        self.client = httpx.Client(base_url=cfg.cuckoo_api_url.rstrip('/')+'/',headers=sandbox_headers(cfg.sandbox_kind,cfg.cuckoo_api_token),timeout=cfg.request_timeout)
    def submit(self, data):
        suffix = sample_io.extension(self.filename)
        options = {'timeout':str(cfg.sandbox_analysis_timeout),'enforce_timeout':'1','platform':cfg.sandbox_platform}
        if suffix in ('.msi', '.bat'): options['package'] = suffix[1:]
        r = checked(sample_io.post(self.client,'tasks/create/file/' if self.cape else 'tasks/create/file',data,filename=self.filename,data=options))
        if r.get('error'): raise RuntimeError('Sandbox rejected submission')
        return r['data']['task_ids'][0] if self.cape else r['task_id']
    def get_status(self, task_id):
        r = checked(self.client.get(f'tasks/view/{task_id}/' if self.cape else f'tasks/view/{task_id}'))
        return (r.get('data') or r.get('task') or {}).get('status','unknown')
    def get_report(self, task_id):
        r = checked(self.client.get(f'tasks/get/report/{task_id}/' if self.cape else f'tasks/report/{task_id}'))
        if r.get('error'): raise RuntimeError('Sandbox report unavailable')
        return r.get('data',r)
    def run(self, data, checkpoint, previous=None, filename='sample.exe'):
        try:
            self.filename = sample_io.provider_filename(filename)
            if not previous: checkpoint({'provider':cfg.sandbox_kind,'phase':'submission_pending'})
            task = previous or self.submit(data)
            checkpoint({'task_id':task,'provider':cfg.sandbox_kind,'phase':'submitted'})
            def finished(status):
                checkpoint({'task_id':task,'provider':cfg.sandbox_kind,'phase':status})
                if status.startswith('failed'): raise RuntimeError('Sandbox execution failed: '+status)
                return status == 'reported'
            poll(lambda:self.get_status(task),finished)
            report = self.get_report(task)
            return {'task_id':task,'source':cfg.sandbox_kind,'report':report,'snapshot_restoration':'Managed by isolated sandbox; requires operator verification'}
        finally: self.client.close()


class Cuckoo3Provider(SandboxProvider):
    """Cuckoo 3 web API; routes verified against cert-ee/cuckoo3 source."""
    def __init__(self):
        if not cfg.cuckoo_api_url:raise Unavailable('Cuckoo Sandbox API URL is not configured')
        if not cfg.cuckoo_api_token.strip():raise Unavailable('Cuckoo 3 API token is not configured')
        self.client=httpx.Client(base_url=cfg.cuckoo_api_url.rstrip('/')+'/',headers=sandbox_headers('cuckoo3',cfg.cuckoo_api_token),timeout=cfg.request_timeout)
        self.checkpoint = lambda d: None
        self.saved = {}
        self.filename = 'sample.exe'
        self.deadline = time.monotonic() + cfg.provider_timeout

    def save(self, **data):
        self.saved.update(data)
        self.checkpoint(dict(self.saved))

    def read(self, path):
        """Retry safe reads only. Never retry a file POST with unknown outcome."""
        while time.monotonic() < self.deadline:
            remaining = self.deadline - time.monotonic()
            try:
                response = self.client.get(path, timeout=min(cfg.request_timeout, remaining))
                if response.status_code not in (404, 429, 500, 502, 503, 504):
                    return checked(response)
                self.save(last_http_status=response.status_code)
                delay = response.headers.get('retry-after', '')
                delay = min(int(delay), 60) if delay.isdigit() else cfg.provider_poll_interval
            except (httpx.TimeoutException, httpx.NetworkError):
                self.save(last_transport_error='Cuckoo API temporarily unreachable')
                delay = cfg.provider_poll_interval
            time.sleep(min(delay, max(0, self.deadline-time.monotonic())))
        raise ProviderTimeout('Cuckoo report deadline exceeded; task may still be running upstream')

    def submit(self,data):
        if not cfg.sandbox_isolation_confirmed:raise Unavailable('Cuckoo VM isolation and snapshot restoration have not been verified')
        platforms=self.read('submit/platforms')
        if not windows_available(platforms):raise Unavailable('Cuckoo has no matching Windows '+cfg.sandbox_os_version+' analysis VM')
        self.save(phase='submission_pending')
        options = {
            'timeout':cfg.sandbox_analysis_timeout,'enforce_timeout':True,
            'platforms':[{'platform':cfg.sandbox_platform,'os_version':cfg.sandbox_os_version}]}
        # Fixed launch instructions are serialized to the isolated Windows
        # guest API. They are never invoked by this application process.
        command = {'.msi': ['msiexec.exe', '/i', '%PAYLOAD%', '/qn', '/norestart'],
                   '.bat': ['cmd.exe', '/c', '%PAYLOAD%']}.get(sample_io.extension(self.filename))
        if command: options.update(command=command, orig_filename=True)
        r=sample_io.post(self.client,'submit/file',data,filename=self.filename,data={'settings':json.dumps(options)})
        # A 503 can contain a *persisted* analysis. Keep its id before reporting
        # scheduler failure; blindly retrying this POST creates duplicate jobs.
        if r.status_code == 503:
            payload = r.json()
            if payload.get('analysis_id'):
                self.save(task_id=self.valid_id(payload['analysis_id']),phase='scheduler_unavailable',raw_submission=payload)
            raise Unavailable('Cuckoo stored the submission but could not notify its scheduler; inspect the saved analysis ID before retrying')
        payload=checked(r)
        task=self.valid_id(payload['analysis_id'])
        self.save(task_id=task,phase='submitted',raw_submission=payload)
        return task

    @staticmethod
    def valid_id(value):
        if not isinstance(value,str) or not re.fullmatch(r'\d{8}-[A-Z0-9]{6}(?:_\d+)?',value):
            raise ValueError('Invalid Cuckoo analysis/task identifier')
        return value

    def get_status(self,task_id):
        r=self.read(f'analysis/{self.valid_id(task_id)}')
        if not isinstance(r,dict) or r.get('id') != task_id or not isinstance(r.get('state'),str):
            raise ValueError('Invalid Cuckoo analysis response')
        return r
    def get_report(self,task_id):
        analysis=self.get_status(task_id)
        if analysis['state']!='finished':raise ProviderFailure('Cuckoo analysis is no longer finished during report retrieval')
        result={'analysis':analysis,'tasks':[]}
        self.save(report=result,phase='retrieving_reports')
        for task in analysis.get('tasks',[]):
            tid=self.valid_id(task['id'])
            if not tid.startswith(task_id+'_'):raise ValueError('Cuckoo task belongs to another analysis')
            detail=self.read(f'analysis/{task_id}/task/{tid}')
            item={'task':detail};result['tasks'].append(item);self.save(report=result)
            if detail.get('id') != tid or detail.get('analysis_id') != task_id:
                raise ValueError('Cuckoo task identity mismatch')
            if detail.get('state')!='reported' or detail.get('errors',{}).get('fatal'):
                raise ProviderFailure('Cuckoo execution task failed or is incomplete; see preserved task errors')
            item['post']=self.read(f'analysis/{task_id}/task/{tid}/post')
            if item['post'].get('task_id') != tid:raise ValueError('Cuckoo post report identity mismatch')
            self.save(report=result)
        if not result['tasks']:raise ProviderFailure('Cuckoo analysis finished without any task reports')
        return result
    def run(self,data,checkpoint,previous=None,filename='sample.exe',collect_artifacts=None):
        try:
            self.checkpoint=checkpoint
            self.filename=filename
            self.saved=dict(previous) if isinstance(previous,dict) else {'task_id':previous} if previous else {}
            if self.saved.get('phase')=='submission_pending' and not self.saved.get('task_id'):
                raise ProviderFailure('Previous submission outcome is unknown; check Cuckoo before creating another task')
            expires=self.saved.get('deadline_at',time.time()+cfg.provider_timeout)
            self.deadline=time.monotonic()+max(0,expires-time.time())
            self.save(provider='cuckoo3',deadline_at=expires)
            if time.monotonic()>=self.deadline:raise ProviderTimeout('Saved Cuckoo deadline expired')
            task=self.saved.get('task_id') or self.submit(data)
            while time.monotonic()<self.deadline:
                r=self.get_status(task)
                status=r.get('state','unknown')
                self.save(task_id=task,phase=status,raw_analysis=r,
                          execution_tasks=[{'id':t.get('id'),'state':t.get('state')} for t in r.get('tasks',[])])
                if status in ['fatal_error','failed','error','no_selected','waiting_manual']:
                    raise ProviderFailure('Cuckoo cannot complete dynamic analysis ('+status+'); inspect preserved analysis errors')
                if status=='finished':break
                time.sleep(min(cfg.provider_poll_interval,max(0,self.deadline-time.monotonic())))
            else:raise ProviderTimeout('Cuckoo analysis deadline exceeded')
            report=self.get_report(task)
            if report['analysis'].get('submitted',{}).get('sha256','').lower()!=sample_io.hashes(data)['sha256']:
                raise ProviderFailure('Cuckoo report hash does not match the submitted file')
            if report['analysis'].get('errors',{}).get('fatal'):
                raise ProviderFailure('Cuckoo analysis contains fatal errors')
            if collect_artifacts:
                self.save(artifacts=collect_artifacts(self.client,task,report))
            return {**self.saved,'task_id':task,'phase':'reported','source':'cuckoo3','report':report,
                'snapshot_restoration':'Managed by Cuckoo machinery; not independently verified by this API'}
        finally:self.client.close()

def sandbox_provider():
    if not cfg.sandbox_enabled:
        raise Unavailable('Sandbox execution is disabled by configuration. This report includes the available static and reputation evidence.')
    if cfg.presentation_mode:
        raise Unavailable('Sandbox execution is disabled in presentation mode. Static analysis and available reputation checks are included in this report.')
    return Cuckoo3Provider() if cfg.sandbox_kind=='cuckoo3' else CuckooCapeProvider()
