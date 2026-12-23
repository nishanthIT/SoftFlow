import uuid
from datetime import date, datetime, timezone
from sqlalchemy import String, DateTime, ForeignKey, Integer, BigInteger, Float, Text, Date, Boolean, JSON, UniqueConstraint, CheckConstraint, Index, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from .config import settings

def now(): return datetime.now(timezone.utc)
def uid(): return str(uuid.uuid4())
class Base(DeclarativeBase): pass
class User(Base):
    __tablename__ = 'users'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    username: Mapped[str] = mapped_column(String(128), unique=True)
    role: Mapped[str] = mapped_column(String(20), default='admin')
    password_hash: Mapped[str | None] = mapped_column(String(256))
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True)
    role_id: Mapped[str | None] = mapped_column(ForeignKey('roles.id'), index=True)
    permission_overrides: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Role(Base):
    __tablename__ = 'roles'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    permissions: Mapped[list] = mapped_column(JSON, default=list)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class PermissionModule(Base):
    __tablename__ = 'permission_modules'
    key: Mapped[str] = mapped_column(String(50), primary_key=True)
    label: Mapped[str] = mapped_column(String(100))
    actions: Mapped[list] = mapped_column(JSON)
class AuthSession(Base):
    __tablename__ = 'auth_sessions'
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
class LoginLimit(Base):
    __tablename__ = 'login_limits'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    window_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
class Sample(Base):
    __tablename__ = 'samples'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    sha1: Mapped[str] = mapped_column(String(40))
    md5: Mapped[str] = mapped_column(String(32))
    filename: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Latest completed upload of this exact object. Reanalysis never resets it.
    uploaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    binary_expired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Job(Base):
    __tablename__ = 'analysis_jobs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    sample_id: Mapped[str] = mapped_column(ForeignKey('samples.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    status: Mapped[str] = mapped_column(String(20), default='QUEUED', index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    consent: Mapped[bool] = mapped_column(Boolean, default=False)
    submitted_filename: Mapped[str | None] = mapped_column(String(255))
    software_identity: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleanup_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cleanup_error: Mapped[str | None] = mapped_column(String(100))
class Maintenance(Base):
    __tablename__ = 'maintenance_state'
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    last_full_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_temporary_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Upload(Base):
    __tablename__ = 'uploads'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(BigInteger)
    received: Mapped[int] = mapped_column(BigInteger, default=0)
    consent: Mapped[bool] = mapped_column(Boolean, default=False)
    software_identity: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(20), default='OPEN')
    analysis_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class UploadChunk(Base):
    __tablename__ = 'upload_chunks'
    upload_id: Mapped[str] = mapped_column(ForeignKey('uploads.id'), primary_key=True)
    offset: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
class IntelligenceCache(Base):
    __tablename__ = 'intelligence_cache'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    data: Mapped[dict] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
class SSLCheck(Base):
    """Durable certificate checks with seven-day retention."""
    __tablename__ = 'ssl_checks'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(20), default='QUEUED', index=True)
    domains: Mapped[list] = mapped_column(JSON)
    results: Mapped[list] = mapped_column(JSON, default=list)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(String(1000))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Engine(Base):
    __tablename__ = 'analysis_engine_results'
    __table_args__ = (UniqueConstraint('analysis_id','name'),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    analysis_id: Mapped[str] = mapped_column(ForeignKey('analysis_jobs.id'), index=True)
    name: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(20), default='QUEUED')
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    reason: Mapped[str | None] = mapped_column(String(1000))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
class Audit(Base):
    __tablename__ = 'audit_logs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'))
    action: Mapped[str] = mapped_column(String(100), index=True)
    actor_name: Mapped[str | None] = mapped_column(String(128))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
class Ownership(Base):
    __tablename__ = 'ownership'
    __table_args__ = (UniqueConstraint('kind','name',name='uq_ownership_name'),
        CheckConstraint("kind IN ('machines','domains')",name='ck_ownership_kind'),
        CheckConstraint("status IN ('Unknown','Unverified','Confirmed')",name='ck_ownership_status'),
        Index('ix_ownership_kind_status','kind','status'))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(253), index=True)
    owner_name: Mapped[str] = mapped_column(String(200), default='')
    emails: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default='Unknown')
    evidence: Mapped[str] = mapped_column(String(4000), default='')
    notes: Mapped[str] = mapped_column(String(4000), default='')
    created_by: Mapped[str] = mapped_column(ForeignKey('users.id'))
    updated_by: Mapped[str] = mapped_column(ForeignKey('users.id'))
    creator_name: Mapped[str] = mapped_column(String(128))
    updater_name: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1)
class OwnershipHistory(Base):
    __tablename__ = 'ownership_history'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    ownership_id: Mapped[str] = mapped_column(ForeignKey('ownership.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    actor_name: Mapped[str] = mapped_column(String(128))
    contributor_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'))
    contributor_name: Mapped[str | None] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(40))
    before: Mapped[dict] = mapped_column(JSON, default=dict)
    after: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
class OwnershipRequest(Base):
    __tablename__ = 'ownership_requests'
    __table_args__ = (CheckConstraint("kind IN ('machines','domains')",name='ck_request_kind'),
        CheckConstraint("status IN ('Open','In Progress','Pending Verification','Resolved')",name='ck_request_status'),
        CheckConstraint("priority IN ('Low','Normal','High','Urgent')",name='ck_request_priority'),
        Index('ix_request_kind_status','kind','status'))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(253), index=True)
    active_key: Mapped[str | None] = mapped_column(String(280), unique=True)
    purpose: Mapped[str] = mapped_column(String(1000))
    priority: Mapped[str] = mapped_column(String(20), default='Normal')
    status: Mapped[str] = mapped_column(String(30), default='Open')
    deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    notes: Mapped[str] = mapped_column(String(4000), default='')
    requester_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    requester_name: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1)
class Contribution(Base):
    __tablename__ = 'ownership_contributions'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    request_id: Mapped[str] = mapped_column(ForeignKey('ownership_requests.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    actor_name: Mapped[str] = mapped_column(String(128))
    owner_name: Mapped[str] = mapped_column(String(200), default='')
    emails: Mapped[list] = mapped_column(JSON, default=list)
    evidence: Mapped[str] = mapped_column(String(4000), default='')
    comment: Mapped[str] = mapped_column(String(4000), default='')
    registry_version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20), default='Pending')
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
class Subscription(Base):
    __tablename__ = 'request_subscriptions'
    request_id: Mapped[str] = mapped_column(ForeignKey('ownership_requests.id'), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), primary_key=True)
class Notification(Base):
    __tablename__ = 'notifications'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    request_id: Mapped[str] = mapped_column(ForeignKey('ownership_requests.id'))
    message: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
# Source-preserving normalized records. JSON payload schemas are versioned by pipeline policy.
record_models = {}
for table in ['static_results','sandbox_results','network_events','yara_matches','ai_indicators','behavior_events','iocs','verdicts','analyst_reviews']:
    record_models[table] = type(''.join(x.title() for x in table.split('_')), (Base,), {
        '__tablename__': table,
        'id': mapped_column(String(36), primary_key=True, default=uid),
        'analysis_id': mapped_column(ForeignKey('analysis_jobs.id'), index=True),
        'data': mapped_column(JSON, nullable=False),
        'created_at': mapped_column(DateTime(timezone=True), default=now),
    })
engine = create_engine(settings.database_url, pool_pre_ping=True)
Session = sessionmaker(engine, expire_on_commit=False)
ENGINES = ['validation','hashing','static','yara','vulnerabilities','virustotal','hybrid-analysis','sandbox','behavior','network','dns','ai','correlation','verdict','report']
TERMINAL = {'COMPLETED','FAILED','TIMEOUT','UNAVAILABLE','SKIPPED'}


class GlobalCVE(Base):
    """Compact projection. Keep evidence and daily scores off the list query's hot path."""
    __tablename__ = 'global_cves'
    __table_args__ = (Index('ix_cve_publication', 'rejected', 'published', 'id'),
                      Index('ix_cve_received', 'first_seen', 'id'))
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rejected: Mapped[bool] = mapped_column(Boolean, default=False)
    title: Mapped[str] = mapped_column(Text, default='')
    product: Mapped[str] = mapped_column(Text, default='')
    search: Mapped[str] = mapped_column(Text, default='')
    cvss: Mapped[float | None] = mapped_column(Float)
    version: Mapped[str | None] = mapped_column(String(10))
    scorer: Mapped[str | None] = mapped_column(Text)
    cisa: Mapped[bool] = mapped_column(Boolean, default=False)
    vulncheck: Mapped[bool] = mapped_column(Boolean, default=False)
    lookup_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class CVERecord(Base):
    __tablename__ = 'cve_records'
    source: Mapped[str] = mapped_column(String(24), primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey('global_cves.id', ondelete='CASCADE'), primary_key=True, index=True)
    raw: Mapped[dict] = mapped_column(JSON)
    captured: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    blob: Mapped[str | None] = mapped_column(String(64))
    generation: Mapped[int] = mapped_column(Integer, default=0)
    transport: Mapped[str | None] = mapped_column(String(32))


class EPSS(Base):
    # Scores can arrive ahead of the corresponding CVE List record.
    __tablename__ = 'cve_epss'
    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    probability: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    score_date: Mapped[date] = mapped_column(Date)
    raw: Mapped[dict] = mapped_column(JSON)


class CVESync(Base):
    __tablename__ = 'cve_sync'
    source: Mapped[str] = mapped_column(String(24), primary_key=True)
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    progress: Mapped[str] = mapped_column(Text, default='')
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    failed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failures: Mapped[int] = mapped_column(Integer, default=0)


class CVEPolicy(Base):
    __tablename__ = 'cve_policy'
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    thresholds: Mapped[dict] = mapped_column(JSON)


# The collector only owns GlobalCVE and its sources. Internal work survives every refresh.
class CVEWork(Base):
    __tablename__ = 'cve_work'
    cve_id: Mapped[str] = mapped_column(ForeignKey('global_cves.id'), primary_key=True)
    owner_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'), index=True)
    owner_version: Mapped[int] = mapped_column(default=0)
    version: Mapped[int] = mapped_column(default=0)
    checks: Mapped[dict] = mapped_column(JSON, default=dict)
    workflow: Mapped[str] = mapped_column(String(32), default='Advisory not sent')
    exposure: Mapped[str] = mapped_column(String(16), server_default='Not assessed')
    advisory_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    remediated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class CVEAsset(Base):
    __tablename__ = 'cve_assets'
    cve_id: Mapped[str] = mapped_column(ForeignKey('cve_work.cve_id', ondelete='CASCADE'), primary_key=True)
    asset_key: Mapped[str] = mapped_column(String(512), primary_key=True, index=True)
    identifier: Mapped[str] = mapped_column(String(253))


class CVEChange(Base):
    __tablename__ = 'cve_changes'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    cve_id: Mapped[str] = mapped_column(ForeignKey('global_cves.id'), index=True)
    actor_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    changes: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AssignmentBatch(Base):
    __tablename__ = 'cve_batches'
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    actor_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    analysts: Mapped[list] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    committed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    changed: Mapped[int] = mapped_column(default=0)


class AssignmentItem(Base):
    """A frozen proposal becomes the assignment history on batch commit."""
    __tablename__ = 'cve_assignments'
    batch_id: Mapped[str] = mapped_column(ForeignKey('cve_batches.id', ondelete='CASCADE'), primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey('global_cves.id'), primary_key=True, index=True)
    priority: Mapped[str] = mapped_column(String(8))
    previous_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'))
    owner_id: Mapped[str | None] = mapped_column(ForeignKey('users.id'))
    owner_version: Mapped[int] = mapped_column()


class RunbookBlock(Base):
    __tablename__ = 'runbook_blocks'
    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=uid)
    position: Mapped[int] = mapped_column()
    content: Mapped[dict] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(default=1)


class RunbookAccess(Base):
    __tablename__ = 'runbook_access'
    block_id: Mapped[str] = mapped_column(ForeignKey('runbook_blocks.id'), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
