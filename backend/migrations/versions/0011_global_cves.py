"""Public CVE feed, source evidence, score snapshots and durable checkpoints."""
from alembic import op
import sqlalchemy as sa

revision = '0011'
down_revision = '0010'
branch_labels = depends_on = None


def upgrade():
    column, timestamp = sa.Column, sa.DateTime(timezone=True)
    op.create_table('global_cves',
        column('id', sa.String(64), primary_key=True),
        column('first_seen', timestamp, nullable=False),
        column('published', timestamp), column('modified', timestamp),
        column('rejected', sa.Boolean, nullable=False),
        column('title', sa.Text, nullable=False), column('product', sa.Text, nullable=False),
        column('search', sa.Text, nullable=False),
        column('cvss', sa.Float), column('version', sa.String(10)), column('scorer', sa.Text),
        column('cisa', sa.Boolean, nullable=False), column('vulncheck', sa.Boolean, nullable=False),
        column('lookup_after', timestamp, index=True))
    op.create_index('ix_cve_publication', 'global_cves', ['rejected', 'published', 'id'])
    op.create_table('cve_records',
        column('source', sa.String(24), primary_key=True),
        column('cve_id', sa.String(64), sa.ForeignKey('global_cves.id', ondelete='CASCADE'), primary_key=True, index=True),
        column('raw', sa.JSON, nullable=False), column('captured', timestamp, nullable=False),
        column('modified', timestamp), column('blob', sa.String(64)),
        column('generation', sa.Integer, nullable=False), column('transport', sa.String(32)))
    op.create_table('cve_epss',
        column('cve_id', sa.String(64), primary_key=True),
        column('probability', sa.Float, nullable=False), column('percentile', sa.Float, nullable=False),
        column('score_date', sa.Date, nullable=False), column('raw', sa.JSON, nullable=False))
    op.create_table('cve_sync',
        column('source', sa.String(24), primary_key=True), column('checkpoint', sa.JSON, nullable=False),
        column('progress', sa.Text, nullable=False), column('last_success', timestamp),
        column('last_error', sa.Text), column('failed_at', timestamp), column('next_run', timestamp),
        column('failures', sa.Integer, nullable=False))
    op.create_table('cve_policy', column('id', sa.Integer, primary_key=True),
                    column('thresholds', sa.JSON, nullable=False))


def downgrade():
    for table in ('cve_policy', 'cve_sync', 'cve_epss', 'cve_records', 'global_cves'):
        op.drop_table(table)
