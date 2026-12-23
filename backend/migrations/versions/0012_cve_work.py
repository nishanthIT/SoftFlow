"""Internal triage records and transactional assignment previews."""
from alembic import op
import sqlalchemy as sa

revision = '0012'
down_revision = '0011'
branch_labels = depends_on = None


def upgrade():
    col, stamp = sa.Column, sa.DateTime(timezone=True)

    def user(name, nullable=False):
        return col(name, sa.String(36), sa.ForeignKey('users.id'), nullable=nullable)

    def cve(**kwargs):
        return col('cve_id', sa.String(64), sa.ForeignKey('global_cves.id'), nullable=False, **kwargs)

    op.create_table('cve_work', cve(primary_key=True), user('owner_id', True),
        col('owner_version', sa.Integer, nullable=False), col('version', sa.Integer, nullable=False),
        col('checks', sa.JSON, nullable=False), col('workflow', sa.String(32), nullable=False),
        col('advisory_sent_at', stamp), col('remediated_at', stamp, index=True))
    op.create_index('ix_cve_work_owner_id', 'cve_work', ['owner_id'])
    op.create_table('cve_changes', col('id', sa.String(36), primary_key=True), cve(index=True),
        user('actor_id'), col('changes', sa.JSON, nullable=False), col('created_at', stamp, nullable=False))
    op.create_table('cve_batches', col('id', sa.String(36), primary_key=True), user('actor_id'),
        col('analysts', sa.JSON, nullable=False), col('created_at', stamp, nullable=False, index=True),
        col('committed_at', stamp), col('changed', sa.Integer, nullable=False))
    op.create_table('cve_assignments',
        col('batch_id', sa.String(36), sa.ForeignKey('cve_batches.id', ondelete='CASCADE'), primary_key=True),
        cve(primary_key=True, index=True), col('priority', sa.String(8), nullable=False),
        user('previous_id', True), user('owner_id', True), col('owner_version', sa.Integer, nullable=False))


def downgrade():
    for table in ('cve_assignments', 'cve_batches', 'cve_changes', 'cve_work'):
        op.drop_table(table)
