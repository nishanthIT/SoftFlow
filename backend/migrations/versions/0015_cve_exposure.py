"""Internet-facing assessments and the workspace receipt timeline."""
from alembic import op
import sqlalchemy as sa

revision = '0015'
down_revision = '0014'
branch_labels = depends_on = None


def upgrade():
    op.add_column('cve_work', sa.Column('exposure', sa.String(16), nullable=False, server_default='Not assessed'))
    op.create_table('cve_assets',
        sa.Column('cve_id', sa.String(64), sa.ForeignKey('cve_work.cve_id', ondelete='CASCADE'), primary_key=True),
        sa.Column('asset_key', sa.String(512), primary_key=True, index=True),
        sa.Column('identifier', sa.String(253), nullable=False))
    op.create_index('ix_cve_received', 'global_cves', ['first_seen', 'id'])


def downgrade():
    op.drop_index('ix_cve_received', table_name='global_cves')
    op.drop_table('cve_assets')
    op.drop_column('cve_work', 'exposure')
