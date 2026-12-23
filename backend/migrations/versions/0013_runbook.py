"""Stable onboarding block IDs and personal confirmations."""
import sqlalchemy as sa
from alembic import op

revision = '0013'
down_revision = '0012'
branch_labels = depends_on = None


def upgrade():
    op.create_table('runbook_blocks',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('position', sa.Integer, nullable=False),
        sa.Column('content', sa.JSON, nullable=False),
        sa.Column('version', sa.Integer, nullable=False))
    op.create_table('runbook_access',
        sa.Column('block_id', sa.String(64), sa.ForeignKey('runbook_blocks.id'), primary_key=True),
        sa.Column('user_id', sa.String(36), sa.ForeignKey('users.id'), primary_key=True),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False))


def downgrade():
    op.drop_table('runbook_access')
    op.drop_table('runbook_blocks')
