"""Preserve completed upload metadata independently from binary retention."""
from alembic import op
import sqlalchemy as sa

revision = '0014'
down_revision = '0013'
branch_labels = depends_on = None


def upgrade():
    stamp = sa.DateTime(timezone=True)
    op.add_column('samples', sa.Column('uploaded_at', stamp))
    op.add_column('samples', sa.Column('binary_expired_at', stamp))
    op.add_column('uploads', sa.Column('completed_at', stamp))
    # Prior to 0002, Sample.created_at records the original upload. Since
    # 0002 only uploads pass submitted_filename to new_job. Reanalyses do not.
    # Staging updated_at and filesystem mtimes are not upload timestamps.
    op.execute("""
        UPDATE samples AS s SET uploaded_at = COALESCE(
            (SELECT MAX(j.created_at) FROM analysis_jobs j
             WHERE j.sample_id = s.id AND j.submitted_filename IS NOT NULL), s.created_at)
        WHERE EXISTS (SELECT 1 FROM analysis_jobs j WHERE j.sample_id = s.id)
    """)
    op.execute("""
        UPDATE uploads AS u SET completed_at = (
            SELECT j.created_at FROM analysis_jobs j WHERE j.id = u.analysis_id)
        WHERE u.state = 'COMPLETED'
    """)
    op.create_index('ix_samples_uploaded_at', 'samples', ['uploaded_at'])


def downgrade():
    op.drop_index('ix_samples_uploaded_at', table_name='samples')
    op.drop_column('uploads', 'completed_at')
    op.drop_column('samples', 'binary_expired_at')
    op.drop_column('samples', 'uploaded_at')
