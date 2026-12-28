"""Separate CVE read access from Security Scan without changing effective readers."""
from alembic import op
import sqlalchemy as sa

revision = '0016'
down_revision = '0015'
branch_labels = depends_on = None

roles = sa.table('roles', sa.column('id'), sa.column('permissions', sa.JSON), sa.column('version'))
users = sa.table('users', sa.column('id'), sa.column('permission_overrides', sa.JSON))


def upgrade():
    db = op.get_bind()
    for key, grants in db.execute(sa.select(roles.c.id, roles.c.permissions)).all():
        if 'scan.view' in grants and 'cves.view' not in grants:
            db.execute(roles.update().where(roles.c.id == key).values(
                permissions=sorted([*grants, 'cves.view']), version=roles.c.version + 1))
    for key, overrides in db.execute(sa.select(users)).all():
        if 'scan.view' in overrides and 'cves.view' not in overrides:
            db.execute(users.update().where(users.c.id == key).values(
                permission_overrides={**overrides, 'cves.view': overrides['scan.view']}))


def downgrade():
    raise RuntimeError('Restore a backup to roll back independent CVE permissions without losing access decisions.')
