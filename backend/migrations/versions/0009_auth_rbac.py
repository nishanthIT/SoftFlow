"""Admin-provisioned accounts and revocable sessions; preserve legacy actors."""
from alembic import op
import sqlalchemy as sa
revision='0009'
down_revision='0008'
branch_labels=None
depends_on=None

def upgrade():
    op.create_table('roles', sa.Column('id',sa.String(36),primary_key=True),
        sa.Column('name',sa.String(80),nullable=False,unique=True), sa.Column('permissions',sa.JSON(),nullable=False),
        sa.Column('version',sa.Integer(),nullable=False,server_default='1'), sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
    op.create_table('permission_modules',sa.Column('key',sa.String(50),primary_key=True),sa.Column('label',sa.String(100),nullable=False),sa.Column('actions',sa.JSON(),nullable=False))
    with op.batch_alter_table('users') as b:
        b.add_column(sa.Column('password_hash',sa.String(256)))
        b.add_column(sa.Column('active',sa.Boolean(),nullable=False,server_default=sa.false()))
        b.add_column(sa.Column('is_superadmin',sa.Boolean(),nullable=False,server_default=sa.false()))
        b.add_column(sa.Column('must_change_password',sa.Boolean(),nullable=False,server_default=sa.true()))
        b.add_column(sa.Column('role_id',sa.String(36)))
        b.add_column(sa.Column('permission_overrides',sa.JSON(),nullable=False,server_default='{}'))
        b.add_column(sa.Column('created_at',sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
        b.add_column(sa.Column('updated_at',sa.DateTime(timezone=True),nullable=False,server_default=sa.func.now()))
        b.add_column(sa.Column('deleted_at',sa.DateTime(timezone=True)))
        b.create_foreign_key('fk_users_role','roles',['role_id'],['id'])
        b.create_index('ix_users_role_id',['role_id'])
    op.create_table('auth_sessions',sa.Column('token_hash',sa.String(64),primary_key=True),sa.Column('user_id',sa.String(36),sa.ForeignKey('users.id'),nullable=False),
        sa.Column('csrf_hash',sa.String(64),nullable=False),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False),
        sa.Column('last_seen_at',sa.DateTime(timezone=True),nullable=False),sa.Column('expires_at',sa.DateTime(timezone=True),nullable=False))
    op.create_index('ix_auth_sessions_user_id','auth_sessions',['user_id'])
    op.create_index('ix_auth_sessions_expires_at','auth_sessions',['expires_at'])
    op.create_table('login_limits',sa.Column('key',sa.String(64),primary_key=True),sa.Column('attempts',sa.Integer(),nullable=False),sa.Column('window_at',sa.DateTime(timezone=True),nullable=False))
    for table in ('uploads','ssl_checks'):
        with op.batch_alter_table(table) as b:
            b.add_column(sa.Column('user_id',sa.String(36)))
            b.create_foreign_key('fk_'+table+'_user','users',['user_id'],['id'])
            b.create_index('ix_'+table+'_user_id',['user_id'])
    op.add_column('audit_logs',sa.Column('actor_name',sa.String(128)))
    op.execute(sa.text('UPDATE audit_logs SET actor_name = (SELECT username FROM users WHERE users.id = audit_logs.user_id)'))
    op.create_index('ix_audit_logs_action','audit_logs',['action'])

def downgrade():
    raise RuntimeError('Authentication migration is forward-only to preserve accounts and audit attribution; restore a verified backup for rollback.')
