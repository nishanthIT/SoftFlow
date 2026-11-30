"""Ownership registry, immutable history and team discovery workflows."""
from alembic import op
revision='0010'
down_revision='0009'
branch_labels=None
depends_on=None

def upgrade():
    op.execute("\nCREATE TABLE ownership (\n\tid VARCHAR(36) NOT NULL, \n\tkind VARCHAR(20) NOT NULL, \n\tname VARCHAR(253) NOT NULL, \n\towner_name VARCHAR(200) NOT NULL, \n\temails JSON NOT NULL, \n\tstatus VARCHAR(20) NOT NULL, \n\tevidence VARCHAR(4000) NOT NULL, \n\tnotes VARCHAR(4000) NOT NULL, \n\tcreated_by VARCHAR(36) NOT NULL, \n\tupdated_by VARCHAR(36) NOT NULL, \n\tcreator_name VARCHAR(128) NOT NULL, \n\tupdater_name VARCHAR(128) NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tlast_verified_at TIMESTAMP WITH TIME ZONE, \n\tdeleted_at TIMESTAMP WITH TIME ZONE, \n\tversion INTEGER NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT uq_ownership_name UNIQUE (kind, name), \n\tCONSTRAINT ck_ownership_kind CHECK (kind IN ('machines','domains')), \n\tCONSTRAINT ck_ownership_status CHECK (status IN ('Unknown','Unverified','Confirmed')), \n\tFOREIGN KEY(created_by) REFERENCES users (id), \n\tFOREIGN KEY(updated_by) REFERENCES users (id)\n)\n\n")
    op.execute('CREATE INDEX ix_ownership_kind_status ON ownership (kind, status)')
    op.execute('CREATE INDEX ix_ownership_name ON ownership (name)')
    op.execute('CREATE INDEX ix_ownership_updated_at ON ownership (updated_at)')
    op.execute('\nCREATE TABLE ownership_history (\n\tid VARCHAR(36) NOT NULL, \n\townership_id VARCHAR(36) NOT NULL, \n\tuser_id VARCHAR(36) NOT NULL, \n\tactor_name VARCHAR(128) NOT NULL, \n\tcontributor_id VARCHAR(36), \n\tcontributor_name VARCHAR(128), \n\taction VARCHAR(40) NOT NULL, \n\tbefore JSON NOT NULL, \n\tafter JSON NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(ownership_id) REFERENCES ownership (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id), \n\tFOREIGN KEY(contributor_id) REFERENCES users (id)\n)\n\n')
    op.execute('CREATE INDEX ix_ownership_history_created_at ON ownership_history (created_at)')
    op.execute('CREATE INDEX ix_ownership_history_ownership_id ON ownership_history (ownership_id)')
    op.execute("\nCREATE TABLE ownership_requests (\n\tid VARCHAR(36) NOT NULL, \n\tkind VARCHAR(20) NOT NULL, \n\tname VARCHAR(253) NOT NULL, \n\tactive_key VARCHAR(280), \n\tpurpose VARCHAR(1000) NOT NULL, \n\tpriority VARCHAR(20) NOT NULL, \n\tstatus VARCHAR(30) NOT NULL, \n\tdeadline TIMESTAMP WITH TIME ZONE, \n\tnotes VARCHAR(4000) NOT NULL, \n\trequester_id VARCHAR(36) NOT NULL, \n\trequester_name VARCHAR(128) NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tupdated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tresolved_at TIMESTAMP WITH TIME ZONE, \n\tversion INTEGER NOT NULL, \n\tPRIMARY KEY (id), \n\tCONSTRAINT ck_request_kind CHECK (kind IN ('machines','domains')), \n\tCONSTRAINT ck_request_status CHECK (status IN ('Open','In Progress','Pending Verification','Resolved')), \n\tCONSTRAINT ck_request_priority CHECK (priority IN ('Low','Normal','High','Urgent')), \n\tUNIQUE (active_key), \n\tFOREIGN KEY(requester_id) REFERENCES users (id)\n)\n\n")
    op.execute('CREATE INDEX ix_ownership_requests_created_at ON ownership_requests (created_at)')
    op.execute('CREATE INDEX ix_ownership_requests_deadline ON ownership_requests (deadline)')
    op.execute('CREATE INDEX ix_ownership_requests_name ON ownership_requests (name)')
    op.execute('CREATE INDEX ix_ownership_requests_requester_id ON ownership_requests (requester_id)')
    op.execute('CREATE INDEX ix_request_kind_status ON ownership_requests (kind, status)')
    op.execute('\nCREATE TABLE ownership_contributions (\n\tid VARCHAR(36) NOT NULL, \n\trequest_id VARCHAR(36) NOT NULL, \n\tuser_id VARCHAR(36) NOT NULL, \n\tactor_name VARCHAR(128) NOT NULL, \n\towner_name VARCHAR(200) NOT NULL, \n\temails JSON NOT NULL, \n\tevidence VARCHAR(4000) NOT NULL, \n\tcomment VARCHAR(4000) NOT NULL, \n\tregistry_version INTEGER NOT NULL, \n\tstatus VARCHAR(20) NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(request_id) REFERENCES ownership_requests (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id)\n)\n\n')
    op.execute('CREATE INDEX ix_ownership_contributions_request_id ON ownership_contributions (request_id)')
    op.execute('\nCREATE TABLE request_subscriptions (\n\trequest_id VARCHAR(36) NOT NULL, \n\tuser_id VARCHAR(36) NOT NULL, \n\tPRIMARY KEY (request_id, user_id), \n\tFOREIGN KEY(request_id) REFERENCES ownership_requests (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id)\n)\n\n')
    op.execute('\nCREATE TABLE notifications (\n\tid VARCHAR(36) NOT NULL, \n\tuser_id VARCHAR(36) NOT NULL, \n\trequest_id VARCHAR(36) NOT NULL, \n\tmessage VARCHAR(500) NOT NULL, \n\tcreated_at TIMESTAMP WITH TIME ZONE NOT NULL, \n\tread_at TIMESTAMP WITH TIME ZONE, \n\tPRIMARY KEY (id), \n\tFOREIGN KEY(user_id) REFERENCES users (id), \n\tFOREIGN KEY(request_id) REFERENCES ownership_requests (id)\n)\n\n')
    op.execute('CREATE INDEX ix_notifications_created_at ON notifications (created_at)')
    op.execute('CREATE INDEX ix_notifications_user_id ON notifications (user_id)')

def downgrade():
    raise RuntimeError('Forward-only history migration; restore a verified backup for rollback.')
