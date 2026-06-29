CREATE TABLE admin_impersonation_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    admin_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    target_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_admin_impersonation_logs_admin ON admin_impersonation_logs (admin_user_id);
CREATE INDEX idx_admin_impersonation_logs_target ON admin_impersonation_logs (target_user_id);
