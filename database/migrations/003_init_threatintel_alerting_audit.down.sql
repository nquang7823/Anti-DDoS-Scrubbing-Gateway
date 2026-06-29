-- Disable RLS
ALTER TABLE telegram_configs DISABLE ROW LEVEL SECURITY;
ALTER TABLE rules DISABLE ROW LEVEL SECURITY;
ALTER TABLE whitelist DISABLE ROW LEVEL SECURITY;
ALTER TABLE services DISABLE ROW LEVEL SECURITY;

-- Drop Policies
DROP POLICY IF EXISTS telegram_configs_tenant_isolation ON telegram_configs;
DROP POLICY IF EXISTS rules_tenant_isolation ON rules;
DROP POLICY IF EXISTS whitelist_tenant_isolation ON whitelist;
DROP POLICY IF EXISTS services_tenant_isolation ON services;

-- Drop check_tenant_ip_ownership Triggers
DROP TRIGGER IF EXISTS trg_check_ip_rules ON rules;
DROP TRIGGER IF EXISTS trg_check_ip_blacklist ON blacklist;
DROP TRIGGER IF EXISTS trg_check_ip_whitelist ON whitelist;
DROP TRIGGER IF EXISTS trg_check_ip_services ON services;
DROP FUNCTION IF EXISTS check_tenant_ip_ownership();

-- Drop audit Triggers
DROP TRIGGER IF EXISTS trg_audit_app_users ON app_users;
DROP TRIGGER IF EXISTS trg_audit_telegram_configs ON telegram_configs;
DROP TRIGGER IF EXISTS trg_audit_blacklist ON blacklist;
DROP TRIGGER IF EXISTS trg_audit_whitelist ON whitelist;
DROP TRIGGER IF EXISTS trg_audit_rules ON rules;
DROP FUNCTION IF EXISTS log_generic_change();

DROP TRIGGER IF EXISTS trg_audit_services ON services;
DROP FUNCTION IF EXISTS log_services_change();

-- Drop Indexes
DROP INDEX IF EXISTS idx_alerts_dedupe;
DROP INDEX IF EXISTS idx_reputation_entries_cidr;

-- Drop Tables
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS telegram_configs;
DROP TABLE IF EXISTS feed_conflicts;
DROP TABLE IF EXISTS reputation_entries;
DROP TABLE IF EXISTS feed_runs;
DROP TABLE IF EXISTS feed_sources;
