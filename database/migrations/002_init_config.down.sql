DROP INDEX IF EXISTS idx_policy_snapshots_owner;
DROP INDEX IF EXISTS idx_udp_source_port_blocks_owner;
DROP INDEX IF EXISTS idx_rules_owner;
DROP INDEX IF EXISTS idx_blacklist_owner;
DROP INDEX IF EXISTS idx_whitelist_owner;
DROP INDEX IF EXISTS idx_services_owner;

DROP INDEX IF EXISTS idx_rules_dst_cidr;
DROP INDEX IF EXISTS idx_rules_src_cidr;
DROP INDEX IF EXISTS idx_blacklist_cidr;
DROP INDEX IF EXISTS idx_whitelist_cidr;
DROP INDEX IF EXISTS idx_services_backend_cidr;

DROP TABLE IF EXISTS policy_snapshots;
DROP TABLE IF EXISTS udp_source_port_blocks;
DROP TABLE IF EXISTS rules;
DROP TABLE IF EXISTS blacklist;
DROP TABLE IF EXISTS whitelist;
DROP TABLE IF EXISTS services;
