-- =========================================================================
-- BẢNG 3: DỊCH VỤ CẦN BẢO VỆ (services)
-- =========================================================================
CREATE TABLE services (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    description TEXT,
    backend_cidr CIDR NOT NULL, -- Kiểu dữ liệu CIDR chuẩn của PostgreSQL
    protocol VARCHAR(10) NOT NULL CHECK (protocol IN ('TCP', 'UDP', 'ANY')),
    allowed_ports INT[] NOT NULL, -- Danh sách mảng các cổng được phép
    output_interface VARCHAR(50) NOT NULL,
    resolved_src_mac VARCHAR(17) NULL,
    resolved_dst_mac VARCHAR(17) NULL,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    criticality VARCHAR(20) NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    protection_mode VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (protection_mode IN ('active', 'passive')),
    priority INT NOT NULL DEFAULT 100,
    tags VARCHAR(50)[] NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 4: DANH SÁCH TIN CẬY (whitelist)
-- =========================================================================
CREATE TABLE whitelist (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cidr CIDR NOT NULL,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 5: DANH SÁCH CHẶN (blacklist)
-- =========================================================================
CREATE TABLE blacklist (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cidr CIDR NOT NULL,
    source_type INT NOT NULL CHECK (source_type IN (1, 2)), -- 1 = Manual, 2 = Threat Feed
    expiry_time TIMESTAMP WITH TIME ZONE NULL, -- NULL = Chặn vĩnh viễn
    owner_user_id UUID NULL REFERENCES app_users(id) ON DELETE CASCADE, -- NULL đối với Global feed chặn chung
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 6: QUY TẮC PHÂN TÍCH GÓI TIN TÙY BIẾN (rules)
-- =========================================================================
CREATE TABLE rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    priority INT NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    protocol INT NOT NULL, -- Số hiệu giao thức (e.g. 6 = TCP, 17 = UDP)
    src_cidr CIDR NULL,
    dst_cidr CIDR NULL,
    src_port_min INT NOT NULL DEFAULT 0,
    src_port_max INT NOT NULL DEFAULT 65535,
    dst_port_min INT NOT NULL DEFAULT 0,
    dst_port_max INT NOT NULL DEFAULT 65535,
    tcp_flags_mask INT NOT NULL DEFAULT 0,
    tcp_flags_match INT NOT NULL DEFAULT 0,
    rate_limit_pps INT NOT NULL DEFAULT 0,
    rate_limit_bps BIGINT NOT NULL DEFAULT 0,
    action INT NOT NULL CHECK (action IN (0, 1, 2)), -- 0 = Drop, 1 = Accept, 2 = Redirect
    redirect_ifindex INT NULL,
    dest_mac VARCHAR(17) NULL,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 7: CHẶN CỔNG NGUỒN UDP (udp_source_port_blocks)
-- =========================================================================
CREATE TABLE udp_source_port_blocks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    port INT NOT NULL CHECK (port BETWEEN 1 AND 65535),
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 8: CẤU HÌNH SNAPSHOT (policy_snapshots)
-- =========================================================================
CREATE TABLE policy_snapshots (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    version INT NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    snapshot_data JSONB NOT NULL,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    audit_reason TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- GiST indexes cho các cột CIDR để so khớp mạng nhanh
CREATE INDEX idx_services_backend_cidr ON services USING gist (backend_cidr inet_ops);
CREATE INDEX idx_whitelist_cidr ON whitelist USING gist (cidr inet_ops);
CREATE INDEX idx_blacklist_cidr ON blacklist USING gist (cidr inet_ops);
CREATE INDEX idx_rules_src_cidr ON rules USING gist (src_cidr inet_ops);
CREATE INDEX idx_rules_dst_cidr ON rules USING gist (dst_cidr inet_ops);

-- B-Tree indexes cho owner_user_id trên mỗi bảng để tối ưu hóa lọc theo tenant/owner
CREATE INDEX idx_services_owner ON services (owner_user_id);
CREATE INDEX idx_whitelist_owner ON whitelist (owner_user_id);
CREATE INDEX idx_blacklist_owner ON blacklist (owner_user_id);
CREATE INDEX idx_rules_owner ON rules (owner_user_id);
CREATE INDEX idx_udp_source_port_blocks_owner ON udp_source_port_blocks (owner_user_id);
CREATE INDEX idx_policy_snapshots_owner ON policy_snapshots (owner_user_id);
