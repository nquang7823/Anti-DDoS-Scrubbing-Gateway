-- =========================================================================
-- BẢNG 9: NGUỒN DANH TIẾNG IP NGOÀI (feed_sources)
-- =========================================================================
CREATE TABLE feed_sources (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(100) NOT NULL,
    url TEXT NOT NULL,
    schedule VARCHAR(50) NOT NULL, -- Cron string (e.g. "0 */2 * * *")
    weight NUMERIC(4,2) NOT NULL DEFAULT 1.0,
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 10: NHẬT KÝ ĐỒNG BỘ FEED (feed_runs)
-- =========================================================================
CREATE TABLE feed_runs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_source_id UUID NOT NULL REFERENCES feed_sources(id) ON DELETE CASCADE,
    processed_count INT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL CHECK (status IN ('success', 'failed')),
    error_message TEXT NULL,
    duration_ms INT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 11: DANH SÁCH ĐỊA CHỈ IP TỪ FEEDS (reputation_entries)
-- =========================================================================
CREATE TABLE reputation_entries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    feed_source_id UUID NOT NULL REFERENCES feed_sources(id) ON DELETE CASCADE,
    cidr CIDR NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 12: ĐÁNH GIÁ XUNG ĐỘT DANH TIẾNG (feed_conflicts)
-- =========================================================================
CREATE TABLE feed_conflicts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    reputation_entry_id UUID NOT NULL REFERENCES reputation_entries(id) ON DELETE CASCADE,
    whitelist_id UUID NOT NULL REFERENCES whitelist(id) ON DELETE CASCADE,
    status VARCHAR(20) NOT NULL DEFAULT 'unresolved' CHECK (status IN ('unresolved', 'bypassed', 'blocked')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 13: KHAI BÁO CẢNH BÁO TELEGRAM (telegram_configs)
-- =========================================================================
CREATE TABLE telegram_configs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    bot_token VARCHAR(512) NOT NULL, -- Chứa token đã được mã hóa đối xứng AES-256-GCM tầng ứng dụng (Base64/Hex)
    chat_id VARCHAR(50) NOT NULL,
    parse_mode VARCHAR(20) NOT NULL DEFAULT 'HTML' CHECK (parse_mode IN ('HTML', 'Markdown', 'MarkdownV2')),
    enabled BOOLEAN DEFAULT TRUE,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 14: NHẬT KÝ SỰ CỐ AN TOÀN THÔNG TIN (alerts)
-- =========================================================================
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    type VARCHAR(50) NOT NULL,
    dedupe_key VARCHAR(255) NOT NULL,
    affected_service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    owner_user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    dispatch_count INT DEFAULT 0,
    metadata JSONB NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 15: GHI VẾT THAY ĐỔI CẤU HÌNH (audit_logs)
-- =========================================================================
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    actor_user_id UUID REFERENCES app_users(id) ON DELETE SET NULL,
    action VARCHAR(50) NOT NULL,
    target_type VARCHAR(50) NOT NULL,
    target_id UUID NOT NULL,
    old_values JSONB NULL,
    new_values JSONB NULL,
    reason TEXT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Tạo GiST index cho reputation_entries.cidr
CREATE INDEX idx_reputation_entries_cidr ON reputation_entries USING gist (cidr inet_ops);

-- Tạo B-Tree index cho alerts.dedupe_key
CREATE INDEX idx_alerts_dedupe ON alerts (dedupe_key);


-- =========================================================================
-- 5.2. Trigger Tự Động Ghi Vết Thay Đổi (Audit Trail Trigger)
-- =========================================================================

CREATE OR REPLACE FUNCTION log_services_change()
RETURNS TRIGGER AS $$
DECLARE
    v_actor UUID;
    v_reason TEXT;
BEGIN
    BEGIN
        v_actor := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    EXCEPTION WHEN OTHERS THEN
        v_actor := NULL;
    END;

    BEGIN
        v_reason := NULLIF(current_setting('app.current_reason', true), '');
    EXCEPTION WHEN OTHERS THEN
        v_reason := 'Không ghi nhận lý do';
    END;

    IF (TG_OP = 'INSERT') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, 'CREATE_SERVICE', 'services', NEW.id, NULL, to_jsonb(NEW), v_reason);
        RETURN NEW;
    ELSIF (TG_OP = 'UPDATE') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, 'UPDATE_SERVICE', 'services', NEW.id, to_jsonb(OLD), to_jsonb(NEW), v_reason);
        RETURN NEW;
    ELSIF (TG_OP = 'DELETE') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, 'DELETE_SERVICE', 'services', OLD.id, to_jsonb(OLD), NULL, v_reason);
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_services
AFTER INSERT OR UPDATE OR DELETE ON services
FOR EACH ROW EXECUTE FUNCTION log_services_change();


CREATE OR REPLACE FUNCTION log_generic_change()
RETURNS TRIGGER AS $$
DECLARE
    v_actor UUID;
    v_reason TEXT;
    v_action VARCHAR(50);
BEGIN
    BEGIN
        v_actor := NULLIF(current_setting('app.current_actor_id', true), '')::UUID;
    EXCEPTION WHEN OTHERS THEN
        v_actor := NULL;
    END;

    BEGIN
        v_reason := NULLIF(current_setting('app.current_reason', true), '');
    EXCEPTION WHEN OTHERS THEN
        v_reason := 'Không ghi nhận lý do';
    END;

    v_action := TG_OP || '_' || UPPER(TG_TABLE_NAME);

    IF (TG_OP = 'INSERT') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, v_action, TG_TABLE_NAME, NEW.id, NULL, to_jsonb(NEW), v_reason);
        RETURN NEW;
    ELSIF (TG_OP = 'UPDATE') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, v_action, TG_TABLE_NAME, NEW.id, to_jsonb(OLD), to_jsonb(NEW), v_reason);
        RETURN NEW;
    ELSIF (TG_OP = 'DELETE') THEN
        INSERT INTO audit_logs (actor_user_id, action, target_type, target_id, old_values, new_values, reason)
        VALUES (v_actor, v_action, TG_TABLE_NAME, OLD.id, to_jsonb(OLD), NULL, v_reason);
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_rules AFTER INSERT OR UPDATE OR DELETE ON rules FOR EACH ROW EXECUTE FUNCTION log_generic_change();
CREATE TRIGGER trg_audit_whitelist AFTER INSERT OR UPDATE OR DELETE ON whitelist FOR EACH ROW EXECUTE FUNCTION log_generic_change();
CREATE TRIGGER trg_audit_blacklist AFTER INSERT OR UPDATE OR DELETE ON blacklist FOR EACH ROW EXECUTE FUNCTION log_generic_change();
CREATE TRIGGER trg_audit_telegram_configs AFTER INSERT OR UPDATE OR DELETE ON telegram_configs FOR EACH ROW EXECUTE FUNCTION log_generic_change();
CREATE TRIGGER trg_audit_app_users AFTER INSERT OR UPDATE OR DELETE ON app_users FOR EACH ROW EXECUTE FUNCTION log_generic_change();


-- =========================================================================
-- 5.3.1. Trigger kiểm tra sở hữu IP (Tenant IP Ownership Check)
-- =========================================================================

CREATE OR REPLACE FUNCTION check_tenant_ip_ownership()
RETURNS TRIGGER AS $$
DECLARE
    v_owner UUID;
    v_cidr CIDR;
    v_is_valid BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'services' THEN
        v_owner := NEW.owner_user_id;
        v_cidr := NEW.backend_cidr;
    ELSIF TG_TABLE_NAME = 'whitelist' THEN
        v_owner := NEW.owner_user_id;
        v_cidr := NEW.cidr;
    ELSIF TG_TABLE_NAME = 'blacklist' THEN
        IF NEW.owner_user_id IS NULL THEN
            RETURN NEW;
        END IF;
        v_owner := NEW.owner_user_id;
        v_cidr := NEW.cidr;
    ELSIF TG_TABLE_NAME = 'rules' THEN
        v_owner := NEW.owner_user_id;
        v_cidr := NEW.dst_cidr;
    ELSE
        RETURN NEW;
    END IF;

    IF v_cidr IS NOT NULL THEN
        SELECT EXISTS (
            SELECT 1 FROM tenant_ip_allocations
            WHERE user_id = v_owner AND cidr >>= v_cidr
        ) INTO v_is_valid;

        IF NOT v_is_valid THEN
            RAISE EXCEPTION 'Địa chỉ IP hoặc dải mạng % không thuộc quyền sở hữu của người dùng %', v_cidr, v_owner;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_check_ip_services BEFORE INSERT OR UPDATE ON services FOR EACH ROW EXECUTE FUNCTION check_tenant_ip_ownership();
CREATE TRIGGER trg_check_ip_whitelist BEFORE INSERT OR UPDATE ON whitelist FOR EACH ROW EXECUTE FUNCTION check_tenant_ip_ownership();
CREATE TRIGGER trg_check_ip_blacklist BEFORE INSERT OR UPDATE ON blacklist FOR EACH ROW EXECUTE FUNCTION check_tenant_ip_ownership();
CREATE TRIGGER trg_check_ip_rules BEFORE INSERT OR UPDATE ON rules FOR EACH ROW EXECUTE FUNCTION check_tenant_ip_ownership();


-- =========================================================================
-- 5.3.2. Cấu hình Row-Level Security (RLS)
-- =========================================================================

ALTER TABLE services ENABLE ROW LEVEL SECURITY;
ALTER TABLE whitelist ENABLE ROW LEVEL SECURITY;
ALTER TABLE rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_configs ENABLE ROW LEVEL SECURITY;

CREATE POLICY services_tenant_isolation ON services FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY whitelist_tenant_isolation ON whitelist FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY rules_tenant_isolation ON rules FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY telegram_configs_tenant_isolation ON telegram_configs FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
