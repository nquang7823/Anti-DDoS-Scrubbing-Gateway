-- Kích hoạt extension để sinh UUID v4 tự động
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- BẢNG 1: TÀI KHOẢN NGƯỜI DÙNG (app_users)
CREATE TABLE app_users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'user')),
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- BẢNG PHỤ TRỢ: PHÂN PHỐI IP CHO KHÁCH HÀNG (tenant_ip_allocations)
CREATE TABLE tenant_ip_allocations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cidr CIDR NOT NULL, -- Dải IP cấp cho khách hàng để lọc và bảo vệ
    assigned_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- BẢNG 2: PHIÊN ĐĂNG NHẬP (user_sessions)
CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    view_owner_user_id UUID REFERENCES app_users(id) ON DELETE SET NULL, -- Phục vụ impersonation
    token_hash VARCHAR(64) UNIQUE NOT NULL, -- Lưu hash SHA-256 của session token để đảm bảo an toàn tĩnh
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Tạo GiST index cho CIDR column để truy vấn mạng nhanh
CREATE INDEX idx_tenant_ip_allocations_cidr ON tenant_ip_allocations USING gist (cidr inet_ops);

-- Tạo B-Tree index cho user_id column
CREATE INDEX idx_tenant_ip_allocations_user ON tenant_ip_allocations (user_id);
