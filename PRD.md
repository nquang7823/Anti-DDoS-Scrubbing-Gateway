# TÀI LIỆU YÊU CẦU SẢN PHẨM (PRODUCT REQUIREMENTS DOCUMENT - PRD)
## Dự án: Cổng Lọc và Giảm thiểu Tấn công DDoS (Anti-DDoS Scrubbing Gateway)

---

## 1. Giới thiệu & Tổng quan Sản phẩm

### 1.1. Mục tiêu Sản phẩm
**Anti-DDoS Scrubbing Gateway** là một nền tảng chuyên dụng bảo vệ hạ tầng máy chủ ứng dụng trước các cuộc tấn công từ chối dịch vụ phân tán (DDoS) ở tầng mạng (L3) và tầng giao vận (L4) với hiệu năng xử lý cực cao và độ trễ tối thiểu. Hệ thống kết hợp giải pháp xử lý gói tin tầng nhân Linux (eBPF/XDP) với bộ điều khiển trung tâm viết bằng Go và giao diện quản trị hiện đại viết bằng React.

### 1.2. Phạm vi Nghiệp vụ (Scope)
* **Trong Phạm Vi (In-Scope):**
  * Nhận diện và loại bỏ lưu lượng tấn công volumetric L3/L4 (UDP floods, TCP SYN floods, ICMP floods, port scans, UDP reflection).
  * Lọc gói tin ở tầng trình điều khiển mạng (driver RX queue) bằng eBPF/XDP để tránh tiêu hao tài nguyên CPU của hệ điều hành.
  * Hỗ trợ định tuyến chuyển tiếp lưu lượng sạch (L2 forwarding redirection) đến các cụm máy chủ bảo vệ thông qua eBPF Device Map (`tx_devmap`).
  * Đồng bộ tự động danh sách địa chỉ IP danh tiếng xấu (Threat Intelligence Feeds) toàn cầu.
  * Cô lập chính sách lọc và cấu hình bảo vệ theo từng tài khoản khách hàng (Tenant Isolation). Mỗi tài khoản sẽ được cấp một số dải IP, người dùng chỉ được cấu hình bảo vệ cho các IP hoặc dải IP con thuộc các dải IP được cấp đó.
  * Cảnh báo sự cố tấn công tự động qua Telegram với cơ chế gộp cảnh báo chống spam API.
* **Ngoài Phạm Vi (Out-of-Scope):**
  * Giải mã gói tin SSL/TLS và kết thúc giao thức bảo mật (SSL Termination).
  * Lọc ứng dụng tầng 7 (Web Application Firewall - WAF, phân tích sâu HTTP/S header hoặc payload, reverse proxy ứng dụng L7).

---

## 2. Đối tượng Sử dụng & Phân quyền Hệ thống (RBAC)

Hệ thống phân tách quyền truy cập dựa trên ba vai trò chính để đảm bảo an toàn thông tin và tính cô lập dữ liệu giữa các khách hàng:

| Vai trò | Mục tiêu Vận hành | Phạm vi Quyền hạn | Phương thức Xác thực |
| :--- | :--- | :--- | :--- |
| **Khách hàng** (`RoleUser`) | Quản lý cấu hình lọc và giám sát dịch vụ thuộc sở hữu cá nhân. | - Đọc/ghi các cấu hình: Dịch vụ bảo vệ (Services), Luật tùy chỉnh (Rules), Danh sách tin cậy (Whitelist), Danh sách chặn thủ công (Manual Blacklist), UDP Port blocks, và Snapshots sao lưu chính sách.<br>- **Bị giới hạn:** Không được truy cập cấu hình Telegram toàn cục, không xem được lịch sử Incidents toàn hệ thống, không xem/chỉnh sửa cấu hình Threat Feeds toàn cục. | JWT Token chứa thông tin định danh `owner_user_id` của tài khoản khách hàng. |
| **Quản trị viên** (`RoleAdmin`) | Vận hành toàn bộ nền tảng lọc, xử lý sự cố hệ thống và hỗ trợ kỹ thuật cho khách hàng. | - Đọc/ghi toàn bộ tài khoản người dùng, cấu hình nguồn cấp Threat Feeds, lịch sử đồng bộ (Feed runs), và xử lý xung đột IP (Feed conflicts).<br>- Quản lý cảnh báo Telegram toàn cục và xem Incidents.<br>- Quyền hạn đặc biệt: Mở phiên giả lập giao diện cấu hình của khách hàng ở chế độ Chỉ đọc (View Config). | JWT Token chứa thuộc tính Admin claim. |
| **Node Agent (Daemon)** | Đồng bộ chính sách từ bộ điều khiển và áp dụng trực tiếp xuống nhân eBPF. | - Định kỳ gửi heartbeat báo cáo trạng thái tải hệ thống.<br>- Tải các gói chính sách đã biên dịch (`PolicySnapshot`) từ Control Plane.<br>- Cập nhật các bảng maps eBPF trong Kernel và gửi báo cáo sự kiện drop. | Node Token được cấp duy nhất một lần khi đăng ký Node Agent thành công. |

### Phiên Giả lập của Quản trị viên (Admin View-User Session)
* Cho phép Admin hỗ trợ kỹ thuật bằng cách xem trực tiếp màn hình Dashboard cấu hình của một khách hàng cụ thể.
* JWT token được sinh ra sẽ chứa thông tin tài khoản đích trong claim `view_owner_user_id`.
* **Ràng buộc an toàn:** Dashboard UI tự động ẩn toàn bộ nút bấm ghi/xóa và hiển thị thanh cảnh báo trạng thái giả lập chỉ đọc. Lớp Middleware API của Control Plane sẽ chặn toàn bộ các phương thức thay đổi (POST, PUT, PATCH, DELETE) từ token giả lập này và trả về mã lỗi `403 Forbidden`.

---

## 3. Kiến trúc Hệ thống (Component Architecture)

Hệ thống được chia làm 5 phân lớp vận hành biệt lập:

```mermaid
graph TD
    Dashboard[Management Plane: React UI] -->|REST API (Port 8080)| ControlPlane[Control Plane: Go HTTP API]
    ControlPlane -->|Read/Write (Port 5432)| DB[(PostgreSQL Database)]
    Agent[Node Plane: Go Node Agent] -->|Poll Snapshot / Heartbeat| ControlPlane
    Agent -->|Load / Swap Maps| DataPlane[Data Plane: eBPF/XDP Kernel]
    DataPlane -->|Process Packets| NIC[Network Interface Card]
```

### 3.1. Lớp Dữ liệu Nhân (Data Plane - Kernel Space)
* **XDP Entry Hook:** Đính trực tiếp vào driver card mạng WAN (RX queues). Phân tích gói tin ngay khi nhận được từ lớp vật lý, trước khi đi qua ngăn xếp mạng TCP/IP của hệ điều hành.
* **eBPF Maps:** Lưu trữ các tập IP whitelist, blacklist, udp source ports và các quy tắc so khớp gói tin (custom rules) dưới dạng LPM Trie và Hash Table trong RAM của nhân Linux.
* **Redirect Engine:** Sử dụng Device Map (`tx_devmap`) để chuyển tiếp gói tin sạch trực tiếp ra card mạng kết nối đến backend máy chủ ứng dụng với hiệu năng tối đa.

### 3.2. Lớp Đệm Vận Hành (Node Plane - Node Agent Daemon)
* Chạy dưới dạng Systemd service có quyền `root` trên máy chủ lọc gói tin.
* **Heartbeat Loop:** Cứ mỗi 5 giây gửi báo cáo tải CPU, lưu lượng card mạng, trạng thái đính kèm XDP và phiên bản chính sách hiện tại lên Control Plane.
* **Atomic Double-Buffering Selector:** Nạp cấu hình xuống eBPF Map bằng cơ chế bộ đệm kép (Maps A và B song song). Khi có chính sách mới, Agent ghi toàn bộ dữ liệu vào map rảnh (inactive map), sau đó thay đổi giá trị chỉ mục trong `active_slot_map` một cách nguyên tử chỉ bằng một dòng lệnh, tránh hoàn toàn hiện tượng mất gói tin (zero packet loss) hoặc cấu hình chưa đồng bộ nửa chừng.
* **Neighbor Resolver:** Thực hiện phân giải ARP/Neighbor Discovery để lấy địa chỉ MAC đích của gateway kế tiếp tương ứng với cổng ra (`output_interface`). Nếu phân giải thất bại, hệ thống rơi vào trạng thái đóng an toàn (fail-closed).

### 3.3. Lớp Điều khiển Trung tâm (Control Plane - Go API Server)
* Viết bằng ngôn ngữ Go (sử dụng thư viện HTTP tiêu chuẩn để tối ưu hóa tài nguyên).
* Chịu trách nhiệm xác thực người dùng (JWT, Bcrypt), phân quyền RBAC, cung cấp API CRUD cấu hình cho Dashboard, và API đồng bộ chính sách cho Node Agent.
* **Policy Snapshot Compiler:** Biên dịch toàn bộ các bảng cấu hình thuộc về một khách hàng (kèm theo IP danh tiếng xấu từ feeds) thành một cấu trúc JSON duy nhất, tính toán mã băm SHA-256 để kiểm soát tính toàn vẹn và ký nhận số hiệu phiên bản.
* **Incident & Alert Dispatcher:** Tiếp nhận telemetry log báo cáo drop của Agent từ perf ring buffer, đánh giá mức độ nghiêm trọng và gửi tin nhắn cảnh báo qua Telegram.

### 3.4. Lớp Giao diện Quản trị (Management Plane - React Dashboard)
* Phát triển bằng React, Vite, và CSS nguyên bản (Vanilla CSS).
* Cung cấp các biểu đồ thời gian thực về PPS (Packet per Second), BPS (Bit per Second), Connection rate, danh sách sự kiện drop, cấu hình dịch vụ bảo vệ và các quy tắc tường lửa tùy biến.

### 3.5. Lớp Lưu trữ Dữ liệu (Database Layer - PostgreSQL 15+)
* Lưu trữ toàn bộ thông tin tài khoản người dùng, phiên đăng nhập, cấu hình dịch vụ, luật tùy chỉnh, nhật ký thay đổi (audit logs), lịch sử đồng bộ danh tiếng và cấu hình hệ thống.

---

## 4. Yêu cầu Chức năng Chi tiết (Detailed Functional Requirements)

### 4.1. eBPF/XDP Data Plane (Kernel Space)
* **Sử dụng eBPF CO-RE (Compile Once - Run Everywhere):** Loại bỏ sự phụ thuộc vào các công cụ biên dịch (`clang`, `llvm`, kernel-headers) trên các Node Agent chạy thực tế. Mã nguồn eBPF được biên dịch sẵn thành file bytecode ELF ở môi trường CI/CD an toàn dựa trên định dạng BTF (BPF Type Format) của nhân Linux, đảm bảo tính tương thích phần cứng tối đa và giảm bề mặt tấn công.
* **Đặc tả eBPF Maps:**
  * `active_slot_map` (`BPF_MAP_TYPE_ARRAY`): Kích thước 1 phần tử, lưu giá trị slot hoạt động (`0` hoặc `1`).
  * `whitelist_map_0` / `whitelist_map_1` (`BPF_MAP_TYPE_LPM_TRIE`): Lưu trữ CIDR whitelist. Key là `struct lpm_key_v4` gồm độ dài prefix và địa chỉ IP. Trùng khớp sẽ được `XDP_PASS`.
  * `blacklist_map_0` / `blacklist_map_1` (`BPF_MAP_TYPE_LPM_TRIE`): Lưu CIDR blacklist. Value chứa `source_type` (Manual/Threat Feed) và `expiry_time` (nanosecond thời gian hệ thống hoạt động). Nếu `expiry_time > 0` và thời điểm hiện tại vượt quá giá trị này, gói tin được bỏ qua. Nếu còn hạn, gói tin bị `XDP_DROP`.
  * `udp_ports_map_0` / `udp_ports_map_1` (`BPF_MAP_TYPE_HASH`): Key là cổng UDP nguồn (`uint16_t`). Khớp cổng này gói tin bị `XDP_DROP` lập tức (phục vụ chặn UDP Reflection).
  * `custom_rules_map_0` / `custom_rules_map_1` (`BPF_MAP_TYPE_ARRAY`): Tối đa 256 quy tắc, sắp xếp theo độ ưu tiên tăng dần (Priority 0-255). Cấu trúc rule chứa các trường so khớp: Giao thức, IP nguồn/đích kèm mask, Port nguồn/đích (min/max), TCP flag mask/match, rate limit PPS/BPS, hành động thực thi (Drop/Accept/Redirect), chỉ số interface đầu ra và MAC gateway kế tiếp.
  * `rate_limit_stats` (`BPF_MAP_TYPE_HASH`): Lưu thống kê phục vụ giới hạn tốc độ. Key là chỉ mục quy tắc. Value chứa giây reset cuối cùng (`last_reset_sec`), số gói nhận được (`packet_count`), số byte nhận được (`byte_count`) trong giây đó.
  * `tx_devmap` (`BPF_MAP_TYPE_DEVMAP`): Bản đồ định hướng chuyển tiếp gói tin ra card mạng vật lý kết nối với backend.
  * `xdp_events_map` (`BPF_MAP_TYPE_PERF_EVENT_ARRAY`): Đẩy sự kiện drop về không gian người dùng (Agent). Chứa IP nguồn/đích, port nguồn/đích, giao thức, lý do drop (Blacklist, UDP Port, Rule Rate Limit, Rule Drop) và Rule ID.

### 4.2. Go Node Agent (Daemon Space)
* **Quy trình Hoán đổi A/B Map (Double-Buffering):**
  1. Agent nhận Snapshot cấu hình mới từ Control Plane.
  2. Agent xác định slot rảnh hiện tại (nếu `active_slot_map[0] == 0` thì slot rảnh là `1`, ngược lại là `0`).
  3. Agent làm sạch và nạp toàn bộ cấu hình mới vào các map có hậu tố tương ứng với slot rảnh (ví dụ: `whitelist_map_1`, `blacklist_map_1`...).
  4. Agent thực hiện lệnh cập nhật nguyên tử: `active_slot_map[0] = slot_rảnh`.
  5. Kể từ thời điểm này, chương trình eBPF trong nhân Linux lập tức truy vấn các map mới.
* **Gom nhóm sự kiện Telemetry:** Đọc liên tục từ Perf Ring Buffer, gộp các sự kiện trùng lặp (cùng IP nguồn, IP đích, port, giao thức, lý do, Rule ID) trong khoảng thời gian nhất định thành một bản ghi kèm theo số lượng đếm (`count`) rồi đẩy lên Control Plane để tối ưu hóa hiệu năng truyền tải.

### 4.3. Go Control Plane (API & Logic Space)
* **Effective Reputation Union (Hợp nhất Danh sách Danh tiếng Hiệu lực):**
  Khi tổng hợp Snapshot cấu hình cho một khách hàng (`owner_user_id`), Control Plane thực hiện gộp danh sách IP blacklist thủ công của khách hàng đó với tập IP danh tiếng toàn cầu lấy từ bảng `reputation_entries`.
  * **Quy tắc giải quyết xung đột:** Nếu một IP thuộc Threat Feed trùng lặp hoặc giao thoa với dải IP nằm trong Whitelist của khách hàng đó:
    * Hệ thống kiểm tra trạng thái xung đột trong bảng `feed_conflicts`.
    * Nếu trạng thái xung đột là `unresolved` (chưa giải quyết) hoặc `bypassed` (bỏ qua): Hệ thống loại bỏ IP này khỏi danh sách blacklist của khách hàng. **Whitelist của khách hàng luôn có độ ưu tiên cao nhất** để tránh gián đoạn dịch vụ hợp lệ.
    * Nếu trạng thái xung đột là `blocked` (ghi đè chặn): Hệ thống giữ nguyên IP này trong danh sách blacklist của khách hàng.
  * Toàn bộ các IP có nguồn gốc từ Threat Feed khi gửi xuống Agent sẽ được đánh dấu thuộc tính `Editable: false` và `Source: "threat-feed"`.
* **Cơ chế Cảnh báo Telegram (Deduplication & Throttling):**
  Để tránh spam API Telegram khi bị tấn công volumetric:
  1. Khi nhận telemetry log từ Agent, Control Plane sinh khóa gộp: `dedupe_key = severity:type:affected_service_id`.
  2. Truy vấn bảng `alerts` tìm bản ghi có cùng `dedupe_key` được tạo trong vòng 60 giây qua.
  3. **Nếu tìm thấy:** Chỉ cập nhật tăng trường bộ đếm `dispatch_count = dispatch_count + 1` và cập nhật thông tin đo đạc mới vào cột `metadata` (JSONB). **Tuyệt đối không gửi tin nhắn mới lên Telegram.**
  4. **Nếu không tìm thấy:** Thêm bản ghi alert mới vào DB với `dispatch_count = 1`. Định dạng tin nhắn HTML theo mẫu và thực hiện gọi API POST lên Telegram bot gửi tin nhắn mới.

### 4.4. Threat Intelligence Ingestion (Đồng bộ Danh tiếng)
* **Scheduler Daemon:** Định kỳ chạy tác vụ ngầm dựa trên biểu thức Cron cấu hình cho từng nguồn Feed (ví dụ: `0 */2 * * *` - mỗi 2 giờ).
* **Hỗ trợ cấu trúc HTTP GET:**
  * **Định dạng A (Mảng đơn giản):** JSON trả về là mảng chuỗi địa chỉ IP/CIDR trực tiếp.
  * **Định dạng B (Đối tượng phức tạp):** Đối tượng chứa các trường thông tin chi tiết. Bộ parse tự động tìm mảng chứa thông tin CIDR, TTL và lý do dựa trên cấu hình ánh xạ đường dẫn (path mapping).
* **Ingestion Isolation:** Mỗi tiến trình tải feed chạy trong một DB Transaction biệt lập. Dữ liệu cũ trong `reputation_entries` của nguồn đó bị xóa trước khi bulk insert dữ liệu mới thu thập.
* **Phát hiện Xung đột (Conflict Detection):** Sau khi hoàn tất nạp IP từ feed, hệ thống chạy lệnh so khớp mạng bằng toán tử `&&` của PostgreSQL giữa bảng `reputation_entries` mới nạp và bảng `whitelist` của tất cả khách hàng. Nếu có giao thoa, tự động thêm bản ghi vào bảng `feed_conflicts` với trạng thái mặc định là `unresolved`.

---

## 5. Đặc tả Cơ sở Dữ liệu (Database Schema DDL)

Cơ sở dữ liệu sử dụng PostgreSQL 15+. Dưới đây là cấu trúc bảng DDL chuẩn:

```sql
-- Kích hoạt extension để sinh UUID v4 tự động
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- =========================================================================
-- BẢNG 1: TÀI KHOẢN NGƯỜI DÙNG (app_users)
-- =========================================================================
CREATE TABLE app_users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL CHECK (role IN ('admin', 'user')),
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG PHỤ TRỢ: PHÂN PHỐI IP CHO KHÁCH HÀNG (tenant_ip_allocations)
-- =========================================================================
CREATE TABLE tenant_ip_allocations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    cidr CIDR NOT NULL, -- Dải IP cấp cho khách hàng để lọc và bảo vệ
    assigned_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- =========================================================================
-- BẢNG 2: PHIÊN ĐĂNG NHẬP (user_sessions)
-- =========================================================================
CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    view_owner_user_id UUID REFERENCES app_users(id) ON DELETE SET NULL, -- Phục vụ impersonation
    token_hash VARCHAR(64) UNIQUE NOT NULL, -- Lưu hash SHA-256 của session token để đảm bảo an toàn tĩnh
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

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
```

### 5.1. Đặc tả Chỉ mục Hiệu năng (Database Indexes)
Để hỗ trợ so khớp mạng tốc độ cao ở lớp logic và hiển thị dữ liệu lớn trên Dashboard, các chỉ mục sau được thiết lập:
* **Chỉ mục GiST cho kiểu dữ liệu mạng CIDR (PostgreSQL Network Types):**
  * `CREATE INDEX idx_tenant_ip_allocations_cidr ON tenant_ip_allocations USING gist (cidr);`
  * `CREATE INDEX idx_services_backend_cidr ON services USING gist (backend_cidr);`
  * `CREATE INDEX idx_whitelist_cidr ON whitelist USING gist (cidr);`
  * `CREATE INDEX idx_blacklist_cidr ON blacklist USING gist (cidr);`
  * `CREATE INDEX idx_reputation_entries_cidr ON reputation_entries USING gist (cidr);`
* **Chỉ mục B-Tree cho liên kết và khóa định danh cô lập:**
  * `CREATE INDEX idx_tenant_ip_allocations_user ON tenant_ip_allocations(user_id);`
  * `CREATE INDEX idx_services_owner ON services(owner_user_id);`
  * `CREATE INDEX idx_rules_owner ON rules(owner_user_id, priority);`
  * `CREATE INDEX idx_blacklist_owner ON blacklist(owner_user_id);`
  * `CREATE INDEX idx_alerts_dedupe ON alerts(dedupe_key);`

### 5.2. Trigger Tự Động Ghi Vết Thay Đổi (Audit Trail Trigger)
Mọi hoạt động CRUD trên bảng cấu hình dịch vụ bảo vệ (`services`) đều được tự động lưu vết vào bảng `audit_logs` thông qua Stored Procedure và Trigger ở tầng DB, độc lập với mã nguồn ứng dụng:

```sql
CREATE OR REPLACE FUNCTION log_services_change()
RETURNS TRIGGER AS $$
DECLARE
    v_actor UUID;
    v_reason TEXT;
BEGIN
    -- Lấy thông tin tài khoản tác nhân và lý do thay đổi từ biến session động
    -- Các biến này sẽ được Control Plane thiết lập thông qua lệnh SET LOCAL trước mỗi câu lệnh SQL ghi dữ liệu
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

-- Đăng ký trigger ghi vết cho các bảng rules, whitelist, blacklist, telegram_configs, app_users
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
-- 5.3. Ràng buộc cô lập IP và Chính sách Row-Level Security (RLS)
-- =========================================================================

-- 5.3.1. Trigger kiểm tra sở hữu IP (Tenant IP Ownership Check)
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

-- 5.3.2. Cấu hình Row-Level Security (RLS)
ALTER TABLE services ENABLE ROW LEVEL SECURITY;
ALTER TABLE whitelist ENABLE ROW LEVEL SECURITY;
ALTER TABLE rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_configs ENABLE ROW LEVEL SECURITY;

CREATE POLICY services_tenant_isolation ON services FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY whitelist_tenant_isolation ON whitelist FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY rules_tenant_isolation ON rules FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
CREATE POLICY telegram_configs_tenant_isolation ON telegram_configs FOR ALL USING (owner_user_id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID OR (SELECT role FROM app_users WHERE id = NULLIF(current_setting('app.current_actor_id', true), '')::UUID) = 'admin');
```

---

## 6. Giao diện Quản trị Dashboard (Admin Dashboard UI)

Dashboard chia các chức năng chính trên Sidebar thành ba nhóm lớn: **Operation**, **Configuration**, và **Setting**.

### 6.1. Nhóm Operation (Vận hành & Theo dõi)
1. **Dashboard (Tổng quan):**
   * Hiển thị các chỉ số đo đạc thời gian thực: Băng thông (Bps), Số lượng gói tin trên giây (Pps), Số kết nối (Connections/s), Số lượng Node Agent hoạt động, tỷ lệ Dropped/Redirected/Accepted.
   * Biểu đồ cột thể hiện phân bố lưu lượng theo phân loại và kết quả xử lý của XDP.
   * Widget thông tin sự cố mới nhất (Severity, Type, Affected Service).
   * Bảng trạng thái áp dụng chính sách trên từng Node Agent (Hostname, Active Version, Status, Last Report Time).
2. **Incidents (Sự cố - Chỉ Admin):**
   * Quản lý cấu hình kênh Telegram nhận tin nhắn cảnh báo (Token, Chat ID, Parse Mode). Yêu cầu nhập lý do thay đổi trước khi lưu.
   * Nút bấm gửi thử tin nhắn giả lập (`Test Alert`).
   * Bảng nhật ký sự cố lọc gói tin, số lượng gộp cảnh báo (`dispatch_count`) và metadata chi tiết.
3. **Events (Điều tra sự cố):**
   * Hiển thị bảng nhật ký audit log thay đổi cấu hình hệ thống và sự kiện an ninh. Hỗ trợ tìm kiếm theo Keyword, Actor ID và mốc thời gian.

### 6.2. Nhóm Configuration (Cấu hình bộ lọc)
1. **Services (Dịch vụ bảo vệ):**
   * Bảng danh sách các dịch vụ cần bảo vệ, CIDR đích, giao thức cho phép, MAC nguồn/đích đã phân giải.
   * Form chỉnh sửa: Cho phép thêm/sửa/xóa dịch vụ bảo vệ. Yêu cầu nhập lý do thay đổi. Tích hợp giao diện chọn Interface đầu ra để Agent tự động phân giải MAC.
2. **Rules (Tường lửa tùy chỉnh):**
   * Cho phép thiết lập các luật lọc granular. Khách hàng chỉnh sửa luật thuộc phạm vi `user_global` hoặc `service`. Admin quản trị thêm luật tầng `admin_global`.
3. **Whitelist (Danh sách IP tin cậy):**
   * Khách hàng khai báo các dải IP được phép đi qua trực tiếp mà không cần đánh giá luật lọc.
4. **Blacklist (Danh sách IP chặn):**
   * Hiển thị IP bị chặn thủ công hoặc IP đồng bộ từ Feeds toàn cầu. Các dòng đồng bộ từ Threat Feed có biểu tượng khóa và thuộc tính `Editable: false` (không cho phép xóa/sửa từ view này).
5. **Reputation (Danh tiếng IP - Chỉ Admin):**
   * Quản lý nguồn IP xấu bên ngoài.
   * Form biên tập: Thêm feed URL, đặt chu kỳ Cron, trọng số (weight).
   * Nút bấm kích hoạt đồng bộ thủ công lập tức.
   * Bảng lịch sử chạy đồng bộ (`feed_runs`) và bảng quản lý xung đột IP (`feed_conflicts`).
6. **UDP Ports (Chặn cổng UDP):**
   * Cấu hình các cổng UDP nguồn bị chặn/giới hạn để chống tấn công phản xạ UDP.

### 6.3. Nhóm Setting (Thiết lập hệ thống)
1. **Snapshots (Phiên bản chính sách):**
   * Lưới phiên bản chính sách đã được lưu trữ (Version, SHA-256, Author, Audit Reason, Timestamp).
   * Hỗ trợ chức năng Backup (lưu trạng thái hiện tại kèm lý do) và Restore (Khôi phục cấu hình cũ và phân phối lại toàn bộ Node Agent).
2. **Accounts (Tài khoản người dùng - Chỉ Admin):**
   * Quản lý vòng đời tài khoản khách hàng (Tạo mới, tạm khóa, đổi mật khẩu).
   * Nút bấm khởi động phiên giả lập Chỉ đọc (`View Config`).
3. **Nodes (Danh sách máy chủ lọc):**
   * Danh sách toàn bộ các Node Agent kết nối hệ thống (Hostname, WAN IP, Output Interface, XDP mode: `native` hay `generic`, Node version, Last Heartbeat time).

---

## 7. Yêu cầu Phi chức năng (Non-Functional Requirements)

* **Hiệu năng & Độ trễ (Performance & Latency):** Chương trình eBPF/XDP phải thực thi trong khoảng thời gian vài nano-giây trên mỗi gói tin để đáp ứng khả năng lọc đường truyền 10Gbps+ trên các dòng card mạng phổ thông mà không gây nghẽn hàng đợi RX.
* **Độ cô lập dữ liệu (Data Isolation):** Toàn bộ câu lệnh SQL ghi/đọc cấu hình từ tài khoản Khách hàng bắt buộc phải đi qua filter `WHERE owner_user_id = CURRENT_USER_ID_CLAIM` ở mức Middleware để tránh rò rỉ dữ liệu.
* **Bảo mật thông tin nhạy cảm (Security):** Telegram Bot Token, mật khẩu kết nối DB và credentials của các Threat Feeds phải được mã hóa ở tầng lưu trữ tĩnh (encrypted at rest), đồng thời tự động che dấu bằng chuỗi ký tự ẩn (`*****`) khi xuất dữ liệu ra JSON API response hay Audit logs.
* **Tính sẵn sàng & Đóng an toàn (Reliability & Fail-closed):** Nếu Node Agent không thể xác định địa chỉ MAC đích của gateway kế tiếp thông qua ARP, nó sẽ cấu hình chương trình eBPF chặn đường truyền bảo vệ (Fail-Closed) để tránh gói tin sạch bị định tuyến sai hướng hoặc thất thoát thông tin.

---

## 8. Kế hoạch Kiểm thử & Xác minh (Verification Plan)

### 8.1. Các lệnh chạy Kiểm thử Tự động
* **Kiểm thử giao diện front-end:** `make ui-test`
* **Xây dựng bản đóng gói front-end:** `make ui-build`
* **Kiểm thử tích hợp hệ thống cảnh báo & kết nối cơ sở dữ liệu:** `make alerting-postgres-test`
* **Kiểm thử kiểm soát phân quyền API & RBAC ở Control Plane:**
  `go test ./internal/control -run 'RBAC|DashboardAPIIntegration|ControlCoreIntegration|Server'`

### 8.2. Kịch bản Xác minh thủ công
* **Xác minh Double-Buffering:** Thay đổi cấu hình dịch vụ bảo vệ trên Dashboard, giám sát log hệ thống của Node Agent để kiểm tra các bước ghi vào Map phụ và thực hiện atomically swap map hoạt động trên Kernel có phát sinh lỗi hay mất gói tin hay không.
* **Xác minh Giả lập Admin:** Đăng nhập tài khoản Admin, kích hoạt chế độ "View Config" một tài khoản user. Kiểm tra xem giao diện có ẩn nút thêm/sửa/xóa và API của các thao tác ghi có trả về `403 Forbidden` hay không.
* **Xác minh Gộp Cảnh báo Telegram:** Sử dụng công cụ sinh lưu lượng (Traffic Generator) gửi hàng ngàn sự kiện drop về Control Plane. Đảm bảo tin nhắn Telegram chỉ bắn duy nhất 1 lần trong chu kỳ 60 giây và số lượng gộp sự kiện tăng đều trong DB.
* **Xác minh Xử lý Xung đột Threat Feed:** Đăng ký một IP của khách hàng vào whitelist, đồng thời thêm IP đó vào một nguồn Threat Feed. Kích hoạt đồng bộ, kiểm tra xem bản ghi xung đột `unresolved` có được sinh ra tự động hay không và xác minh IP đó không bị chặn trong snapshot được biên dịch của khách hàng.

---

## 9. Đánh giá An ninh mạng & Thiết kế Cải tiến

Hệ thống đã tích hợp các cơ chế bảo mật và tối ưu hóa kiến trúc sau dựa trên đánh giá của Chuyên gia An ninh mạng để khắc phục triệt để các lỗ hổng thiết kế:

### 9.1. Xác thực & Cách ly Khách hàng (Tenant Isolation)
* **Phân bổ IP Rõ ràng:** Sử dụng bảng `tenant_ip_allocations` làm nguồn dữ liệu tin cậy (Single Source of Truth). Mọi cấu hình liên quan đến địa chỉ IP (`services`, `whitelist`, `blacklist`, `rules`) của khách hàng phải được Control Plane xác thực là mạng con thuộc quyền sở hữu của họ trước khi lưu vào DB (sử dụng toán tử mạng `>>=` của PostgreSQL).
* **Ràng buộc cô lập tầng Database:** Áp dụng cơ chế Row-Level Security (RLS) kết hợp với các trigger/check constraints trên các bảng cấu hình để kiểm tra địa chỉ IP mới thêm/sửa có thuộc dải được cấp của khách hàng (`tenant_ip_allocations`) hay không. Đối với bảng `blacklist`, chỉ cho phép tài khoản Admin ghi đè các dòng có `owner_user_id` là NULL (chặn toàn cục).
* **Mã hóa Session Token:** Thay đổi lưu trữ session sang dạng băm `token_hash` (sử dụng SHA-256) trong bảng `user_sessions` với Session Token được sinh bằng bộ sinh số ngẫu nhiên an toàn mật mã (CSPRNG) trong Go (`crypto/rand`) có độ dài tối thiểu 32 bytes để tránh lộ lọt phiên làm việc khi xảy ra rò rỉ dữ liệu tĩnh.
* **Bảo vệ luồng giả lập (Admin Impersonation):** 
  * Cơ chế giả lập (`Admin View-User Session`) bắt buộc phải do Admin thực thi từ một API endpoint chỉ dành riêng cho Admin và được phân quyền chặt chẽ.
  * JWT sinh ra cho phiên giả lập ngoài claim `view_owner_user_id` phải chứa thêm claim `admin_user_id` và cờ `is_impersonation: true`.
  * Middleware của Control Plane bắt buộc phải kiểm tra quyền Admin hiện tại và tính hợp lệ của chữ ký token, đồng thời giới hạn thời gian hết hạn (TTL) của token giả lập tối đa từ 15-30 phút.

### 9.2. Bảo vệ Node Agent & eBPF Kernel Space
* **Sử dụng eBPF CO-RE (Compile Once - Run Everywhere):** Loại bỏ sự phụ thuộc vào các công cụ biên dịch (`clang`, `llvm`, kernel-headers) trên các Node Agent chạy thực tế. Mã nguồn eBPF được biên dịch sẵn thành file bytecode ELF ở môi trường CI/CD an toàn, giảm bề mặt tấn công trên máy chủ lọc.
* **Xác thực mTLS & Ký số Snapshot:** 
  * Thiết lập giao tiếp Control Plane <-> Node Agent qua HTTPS với xác thực hai chiều (mTLS).
  * Control Plane thực hiện ký số lên mỗi gói `PolicySnapshot` bằng thuật toán Ed25519 (khóa ký có độ dài tối thiểu 256-bit). Node Agent bắt buộc phải xác minh chữ ký thành công trước khi hoán đổi (atomic swap) các bảng Maps trên nhân Linux.
* **Xử lý ARP và Phòng vệ ARP Spoofing:** 
  * Cấu hình ARP tĩnh (Static ARP) cho các Gateway/Backend quan trọng để tránh phân giải động.
  * Node Agent liên tục giám sát sự thay đổi MAC trong bảng ARP của hệ điều hành. Nếu phát hiện thay đổi bất thường đối với IP Gateway, Node Agent sẽ giữ lại cấu hình MAC cũ trong thời gian ngắn, gửi cảnh báo khẩn cấp (Critical Alert) về Control Plane và yêu cầu Admin xác nhận thay vì tự động chấp nhận.
* **Tối ưu hóa Map eBPF & Tránh vượt giới hạn Verifier:**
  * Đặt kích thước giới hạn (Max Entries) lớn cho Map `rate_limit_stats` và chạy tiến trình dọn dẹp định kỳ cho các IP không hoạt động để tránh cạn kiệt tài nguyên Map.
  * Tránh duyệt tuần tự 256 rules trong XDP bằng cách tách biệt so khớp IP qua LPM Trie, Port/Protocol qua Hash Map và sử dụng cơ chế gọi đuôi (Tail Calls) để chia nhỏ chương trình eBPF nhằm tránh vượt giới hạn instruction của Verifier.

### 9.3. Phòng vệ Threat Intelligence & SSRF
* **Chặn SSRF & DNS Rebinding cho Ingestion Daemon:** 
  * HTTP Client thực hiện cào feed sẽ tự động phân giải DNS và loại bỏ mọi địa chỉ IP nội bộ, loopback, private và multicast (RFC1918, RFC1122, RFC5735).
  * Để ngăn chặn tấn công DNS Rebinding, client sau khi xác thực DNS sẽ **thực hiện kết nối HTTP trực tiếp đến địa chỉ IP đã phân giải và được kiểm tra an toàn**, đồng thời thiết lập tiêu đề `Host` (Host Header) trong HTTP Request bằng tên miền gốc của feed.
* **Sanity Checks & Rate Limits:** 
  * Giới hạn kích thước file tải từ Feeds (tối đa 10MB) và số lượng bản ghi tối đa trên mỗi feed (tối đa 50,000 IPs).
  * Lọc bỏ các dải IP đặc biệt (`0.0.0.0/0`, `127.0.0.0/8`, v.v.) khỏi kết quả nạp feed để tránh gây mất kết nối dịch vụ lõi.

### 9.4. Ghi vết thay đổi & Bảo vệ dữ liệu nhạy cảm
* **Mã hóa dữ liệu nhạy cảm:** Các thông tin nhạy cảm lưu trữ trong Database như Telegram Bot Token (`bot_token`) và credentials của các Threat Feeds phải được mã hóa đối xứng ở tầng ứng dụng (Application-Level Encryption) sử dụng thuật toán AES-256-GCM với khóa giải mã được quản lý ngoài Database (qua biến môi trường hoặc KMS). Dữ liệu này bắt buộc phải được che dấu bằng chuỗi `*****` khi xuất ra JSON API response.
* **Phòng chống SQL Injection trong ghi vết:** Sử dụng tham số hóa hoàn toàn (parameterized queries) hoặc hàm `set_config` an toàn khi gán các thiết lập session động (`SET LOCAL app.current_reason`, `SET LOCAL app.current_actor_id`) để triệt tiêu lỗ hổng SQL Injection từ đầu vào lý do thay đổi.
* **Mở rộng cơ chế ghi vết (Audit Trail):** Thiết lập trigger tự động ghi nhật ký thay đổi cho toàn bộ các bảng cấu hình nhạy cảm khác bao gồm `rules`, `whitelist`, `blacklist`, `telegram_configs` và `app_users` chứ không chỉ riêng bảng `services`.
* **Ràng buộc định dạng Token của Telegram:** Triển khai bộ lọc Regex kiểm tra định dạng Telegram Bot Token nghiêm ngặt (`^[0-9]+:[a-zA-Z0-9_-]+$`) trước khi lưu vào DB hoặc sử dụng để ngăn chặn HTTP request manipulation.