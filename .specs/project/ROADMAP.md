# Lộ trình Phát triển Dự án

**Cột mốc Hiện tại:** Milestone 1: Database & Core Control Plane  
**Trạng thái:** Planning

---

## Milestone 1: Database & Core Control Plane

**Mục tiêu:** Thiết lập cơ sở dữ liệu PostgreSQL, các chính sách bảo mật RLS, triggers xác thực quyền sở hữu IP của tenant và cung cấp API REST Core với phân quyền RBAC và cơ chế impersonation chỉ đọc.  
**Tiêu chí hoàn thành:** Khởi tạo thành công schema DB, chạy qua các unit tests/integration tests của lớp Control Plane liên quan đến phân quyền và RLS.

### Các Tính năng

**Xác thực & Phân quyền RBAC (Control Plane)** - PLANNED
- Cơ chế đăng ký, đăng nhập người dùng (sử dụng mã hóa Bcrypt và JWT).
- Middleware phân quyền RBAC cho Khách hàng (`RoleUser`) và Quản trị viên (`RoleAdmin`).
- Cơ chế sinh session token bằng CSPRNG và lưu trữ dưới dạng băm SHA-256 (`token_hash`) trong DB để tránh lộ lọt phiên làm việc.

**Quản lý Khách hàng & Impersonation (Control Plane & DB)** - PLANNED
- Bảng cơ sở dữ liệu `app_users`, `user_sessions`, và `tenant_ip_allocations` quản lý dải IP được cấp của khách hàng.
- Cơ chế giả lập phiên của khách hàng (`Admin View-User Session`) với token JWT có chứa thông tin user đích trong claim `view_owner_user_id` và giới hạn TTL tối đa 15-30 phút.
- Middleware chặn các phương thức thay đổi (POST, PUT, PATCH, DELETE) khi admin ở chế độ giả lập.

**Cô lập IP & Row-Level Security (Database Layer)** - PLANNED
- Kích hoạt Row-Level Security (RLS) trên các bảng cấu hình chính (`services`, `whitelist`, `rules`, `telegram_configs`).
- Viết trigger `check_tenant_ip_ownership` để kiểm tra mọi thao tác thay đổi IP/dải IP có thuộc quyền sở hữu của tenant trong `tenant_ip_allocations` hay không.
- Tạo chỉ mục GiST cho kiểu dữ liệu mạng `CIDR` để tối ưu hóa truy vấn mạng tốc độ cao ở lớp logic DB.

**Ghi vết Thay đổi tự động (Audit Trail)** - PLANNED
- Viết trigger DB tự động ghi lại nhật ký CRUD của tất cả các bảng cấu hình nhạy cảm (`services`, `rules`, `whitelist`, `blacklist`, `telegram_configs`, `app_users`) vào bảng `audit_logs`.
- Hỗ trợ ghi nhận tác nhân (`app.current_actor_id`) và lý do thay đổi (`app.current_reason`) truyền từ tầng API qua biến session động bằng cách sử dụng tham số hóa hoàn toàn chống SQL Injection.

---

## Milestone 2: eBPF/XDP Data Plane & Node Agent

**Mục tiêu:** Biên dịch và nạp chương trình eBPF/XDP lọc gói tin ở driver RX queue, đồng thời chạy Node Agent để đồng bộ chính sách thông qua cơ chế double-buffering không mất gói tin.

### Các Tính năng

**eBPF/XDP Core Engine (Data Plane)** - PLANNED
- Cấu trúc XDP Hook phân tích gói tin L3/L4 ngay tại card mạng WAN.
- Maps eBPF lưu trữ Whitelist, Blacklist, UDP ports, Custom Rules và rate limit statistics.
- Chuyển tiếp gói tin qua Device Map (`tx_devmap`) tới máy chủ backend.
- Đẩy sự kiện drop về không gian người dùng qua Perf Ring Buffer.

**Double-Buffering & Double Maps Swap (Node Agent)** - PLANNED
- Systemd daemon service chạy với quyền root trên Node Agent.
- Heartbeat loop báo cáo tải hệ thống, lưu lượng mạng và phiên bản chính sách định kỳ mỗi 5 giây.
- Cơ chế hoán đổi bộ đệm kép (A/B Map Swap) nguyên tử: ghi cấu hình mới vào map rảnh (inactive map), sau đó đổi giá trị slot trong `active_slot_map[0]` để tránh mất gói tin.

**Neighbor MAC Resolution & ARP Spoofing Detection (Node Agent)** - PLANNED
- Cơ chế ARP/Neighbor Discovery để lấy MAC của gateway kế tiếp tương ứng với cổng ra.
- Cơ chế Fail-Closed: chặn đường truyền bảo vệ khi không thể phân giải ARP.
- Giám sát thay đổi MAC bất thường trong bảng ARP để phát hiện ARP Spoofing và phát cảnh báo khẩn cấp.

---

## Milestone 3: Threat Intelligence Feeds & Telemetry Alerting

**Mục tiêu:** Cung cấp dịch vụ cào feed tự động, xử lý SSRF/DNS Rebinding, phát hiện xung đột địa chỉ IP và gửi cảnh báo Telegram thông minh.

### Các Tính năng

**Threat Intelligence Ingestion (Control Plane)** - PLANNED
- Bộ lập lịch Cron Task chạy ngầm cào feed IP xấu định cấu hình riêng cho từng nguồn.
- Cơ chế chặn SSRF và DNS Rebinding bằng cách kết nối trực tiếp đến IP phân giải và truyền Host Header.
- Ingestion Isolation: Mỗi feed chạy trong DB Transaction độc lập, tự động xóa dữ liệu cũ trước khi bulk insert.

**Phát hiện Xung đột IP (Control Plane & DB)** - PLANNED
- So khớp mạng tự động bằng toán tử mạng PostgreSQL giữa feed mới cào và whitelist của tenant.
- Tự động thêm bản ghi xung đột `feed_conflicts`.
- Ưu tiên Whitelist của tenant (nếu trạng thái unresolved/bypassed thì bỏ qua không chặn, blocked mới đưa vào blacklist của tenant).

**Telegram Alerting with Deduplication (Control Plane)** - PLANNED
- API tích hợp Telegram Bot gửi tin nhắn cảnh báo bảo mật định dạng HTML.
- Gộp trùng lặp cảnh báo (Deduplication) dựa trên `dedupe_key = severity:type:affected_service_id` trong vòng 60 giây để tránh spam API của Telegram.

---

## Milestone 4: Giao diện Dashboard UI

**Mục tiêu:** Hoàn thiện giao diện quản trị React phục vụ đầy đủ các chức năng theo dõi vận hành, cấu hình bộ lọc và cấu hình hệ thống.

### Các Tính năng

**Operation Panels** - PLANNED
- Màn hình Dashboard hiển thị biểu đồ PPS, BPS, connection rate realtime và trạng thái nạp chính sách trên từng Node Agent.
- Quản lý nhật ký sự cố Incidents và cấu hình Telegram Alert (chỉ dành cho Admin).
- Màn hình Events tra cứu audit log thay đổi hệ thống.

**Configuration Panels** - PLANNED
- Quản lý Services bảo vệ, Rules tường lửa tùy chỉnh, Whitelist và Blacklist (các IP từ Threat Feed hiển thị biểu tượng khóa không cho sửa đổi).
- Quản lý Reputation Feeds (chỉ Admin) có nút chạy đồng bộ thủ công và quản lý xung đột IP.
- Quản lý chặn cổng UDP.

**Setting Panels** - PLANNED
- Quản lý Snapshots chính sách (Backup và Restore cấu hình cũ).
- Quản lý danh sách Node Agent kết nối vào hệ thống.
- Quản lý người dùng và kích hoạt chế độ "View Config" giả lập chỉ đọc của Admin.

---

## Tương lai & Mở rộng

- Hỗ trợ IPv6 trong tất cả eBPF maps và RLS rules.
- Tự động hóa việc phân bổ dải IP (`tenant_ip_allocations`) tích hợp với các hệ thống quản lý địa chỉ IP (IPAM).
