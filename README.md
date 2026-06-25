# Anti-DDoS Scrubbing Gateway

Dự án chuyên dụng để bảo vệ hạ tầng máy chủ trước các cuộc tấn công DDoS ở
tầng mạng (L3) và tầng giao vận (L4), kết hợp xử lý gói tin tầng nhân Linux
(eBPF/XDP), bộ điều khiển trung tâm (Go) và giao diện React Dashboard.

Chi tiết về yêu cầu sản phẩm có thể tham khảo tại tài liệu
[PRD.md](file:///home/trannam/Documents/AntiDDos/PRD.md) và thông tin tổng quan
tại [PROJECT.md](file:///home/trannam/Documents/AntiDDos/.specs/project/PROJECT.md).

---

## 1. Yêu cầu hệ thống

Trước khi bắt đầu, hãy đảm bảo hệ thống của bạn đã cài đặt các công cụ sau:
- Linux kernel 5.15+ (Hỗ trợ eBPF CO-RE và XDP)
- Go 1.20+
- PostgreSQL 15+
- Node.js 18+ và npm
- Clang / LLVM (để biên dịch chương trình eBPF ở môi trường CI/CD)

---

## 2. Hướng dẫn từng bước chạy dự án

### Bước 1: Thiết lập cơ sở dữ liệu
1. Cài đặt extension `uuid-ossp` và tạo cơ sở dữ liệu PostgreSQL.
2. Chạy tệp SQL khởi tạo schema DDL (được định nghĩa trong
   [PRD.md](file:///home/trannam/Documents/AntiDDos/PRD.md#L129)).
3. Cấu hình biến môi trường kết nối cơ sở dữ liệu.

### Bước 2: Biên dịch chương trình eBPF/XDP
1. Điều hướng vào thư mục chứa mã nguồn eBPF.
2. Biên dịch mã nguồn C thành tệp bytecode ELF bằng cơ chế CO-RE.
3. Đảm bảo tệp ELF đầu ra được lưu đúng vị trí để Node Agent tải lên.

### Bước 3: Khởi chạy Go Control Plane
1. Cài đặt các thư viện phụ thuộc bằng lệnh:
   ```bash
   go mod tidy
   ```
2. Khởi chạy API Server:
   ```bash
   go run cmd/control/main.go
   ```
   API Server sẽ lắng nghe ở cổng mặc định `8080`.

### Bước 4: Khởi chạy Go Node Agent
1. Khởi chạy Node Agent dưới quyền `root` để có đủ thẩm quyền nạp eBPF:
   ```bash
   sudo ./bin/node-agent --config config.yaml
   ```
2. Giám sát nhật ký (logs) để xác nhận Agent gửi heartbeat thành công.

### Bước 5: Khởi chạy React Dashboard
1. Điều hướng vào thư mục dashboard:
   ```bash
   cd src/dashboard
   ```
2. Cài đặt dependencies và chạy môi trường dev:
   ```bash
   npm install && npm run dev
   ```

---

## 3. Các lệnh kiểm thử tự động

Sử dụng các lệnh `make` sau để chạy kiểm thử tự động toàn bộ hệ thống:

- **Kiểm thử giao diện front-end:**
  ```bash
  make ui-test
  ```
- **Xây dựng bản đóng gói front-end:**
  ```bash
  make ui-build
  ```
- **Kiểm thử tích hợp hệ thống cảnh báo & PostgreSQL:**
  ```bash
  make alerting-postgres-test
  ```
- **Kiểm thử phân quyền API & RBAC ở Control Plane:**
  ```bash
  go test ./internal/control -run 'RBAC|DashboardAPIIntegration|ControlCoreIntegration|Server'
  ```

---

## 4. Vai trò của các Agent Skill trong hoàn thiện dự án

Để hoàn thiện các cột mốc trong lộ trình phát triển tại
[.specs/project/ROADMAP.md](file:///home/trannam/Documents/AntiDDos/.specs/project/ROADMAP.md),
bạn cần sử dụng kết hợp các Agent Skill chuyên biệt sau:

### Cột mốc 1: Database & Core Control Plane
* **[technical-design-doc-creator](file:///home/trannam/Documents/AntiDDos/.agent/skills/technical-design-doc-creator/SKILL.md)**:
  Tạo tài liệu thiết kế chi tiết cho cơ chế *Row-Level Security (RLS)*,
  trigger `check_tenant_ip_ownership` và cơ chế giả lập Admin chỉ đọc.
* **[security-best-practices](file:///home/trannam/Documents/AntiDDos/.agent/skills/security-best-practices/SKILL.md)**:
  Đánh giá an toàn cho luồng xác thực JWT, mã hóa mật khẩu Bcrypt và
  cơ chế sinh token ngẫu nhiên an toàn bằng CSPRNG.

### Cột mốc 2: eBPF/XDP Data Plane & Node Agent
* **[codenavi](file:///home/trannam/Documents/AntiDDos/.agent/skills/codenavi/SKILL.md)**:
  Hỗ trợ định vị cấu trúc thư mục kernel space và đồng bộ hóa maps với
  không gian người dùng của Node Agent.
* **[technical-design-doc-creator](file:///home/trannam/Documents/AntiDDos/.agent/skills/technical-design-doc-creator/SKILL.md)**:
  Thiết kế logic hoán đổi bộ đệm kép nguyên tử (*Double-Buffering A/B Maps*)
  và thuật toán tự phân giải địa chỉ MAC của cổng ra.
* **[mermaid-studio](file:///home/trannam/Documents/AntiDDos/.agent/skills/mermaid-studio/SKILL.md)**:
  Vẽ sơ đồ luồng hoán đổi map và giải quyết neighbor mạng.

### Cột mốc 3: Threat Intelligence Feeds & Telemetry Alerting
* **[security-best-practices](file:///home/trannam/Documents/AntiDDos/.agent/skills/security-best-practices/SKILL.md)**:
  Thiết kế cơ chế chống SSRF và DNS Rebinding khi cào feed IP xấu từ bên ngoài.
  Mã hóa tĩnh (AES-256-GCM) đối với các thông tin cấu hình nhạy cảm.
* **[technical-design-doc-creator](file:///home/trannam/Documents/AntiDDos/.agent/skills/technical-design-doc-creator/SKILL.md)**:
  Xây dựng logic gộp và điều tiết cảnh báo Telegram (*Deduplication Throttling*).

### Cột mốc 4: Giao diện Dashboard UI
* **[react-best-practices](file:///home/trannam/Documents/AntiDDos/.agent/skills/react-best-practices/SKILL.md)**:
  Hướng dẫn xây dựng các component React hiển thị lưu lượng real-time mượt mà,
  tránh re-render thừa và tối ưu hóa hook trạng thái.
* **[perf-web-optimization](file:///home/trannam/Documents/AntiDDos/.agent/skills/perf-web-optimization/SKILL.md)**:
  Tối ưu dung lượng bundle, kích thước ảnh và tốc độ tải trang của Dashboard.
* **[playwright-skill](file:///home/trannam/Documents/AntiDDos/.agent/skills/playwright-skill/SKILL.md)**:
  Viết các ca kiểm thử tự động e2e để xác minh quyền truy cập giao diện,
  chế độ giả lập chỉ đọc và các chức năng CRUD dịch vụ bảo vệ.

### Quản lý và tài liệu hóa dự án xuyên suốt
* **[tlc-spec-driven](file:///home/trannam/Documents/AntiDDos/.agent/skills/tlc-spec-driven/SKILL.md)**:
  Sử dụng cho toàn bộ dự án để theo dõi tiến độ, tạo danh sách `task.md`
  và chuyển đổi giữa các pha Specify, Design, Tasks, Execute, và Verify.
* **[docs-writer](file:///home/trannam/Documents/AntiDDos/.agent/skills/docs-writer/SKILL.md)**:
  Viết hướng dẫn triển khai thực tế trên môi trường sản xuất và tài liệu hóa
  các điểm cuối API.
