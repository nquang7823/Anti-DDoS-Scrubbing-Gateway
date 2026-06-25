# Anti-DDoS Scrubbing Gateway

**Tầm nhìn:** Anti-DDoS Scrubbing Gateway là một nền tảng chuyên dụng bảo vệ hạ tầng máy chủ ứng dụng trước các cuộc tấn công từ chối dịch vụ phân tán (DDoS) ở tầng mạng (L3) và tầng giao vận (L4) với hiệu năng xử lý cực cao và độ trễ tối thiểu.
**Đối tượng sử dụng:** Các nhà quản trị hạ tầng mạng, doanh nghiệp tự vận hành cụm máy chủ ứng dụng hoặc các nhà cung cấp dịch vụ hosting cần bảo vệ dải địa chỉ IP của khách hàng.
**Vấn đề giải quyết:** Loại bỏ lưu lượng tấn công volumetric L3/L4 ngay tại trình điều khiển card mạng (XDP hook) trước khi đi vào hệ điều hành nhằm bảo toàn tài nguyên CPU, đồng thời cô lập và bảo vệ chính sách cấu hình theo từng khách hàng riêng biệt (Tenant Isolation).

## Mục tiêu

- **Hiệu năng cực cao:** Lọc gói tin trong vài nano-giây, cho phép xử lý đường truyền tốc độ 10Gbps+ trên các dòng card mạng phổ thông mà không gây nghẽn hàng đợi mạng.
- **Tính sẵn sàng và Cập nhật tức thời:** Cơ chế hoán đổi chính sách Double-Buffering (Map A/B Swap) đảm bảo cập nhật cấu hình nguyên tử mà không làm mất gói tin (zero packet loss).
- **Cô lập bảo mật tuyệt đối:** Áp dụng Row-Level Security (RLS) ở mức Database kết hợp với kiểm tra sở hữu mạng con (CIDR Allocation) của tenant để ngăn chặn việc cấu hình sai hoặc giả mạo IP.
- **Hạn chế nhiễu cảnh báo:** Tích hợp cảnh báo Telegram tự động với cơ chế gộp và giới hạn tần suất (deduplication & throttling) trong vòng 60 giây để tránh spam API.

## Ngăn xếp Công nghệ

**Cốt lõi (Core):**
- **Data Plane (Lớp Dữ liệu):** Linux eBPF/XDP (Ngôn ngữ C, biên dịch theo cơ chế CO-RE và định dạng BTF).
- **Node Plane (Lớp Node Agent):** Ngôn ngữ Go (Systemd Daemon Service chạy quyền root để quản lý maps và phân giải MAC/ARP).
- **Control Plane (Lớp Điều khiển):** Ngôn ngữ Go (Sử dụng HTTP Server tiêu chuẩn, JWT Auth, Bcrypt, Policy Compiler).
- **Management Plane (Lớp Dashboard):** React (Vite, CSS nguyên bản - Vanilla CSS).
- **Database Layer (Cơ sở dữ liệu):** PostgreSQL 15+ (Sử dụng kiểu dữ liệu mạng `CIDR`, chỉ mục `GiST` và chính sách bảo mật dòng `RLS`).

**Thư viện chính (Key Dependencies):**
- Thư viện eBPF CO-RE (`libbpf` và BTF headers).
- Thư viện ký số Ed25519 (trong thư viện chuẩn Go `crypto/ed25519`) để ký số Snapshot chính sách gửi xuống Node Agent.
- Thuật toán AES-256-GCM (trong `crypto/aes` và `crypto/cipher`) để mã hóa Telegram Bot Token và Threat Feed Credentials ở mức cơ sở dữ liệu tĩnh.
- Giao thức HTTPS / mTLS để thiết lập kết nối bảo mật giữa Control Plane và Node Agent.

## Phạm vi (Scope)

**Phiên bản v1 bao gồm:**
- Nhận diện và lọc các loại tấn công volumetric phổ biến: UDP floods, TCP SYN floods, ICMP floods, port scans, UDP reflection (chặn cổng nguồn UDP).
- Lọc gói tin ở driver card mạng (XDP hook) và định tuyến chuyển tiếp gói tin sạch ra cổng mạng backend thông qua eBPF Device Map (`tx_devmap`).
- Tự động đồng bộ và nạp danh sách địa chỉ IP xấu toàn cầu (Threat Intelligence Feeds) có cơ chế phát hiện và giải quyết xung đột với Whitelist của từng khách hàng.
- Quản lý phân quyền dựa trên vai trò (RBAC) với ba vai trò chính: Khách hàng (`RoleUser`), Quản trị viên (`RoleAdmin`), và Node Agent (`Daemon`).
- Giao diện Dashboard React hiển thị biểu đồ đo đạc lưu lượng PPS/BPS realtime, nhật ký sự kiện drop, kiểm soát chính sách (Rules, Whitelist, Blacklist, UDP ports, Snapshots).
- Cơ chế giả lập giao diện chỉ đọc của Admin (`Admin View-User Session`) hỗ trợ kỹ thuật an toàn.

**Nằm ngoài phạm vi (Out-of-Scope):**
- Giải mã gói tin bảo mật SSL/TLS và kết thúc giao thức (SSL Termination).
- Lọc và phân tích sâu ứng dụng tầng 7 (Web Application Firewall - WAF, phân tích HTTP/S header hoặc payload, reverse proxy ứng dụng L7).

## Ràng buộc (Constraints)

- **Ràng buộc Hiệu năng:** Mỗi gói tin chỉ có tối đa vài chục nano-giây để xử lý trong eBPF/XDP. Do đó, chương trình eBPF không thể duyệt tuần tự quá nhiều luật, mà phải kết hợp LPM Trie cho IP và Hash Map cho Protocol/Port, chia nhỏ bằng Tail Calls để tránh vượt giới hạn chỉ thị (Verifier limit).
- **Ràng buộc Sở hữu IP:** Tenant chỉ được phép cấu hình bảo vệ cho các IP hoặc dải mạng thuộc dải IP được cấp trước đó trong bảng `tenant_ip_allocations`.
- **Ràng buộc Đóng An toàn (Fail-Closed):** Khi Node Agent không thể phân giải ARP địa chỉ MAC của gateway tiếp theo để chuyển tiếp gói tin sạch, chương trình eBPF phải chặn hoàn toàn lưu lượng (Fail-Closed) thay vị để định tuyến sai hướng gây lộ lọt thông tin.
- **Ràng buộc Mã hóa dữ liệu:** Token Telegram và feed credentials lưu trữ trong Database phải được mã hóa tĩnh (AES-256-GCM), đồng thời tự động ẩn (`*****`) khi xuất dữ liệu ra JSON API response hoặc Audit logs.
