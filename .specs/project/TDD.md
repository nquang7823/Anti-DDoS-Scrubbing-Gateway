# TÀI LIỆU THIẾT KẾ KỸ THUẬT (TECHNICAL DESIGN DOCUMENT - TDD)
## Dự án: Cổng Lọc và Giảm thiểu Tấn công DDoS (Anti-DDoS Scrubbing Gateway)

| Trường thông tin | Giá trị |
| :--- | :--- |
| **Tech Lead** | @TechLead |
| **Product Manager** | @ProductManager |
| **Nhóm Phát triển** | Core Network, Security Platform, Frontend Team |
| **Trạng thái** | Draft (Bản thảo) / In Review (Đang duyệt) |
| **Ngày tạo** | 2026-06-25 |
| **Cập nhật cuối** | 2026-06-25 |

---

## 1. Bối cảnh (Context)

Hệ thống ứng dụng và dịch vụ trực tuyến hiện nay đang đối mặt với các mối đe dọa tấn công từ chối dịch vụ phân tán (DDoS) ngày càng tinh vi và quy mô lớn. Đặc biệt, các cuộc tấn công volumetric ở tầng mạng (L3) và tầng giao vận (L4) như UDP floods, TCP SYN floods, ICMP floods có thể dễ dàng làm quá tải ngăn xếp mạng TCP/IP của hệ điều hành, làm cạn kiệt tài nguyên CPU và băng thông của máy chủ, dẫn tới gián đoạn dịch vụ nghiêm trọng.

Để bảo vệ hạ tầng máy chủ ứng dụng một cách tối ưu, dự án **Anti-DDoS Scrubbing Gateway** được xây dựng nhằm cung cấp giải pháp lọc và giảm thiểu tấn công với hiệu năng xử lý cực cao và độ trễ ở mức tối thiểu (vài nano-giây). Hệ thống kết hợp sức mạnh xử lý gói tin tầng nhân Linux thông qua công nghệ **eBPF/XDP** với bộ điều khiển trung tâm viết bằng **Go** và giao diện quản trị hiện đại sử dụng **React (Vite/Vanilla CSS)**.

Dự án này nằm trong miền nghiệp vụ an toàn thông tin (Security Platform) và quản trị hạ tầng mạng (Content Delivery & Network Management). Các đối tượng sử dụng chính bao gồm khách hàng doanh nghiệp (Tenant) cần bảo vệ dải IP dịch vụ của mình và các quản trị viên hệ thống (Admin) chịu trách nhiệm vận hành nền tảng và xử lý sự cố.

---

## 2. Tuyên bố Vấn đề & Động lực Phát triển (Problem Statement & Motivation)

### 2.1. Các vấn đề cần giải quyết
* **Quá tải CPU do xử lý ngăn xếp mạng hệ điều hành:** Khi có tấn công DDoS volumetric lớn, hệ điều hành tiêu tốn phần lớn tài nguyên CPU chỉ để xử lý ngắt mạng và duyệt qua ngăn xếp TCP/IP trước khi có thể thả gói tin (drop) ở tầng ứng dụng hoặc firewall thông thường (iptables). Điều này làm tê liệt máy chủ.
* **Thời gian gián đoạn và mất mát gói tin khi cập nhật cấu hình:** Các hệ thống lọc thông thường khi thay đổi luật (rules) hoặc danh sách chặn thường phải reload dịch vụ hoặc tải lại toàn bộ bảng cấu hình, gây ra độ trễ hoặc làm mất gói tin hợp lệ trong quá trình chuyển đổi.
* **Rủi ro cấu hình sai và lộ lọt dữ liệu giữa các khách hàng (Tenant Isolation):** Trong mô hình đa thuê bao (Multi-tenant), một khách hàng có thể vô tình hoặc cố ý cấu hình các luật chặn/cho phép ảnh hưởng đến dải IP của khách hàng khác. Việc quản lý phân quyền và kiểm soát phạm vi IP sở hữu là cực kỳ thử thách.
* **Nhiễu thông tin cảnh báo (Alert Fatigue):** Khi bị tấn công với tốc độ hàng triệu gói tin trên giây, nếu mỗi sự kiện drop đều kích hoạt cảnh báo, hệ thống cảnh báo sẽ làm tràn API Telegram hoặc các kênh liên lạc của quản trị viên (spamming), gây nhiễu và làm mất đi khả năng nhận diện các sự cố thực sự nghiêm trọng.

### 2.2. Tại sao cần thực hiện ngay bây giờ?
* **Động lực kỹ thuật:** Công nghệ eBPF/XDP trên nhân Linux hiện tại đã đủ chín muồi để cho phép can thiệp gói tin ngay tại trình điều khiển card mạng (driver RX queue). Việc ứng dụng eBPF CO-RE sẽ loại bỏ các phụ thuộc biên dịch phức tạp tại máy chủ thực thi (Node Agent).
* **Động lực kinh doanh:** Việc cung cấp một cổng lọc DDoS tự phục vụ (Self-service gateway) giúp giảm tải công việc vận hành thủ công cho đội ngũ kỹ thuật, tăng tính chủ động cho khách hàng và nâng cao độ an toàn cho toàn bộ hệ sinh thái dịch vụ.

### 2.3. Hệ quả nếu không giải quyết
* Tăng tích tụ nợ kỹ thuật (technical debt) khi liên tục phải vá víu hệ thống bằng các công cụ tường lửa truyền thống không hiệu quả.
* Rủi ro cao về việc vi phạm cam kết chất lượng dịch vụ (SLA) đối với khách hàng khi xảy ra tấn công DDoS.
* Nguy cơ rò rỉ hoặc cấu hình đè chéo IP giữa các tenant dẫn đến lỗ hổng bảo mật nghiêm trọng.

---

## 3. Phạm vi (Scope)

### 3.1. Trong phạm vi (In-Scope - MVP v1)
* **Lọc lưu lượng tấn công volumetric L3/L4:** Loại bỏ UDP floods, TCP SYN floods, ICMP floods, port scans và UDP reflection.
* **Lọc gói tin ở tầng driver mạng (XDP Hook):** Đính kèm chương trình eBPF trực tiếp vào WAN interface để tối ưu hiệu năng.
* **Định tuyến chuyển tiếp lưu lượng sạch (L2 Forwarding):** Sử dụng eBPF Device Map (`tx_devmap`) để đẩy gói tin sạch trực tiếp tới máy chủ bảo vệ phía sau mà không đi qua network stack của máy chủ lọc.
* **Đồng bộ IP danh tiếng xấu (Threat Intelligence Feeds):** Tự động tải danh sách IP xấu từ các nguồn toàn cầu theo chu kỳ Cron và xử lý xung đột với Whitelist của tenant.
* **Phân quyền và cô lập tài khoản (Tenant Isolation & RBAC):** Giới hạn quyền cấu hình của Khách hàng (`RoleUser`), Quản trị viên (`RoleAdmin`) và Node Agent (`Daemon`) đi kèm kiểm soát dải IP được cấp phép (`tenant_ip_allocations`).
* **Phiên giả lập an toàn của Admin (`Admin View-User Session`):** Cho phép Admin đăng nhập giả lập Dashboard của Khách hàng ở chế độ Chỉ đọc để hỗ trợ kỹ thuật.
* **Cơ chế hoán đổi A/B Map (Double-Buffering) nguyên tử:** Tránh mất gói tin và bất đồng bộ khi cập nhật chính sách.
* **Cảnh báo Telegram thông minh:** Tự động gộp cảnh báo trùng lặp và giới hạn tần suất trong 60 giây.

### 3.2. Ngoài phạm vi (Out-of-Scope)
* **SSL/TLS Termination:** Không thực hiện giải mã hoặc kết thúc các gói tin mã hóa SSL/TLS.
* **Lọc ứng dụng tầng 7 (Web Application Firewall - WAF):** Không phân tích sâu HTTP/HTTPS header, payload, cookie hoặc thực hiện chức năng reverse proxy tầng 7.

### 3.3. Các cân nhắc trong tương lai (V2+)
* Hỗ trợ cân bằng tải động (Dynamic Load Balancing) gói tin sạch sang cụm backend máy chủ.
* Hỗ trợ cụm máy chủ lọc Active-Active sử dụng giao thức định tuyến BGP Anycast.

---

## 4. Giải pháp Kỹ thuật (Technical Solution)

### 4.1. Kiến trúc Hệ thống Tổng quan (Component Architecture)

Hệ thống được chia thành 5 phân lớp vận hành biệt lập để đảm bảo tính module hóa, bảo mật và hiệu năng:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'edgeLabelBackground': '#ffffff', 'textColor': '#334155'}}}%%
flowchart TD
    subgraph managementPlane["Management Plane (Lớp Quản trị)"]
        Dashboard["React Dashboard UI"]
    end

    subgraph controlPlane["Control Plane (Lớp Điều khiển)"]
        ControlPlane["Go API Server"]
        PolicyCompiler["Policy Compiler"]
        AlertDispatcher["Incident & Alert Dispatcher"]
        ControlPlane --> PolicyCompiler
        ControlPlane --> AlertDispatcher
    end

    subgraph databaseLayer["Database Layer (Lớp Lưu trữ)"]
        DB[(PostgreSQL Database)]
    end

    subgraph nodePlane["Node Plane (Lớp Đệm Vận hành)"]
        Agent["Go Node Agent Daemon"]
    end

    subgraph dataPlane["Data Plane (Lớp Nhân Kernel)"]
        XDP["eBPF/XDP Program"]
        NIC["WAN Interface Card"]
        BackendNIC["Backend Link Interface"]
        XDP -->|Process Packets| NIC
    end

    %% Giao tiếp giữa các thành phần
    Dashboard -->|REST API Port 8080 / JWT| ControlPlane
    ControlPlane -->|Read/Write Port 5432| DB
    Agent -->|Poll Policy Snapshot / mTLS Port 8080| ControlPlane
    Agent -->|Systemd / Root / sysfs| XDP
    NIC -->|Ingress Packets| XDP
    XDP -->|XDP_DROP / Telemetry Event| Agent
    XDP -->|XDP_REDIRECT via tx_devmap| BackendNIC
```

#### Chi tiết các phân lớp:
1. **Management Plane (React UI):** Chạy trên trình duyệt của người dùng, giao tiếp với Control Plane qua REST API. Sử dụng Vanilla CSS để tối ưu hóa giao diện nhẹ nhàng và trực quan hóa dữ liệu PPS/BPS realtime.
2. **Control Plane (Go HTTP API):** Đóng vai trò bộ não trung tâm. Xử lý logic nghiệp vụ, phân quyền RBAC, quản lý phiên giả lập, biên dịch Snapshot chính sách thành JSON, và tiếp nhận sự kiện telemetry để bắn cảnh báo Telegram.
3. **Database Layer (PostgreSQL 15+):** Lưu trữ dữ liệu cấu hình và lịch sử. Tận dụng các tính năng mạng cao cấp của PostgreSQL như kiểu dữ liệu `CIDR` để so khớp IP và chỉ mục `GiST` để tăng tốc truy vấn mạng.
4. **Node Plane (Go Node Agent):** Chạy quyền root dưới dạng một Systemd service trên từng máy chủ lọc. Agent định kỳ lấy chính sách từ Control Plane qua mTLS, thực hiện nạp dữ liệu xuống các eBPF maps bằng cơ chế Double-Buffering và đọc các sự kiện drop từ perf ring buffer của nhân để gửi về Control Plane.
5. **Data Plane (eBPF/XDP Kernel Space):** Đính trực tiếp vào driver card mạng. Lọc gói tin ở mức cực kỳ thấp và thực hiện chuyển tiếp trực tiếp gói tin sạch ra card mạng kết nối tới máy chủ bảo vệ thông qua `tx_devmap`.

---

### 4.2. Luồng dữ liệu (Data Flow)

#### 4.2.1. Luồng xử lý gói tin (Data Path - Packet Processing)
Sơ đồ dưới đây thể hiện cách một gói tin đi qua eBPF/XDP Data Plane tại Kernel Space:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'edgeLabelBackground': '#ffffff', 'textColor': '#334155'}}}%%
flowchart TD
    Start([Nhận gói tin tại WAN NIC]) --> Hook[XDP Entry Hook]
    Hook --> Parse[Phân tích Ethernet / IP / Protocol Header]
    
    Parse --> ReadSlot{Đọc active_slot_map}
    ReadSlot -->|Active Slot = 0| MapSlot0[Truy vấn Map hệ 0]
    ReadSlot -->|Active Slot = 1| MapSlot1[Truy vấn Map hệ 1]

    MapSlot0 & MapSlot1 --> WhitelistQuery{Khớp IP Whitelist?}
    WhitelistQuery -->|Có| Pass([XDP_PASS: Đi tới Redirect Engine])
    
    WhitelistQuery -->|Không| BlacklistQuery{Khớp IP Blacklist?}
    BlacklistQuery -->|Có| DropBlacklist[Kiểm tra Expiry Time]
    DropBlacklist --> ExpiryCheck{Đã hết hạn?}
    ExpiryCheck -->|Không| DropAction([XDP_DROP: Bỏ gói tin])
    ExpiryCheck -->|Có| CustomRulesQuery
    
    BlacklistQuery -->|Không| CustomRulesQuery{Khớp Custom Rules?}
    CustomRulesQuery -->|Không| DefaultAction{Hành động mặc định}
    
    CustomRulesQuery -->|Có| MatchRule[Thực thi hành động của Rule]
    MatchRule --> RuleAction{Action là gì?}
    RuleAction -->|Drop| DropAction
    RuleAction -->|Accept| Pass
    RuleAction -->|Redirect| RedirectEngine[Redirect via tx_devmap]
    
    DefaultAction -->|Accept / Redirect| RedirectEngine
    DefaultAction -->|Drop| DropAction
    
    RedirectEngine --> RedirSuccess{Chuyển tiếp thành công?}
    RedirSuccess -->|Có| End([Gói tin gửi tới Backend])
    RedirSuccess -->|Không| DropAction
    
    DropAction --> PerfEvent[Gửi Telemetry Event về Agent qua perf ring buffer]
```

---

### 4.3. Đặc tả eBPF Maps (Kernel-Space Data Structures)

Chương trình eBPF định nghĩa các cấu trúc dữ liệu maps để lưu trữ trạng thái cấu hình lọc được đồng bộ từ Agent. Để hỗ trợ cập nhật nguyên tử, hầu hết các maps cấu hình đều được chia thành cặp song song (hậu tố `_0` và `_1`).

#### 1. Cấu trúc active_slot_map
```c
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} active_slot_map SEC(".maps");
```
* **Mục đích:** Lưu trữ slot hoạt động hiện tại (`0` hoặc `1`). Chương trình eBPF sẽ đọc map này ở đầu quy trình xử lý gói để quyết định truy vấn hệ maps nào.

#### 2. Cấu trúc lpm_key_v4 (Sử dụng cho Whitelist & Blacklist Map)
```c
struct lpm_key_v4 {
    __u32 prefixlen; // Độ dài prefix mạng (ví dụ: 24 cho /24)
    __u32 ip;        // IPv4 Address (Network Byte Order)
};
```

#### 3. Cấu trúc blacklist_value
```c
struct blacklist_value {
    __u8 source_type;  // 1 = Thủ công, 2 = Threat Feed
    __u64 expiry_time; // Thời gian hết hạn (nanoseconds lấy từ bpf_ktime_get_ns())
};
```

#### 4. Cấu trúc blacklist_map_0 & blacklist_map_1
```c
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, struct blacklist_value);
    __uint(max_entries, 100000); // Đủ lớn để chứa Threat Feeds
} blacklist_map_0 SEC(".maps"), blacklist_map_1 SEC(".maps");
```

#### 5. Cấu trúc custom_rule
```c
struct custom_rule {
    __u8 enabled;
    __u8 protocol;          // 6 = TCP, 17 = UDP, 0 = ANY
    __u32 src_ip;
    __u32 src_mask;
    __u32 dst_ip;
    __u32 dst_mask;
    __u16 src_port_min;
    __u16 src_port_max;
    __u16 dst_port_min;
    __u16 dst_port_max;
    __u8 tcp_flags_mask;
    __u8 tcp_flags_match;
    __u32 rate_limit_pps;
    __u64 rate_limit_bps;
    __u8 action;            // 0 = Drop, 1 = Accept, 2 = Redirect
    __u32 redirect_ifindex; // Cổng card mạng đầu ra
    unsigned char dest_mac[6]; // Địa chỉ MAC của Gateway kế tiếp
};
```

#### 6. Cấu trúc custom_rules_map_0 & custom_rules_map_1
```c
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);          // Chỉ mục từ 0 đến 255 (Độ ưu tiên)
    __type(value, struct custom_rule);
    __uint(max_entries, 256);
} custom_rules_map_0 SEC(".maps"), custom_rules_map_1 SEC(".maps");
```

#### 7. Cấu trúc xdp_drop_event (Đẩy về Agent qua perf buffer)
```c
struct xdp_drop_event {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u8 drop_reason; // 1 = Blacklist, 2 = UDP Port Block, 3 = Rule Drop, 4 = Rate Limit Drop
    __u32 rule_id;    // Chỉ số rule (nếu do custom rule kích hoạt)
};
```

---

### 4.4. Các Cơ chế Vận hành Đặc thù (Crucial Mechanisms)

#### 4.4.1. Cơ chế Hoán đổi Map A/B (Double-Buffering Map Swap)
Để cập nhật chính sách mà không làm gián đoạn dòng gói tin (zero packet loss) và tránh tình trạng chính sách bị cập nhật nửa chừng (race condition), Node Agent và Kernel sẽ phối hợp qua thuật toán sau:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'edgeLabelBackground': '#ffffff', 'textColor': '#334155'}}}%%
sequenceDiagram
    participant CP as Control Plane (Go)
    participant AG as Node Agent (Go)
    participant KM as active_slot_map (eBPF)
    participant M0 as Maps Hệ 0 (eBPF)
    participant M1 as Maps Hệ 1 (eBPF)

    CP->>AG: 1. Phát hành PolicySnapshot (Version X)
    AG->>KM: 2. Đọc giá trị slot hiện tại (ví dụ: đang là 0)
    Note over AG: Xác định slot rảnh là 1
    AG->>M1: 3. Xóa dữ liệu cũ và nạp cấu hình mới vào Maps Hệ 1
    Note over AG: Việc nạp dữ liệu diễn ra hoàn toàn an toàn,<br/>Kernel vẫn đang đọc từ Maps Hệ 0
    AG->>KM: 4. Ghi nguyên tử active_slot_map[0] = 1
    Note over KM: Chuyển đổi trạng thái chỉ trong 1 lệnh duy nhất
    Note over M1: Nhân Linux bắt đầu định tuyến gói tin theo Maps Hệ 1
    Note over AG: Đợi Grace Period (50ms - 100ms) để các<br/>gói tin đang xử lý dở ở Maps Hệ 0 kết thúc hoàn toàn
    AG->>M0: 5. Xóa dọn dẹp dữ liệu cũ trên Maps Hệ 0
```

> [!IMPORTANT]
> **Grace Period (Khoảng trễ đồng bộ):** Node Agent bắt buộc phải trì hoãn một khoảng thời gian (Grace Period, đề xuất 50-100ms) sau khi đổi active slot map trước khi tiến hành dọn dẹp hệ map cũ để đảm bảo không xảy ra race condition với các gói tin eBPF đang được xử lý song song trên các core CPU khác.


#### 4.4.2. Cơ chế phân giải ARP/Neighbor Discovery
Khi sử dụng hành động `Redirect` chuyển tiếp gói tin ra ngoài, chương trình eBPF/XDP cần biết chính xác địa chỉ MAC đích của gateway tiếp theo (`dest_mac`) ứng với cổng ra (`output_interface`). Do đó:
* **Node Agent** sẽ định kỳ thực hiện gửi truy vấn ARP hoặc tra cứu bảng ARP cache của hệ điều hành để tìm địa chỉ MAC tương ứng với IP gateway của interface cấu hình.
* Kết quả MAC phân giải thành công (`resolved_dst_mac`) sẽ được kiểm chứng với cấu hình hoặc cơ chế xác thực MAC trước khi điền vào cấu trúc rule nạp xuống eBPF map.
* **Chống ARP Spoofing (ARP Verification):** Hệ thống không tự động tin tưởng thay đổi MAC động. Nếu phát hiện thay đổi địa chỉ MAC mà không có cấu hình ARP tĩnh hoặc whitelist MAC tương ứng, hệ thống sẽ từ chối cập nhật tự động, giữ nguyên địa chỉ MAC cũ trong thời gian ngắn để kiểm chứng và gửi cảnh báo khẩn cấp.
* **Fail-Closed:** Nếu không thể phân giải được MAC (ví dụ gateway ngoại tuyến), Agent sẽ cấu hình quy tắc đó ở trạng thái khóa an toàn (Fail-Closed, drop gói tin chuyển tiếp) để tránh gói tin bị gửi vô định hướng hoặc chuyển hướng sai địa chỉ, đồng thời gửi cảnh báo về Control Plane.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'textColor': '#334155'}}}%%
flowchart TD
    Start([Định kỳ / Nhận cấu hình mới]) --> QueryARP[Gửi truy vấn ARP / Tra cứu ARP Cache]
    QueryARP --> CheckMAC{Phân giải thành công?}
    
    CheckMAC -->|Không| FailClosed[Kích hoạt Fail-Closed]
    FailClosed --> SetDrop[Cấu hình Rule Drop / Block]
    SetDrop --> LoadMaps[Nạp cấu hình xuống eBPF maps]
    SetDrop --> SendAlert[Gửi cảnh báo ARP thất bại về Control Plane]
    
    CheckMAC -->|Có| CompareMAC{MAC có thay đổi?}
    CompareMAC -->|Không| NormalProcess[Cập nhật resolved_dst_mac vào Custom Rule]
    NormalProcess --> LoadMaps
    
    CompareMAC -->|Có| ARPSpoofCheck{Có cấu hình ARP Tĩnh?}
    ARPSpoofCheck -->|Có| AlertSpoof[Gửi cảnh báo ARP Spoofing khẩn cấp]
    AlertSpoof --> KeepOld[Giữ nguyên MAC cũ trong thời gian ngắn]
    KeepOld --> WaitAdmin[Chờ Admin xác nhận]
    
    ARPSpoofCheck -->|Không| NormalProcess
```


#### 4.4.3. Thuật toán Gộp Cảnh báo Telegram & Throttling
Để chống spam tin nhắn cảnh báo lên Telegram Bot khi bị tấn công DDoS volumetric, lớp Control Plane sử dụng cơ chế gom cụm (Deduplication) dựa trên cơ sở dữ liệu:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'textColor': '#334155'}}}%%
flowchart TD
    Start([Nhận Telemetry Event từ Agent]) --> GenKey["Sinh khóa gộp Dedupe Key:<br/>'severity:type:affected_service_id'"]
    GenKey --> QueryDB{"Tìm alert trong DB có cùng Dedupe Key<br/>tạo trong vòng 60 giây qua?"}
    
    QueryDB -->|Tìm thấy| Found["Cập nhật tăng bộ đếm:<br/>dispatch_count = dispatch_count + 1"]
    Found --> UpdateMetadata["Cập nhật thông tin mới vào metadata JSONB"]
    UpdateMetadata --> NoSend([Kết thúc: Không gửi Telegram])
    
    QueryDB -->|Không tìm thấy| NotFound["Thêm mới alert vào DB<br/>dispatch_count = 1"]
    NotFound --> SendHTML["Định dạng tin nhắn HTML"]
    SendHTML --> SendTelegram([Gửi tin nhắn mới lên Telegram Bot])
```

#### 4.4.4. Giải quyết Xung đột Threat Feed & Whitelist
Khi hệ thống đồng bộ danh sách IP xấu từ Threat Intelligence Feeds toàn cầu, có khả năng một số IP hoặc dải IP trùng lặp với dải IP nằm trong danh sách tin cậy (Whitelist) của khách hàng hoặc dải IP hạ tầng hệ thống.
* **Quy trình xử lý:**
  1. Sau khi nạp IP từ Feed, hệ thống thực hiện quét phát hiện giao thoa mạng bằng toán tử mạng của PostgreSQL (`reputation_entries.cidr && whitelist.cidr`). 
     * *Tối ưu hóa hiệu năng:* Để tránh làm nghẽn Database do số lượng IP xấu khổng lồ, tác vụ so khớp giao thoa mạng được thực hiện bất đồng bộ (Asynchronous) theo batch hoặc sử dụng bảng tạm/materialized views.
  2. Nếu phát hiện trùng lặp, một bản ghi xung đột được tạo trong bảng `feed_conflicts` với trạng thái mặc định là `unresolved`.
  3. **Hệ thống Whitelist Hạ tầng Cứng (Hardcoded Infrastructure Whitelist):** Control Plane bắt buộc duy trì một danh sách các IP/Subnet hạ tầng thiết yếu (Control Plane, DNS, internal gateway, Node Agent). Mọi nỗ lực chặn các dải IP này từ Threat Feeds hay Blacklist thủ công đều bị loại bỏ tự động ở tầng biên dịch chính sách.
  4. Khi biên dịch Policy Snapshot cho khách hàng:
     * Nếu trạng thái xung đột là `unresolved` hoặc `bypassed`: Hệ thống tự động loại bỏ IP đó khỏi danh sách chặn gửi xuống Agent. **Whitelist của khách hàng luôn có độ ưu tiên cao nhất** để bảo toàn dịch vụ hợp lệ của họ.
     * Nếu trạng thái xung đột là `blocked` (do Admin ghi đè): Hệ thống giữ lại IP chặn đó trong blacklist gửi xuống Agent (trừ các IP thuộc Whitelist Hạ tầng Cứng).

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'textColor': '#334155'}}}%%
flowchart TD
    StartIngress([Đồng bộ Threat Feed hoàn tất]) --> DetectConflict[So khớp IP: reputation_entries.cidr && whitelist.cidr]
    DetectConflict --> IsOverlap{Phát hiện giao thoa?}
    
    IsOverlap -->|Có| CreateConflict["Tạo bản ghi feed_conflicts<br/>Trạng thái mặc định: unresolved"]
    IsOverlap -->|Không| EndIngress([Kết thúc nạp feed])
    CreateConflict --> EndIngress
    
    StartCompile([Biên dịch Policy Snapshot]) --> UnionList[Hợp nhất Blacklist thủ công & Threat Feed IP]
    UnionList --> CheckConflict{Trùng khớp với Whitelist của khách hàng?}
    
    CheckConflict -->|Không| KeepIP[Giữ IP trong Snapshot Blacklist]
    CheckConflict -->|Có| QueryStatus[Tra cứu trạng thái trong feed_conflicts]
    
    QueryStatus --> StatusDecision{Trạng thái là gì?}
    StatusDecision -->|unresolved / bypassed| WhitelistWins["Loại bỏ IP khỏi Blacklist gửi xuống Agent<br/>* Whitelist ưu tiên cao nhất *"]
    StatusDecision -->|blocked| AdminBlock[Giữ IP chặn trong Blacklist gửi xuống Agent]
    
    WhitelistWins & AdminBlock & KeepIP --> EndCompile([Snapshot hoàn thành])
```


---

### 4.5. REST API Endpoints (Control Plane Contracts)

Các API chính được phân quyền rõ ràng qua Middleware JWT. Dưới đây là các đặc tả API quan trọng:

#### 1. API Quản lý Cấu hình Dịch vụ (Services)
* **`GET /api/v1/services`**
  * Quyền hạn: `RoleUser` (chỉ xem của mình), `RoleAdmin` (xem toàn bộ hoặc giả lập).
  * Phản hồi: Danh sách các dịch vụ đang được bảo vệ.
* **`POST /api/v1/services`**
  * Quyền hạn: `RoleUser`, `RoleAdmin` (không cho phép token giả lập).
  * Yêu cầu Body:
    ```json
    {
      "name": "Web Application Server",
      "description": "Bảo vệ cụm Web chính",
      "backend_cidr": "203.0.113.10/32",
      "protocol": "TCP",
      "allowed_ports": [80, 443],
      "output_interface": "eth1",
      "criticality": "high",
      "protection_mode": "active",
      "reason": "Thêm mới dịch vụ phục vụ chiến dịch Marketing"
    }
    ```
  * Phản hồi: `201 Created` kèm thông tin dịch vụ và trigger tự động lưu audit log.

#### 2. API Biên dịch và Lấy Snapshot Chính sách (Dành cho Agent)
* **`GET /api/v1/agent/snapshot`**
  * Quyền hạn: `Daemon` (Xác thực bằng Node Token).
  * Phản hồi:
    ```json
    {
      "version": 142,
      "sha256": "8f3c3a...7a2",
      "signature": "ed25519_signature_hex...",
      "whitelist": [
        "198.51.100.0/24"
      ],
      "blacklist": [
        {"cidr": "192.0.2.1/32", "source_type": 1, "expiry_time": 0},
        {"cidr": "203.0.113.50/32", "source_type": 2, "expiry_time": 1719324500000000000}
      ],
      "udp_port_blocks": [1900, 5060],
      "rules": [
        {
          "priority": 10,
          "protocol": 17,
          "src_cidr": "0.0.0.0/0",
          "dst_cidr": "203.0.113.10/32",
          "dst_port_min": 80,
          "dst_port_max": 80,
          "action": 2,
          "redirect_ifindex": 3,
          "dest_mac": "00:50:56:ab:cd:ef"
        }
      ]
    }
    ```

#### 3. API Kích hoạt Phiên Giả lập (Admin Impersonation)
* **`POST /api/v1/admin/impersonate`**
  * Quyền hạn: Chỉ `RoleAdmin`.
  * Yêu cầu Body: `{"target_user_id": "uuid-cua-khach-hang", "reason": "Lý do giả lập hỗ trợ kỹ thuật"}`
  * Phản hồi: Sinh JWT Token mới chứa claim `view_owner_user_id`, `admin_user_id` (ID của Admin thực hiện) và cờ `is_impersonation: true`. Token này có thời hạn ngắn (tối đa 15 phút).
  * **Cơ chế ghi nhật ký (Impersonation Auditing):** Mỗi khi tạo phiên giả lập, hệ thống bắt buộc ghi lại một bản ghi log trong bảng `admin_impersonation_logs` (ghi vết admin, user bị giả lập, thời gian và lý do thực hiện).

---

## 5. Thiết kế Cơ sở Dữ liệu (Database Design)

Để đảm bảo tính nhất quán của thiết kế cơ sở dữ liệu đã nêu trong PRD, dưới đây là sơ đồ quan hệ thực thể (ERD) mô tả các bảng chính:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'edgeLabelBackground': '#ffffff', 'textColor': '#334155'}}}%%
erDiagram
    app_users ||--o{ tenant_ip_allocations : "sở hữu" %% }
    app_users ||--o{ user_sessions : "tạo" %% }
    app_users ||--o{ services : "cấu hình" %% }
    app_users ||--o{ whitelist : "cấu hình" %% }
    app_users ||--o{ blacklist : "chặn" %% }
    app_users ||--o{ rules : "thiết lập" %% }
    app_users ||--o{ udp_source_port_blocks : "chặn" %% }
    app_users ||--o{ policy_snapshots : "ký duyệt" %% }
    app_users ||--o{ telegram_configs : "cấu hình" %% }
    app_users ||--o{ alerts : "nhận" %% }
    app_users ||--o{ audit_logs : "thực hiện" %% }

    feed_sources ||--o{ feed_runs : "ghi nhận" %% }
    feed_sources ||--o{ reputation_entries : "chứa" %% }
    reputation_entries ||--o{ feed_conflicts : "gây ra" %% }
    whitelist ||--o{ feed_conflicts : "bị xung đột" %% }
    services ||--o{ alerts : "bị ảnh hưởng" %% }
```

### Các quy tắc thiết kế DB quan trọng:
1. **Ràng buộc kiểm tra sở hữu IP (check_tenant_ip_ownership):** Trước khi một bản ghi được chèn hoặc cập nhật vào các bảng `services`, `whitelist`, `blacklist`, hoặc `rules`, một Trigger ở mức Database sẽ truy vấn bảng `tenant_ip_allocations` để kiểm tra xem `cidr` mới có nằm trong dải IP đã cấp cho khách hàng hay không. Nếu không, giao dịch bị hủy bỏ (`RAISE EXCEPTION`), ngăn chặn triệt để cấu hình sai.
2. **Row-Level Security (RLS):** Tất cả các câu lệnh thao tác trên bảng cấu hình sẽ tự động được lọc theo `owner_user_id = app.current_actor_id` thông qua chính sách RLS của PostgreSQL để cô lập hoàn toàn dữ liệu giữa các khách hàng, ngay cả khi lập trình viên quên viết điều kiện `WHERE` ở tầng mã nguồn ứng dụng.
3. **Audit Trail độc lập:** Triggers `log_services_change` và `log_generic_change` tự động thu thập thông tin người dùng từ biến phiên động (`current_setting('app.current_actor_id')`) để ghi vết lịch sử thay đổi cấu hình vào bảng `audit_logs`.
   * *Bảo mật phiên giả lập:* Nếu phát hiện hành động bắt nguồn từ phiên giả lập (Token chứa `is_impersonation: true`), hệ thống ghi nhận `actor_id` là ID của Admin (`admin_user_id`) thay vì ghi đè bằng ID khách hàng bị giả lập, đảm bảo tính chống từ chối (non-repudiation).

---

## 6. Rủi ro & Biện pháp Khắc phục (Risks & Mitigation)

| Rủi ro kỹ thuật | Mức độ ảnh hưởng | Khả năng xảy ra | Biện pháp khắc phục |
| :--- | :--- | :--- | :--- |
| **Tràn bộ nhớ hoặc Verifier từ chối chương trình eBPF:** Do số lượng luật lọc quá nhiều hoặc logic phức tạp vượt giới hạn chỉ thị của nhân Linux. | Cao | Trung bình | Tách nhỏ logic bằng cơ chế Tail Calls, sử dụng LPM Trie để tìm kiếm IP với độ phức tạp $O(L)$ thay vì duyệt mảng tuyến tính $O(N)$. |
| **Bất đồng bộ hoặc Race Condition khi hoán đổi Map A/B:** Node Agent dọn dẹp Map cũ quá sớm gây xung đột với các luồng gói tin eBPF đang chạy song song trên các nhân CPU khác. | Cao | Trung bình | Áp dụng cơ chế **Double-Buffering A/B Map Swap** nguyên tử. Bắt buộc áp dụng **Grace Period trì hoãn từ 50-100ms** trước khi xóa dọn dẹp Map inactive cũ. |
| **Bị đầu độc ARP (ARP Spoofing) hoặc lỗi phân giải MAC:** Kẻ tấn công giả mạo Gateway để chặn dòng lưu lượng sạch hoặc Gateway gặp sự cố. | Cao | Trung bình | Node Agent liên tục theo dõi ARP cache kết hợp xác thực MAC. Nếu MAC thay đổi mà không cấu hình ARP Tĩnh, chặn áp dụng và báo động. Nếu phân giải thất bại hoàn toàn, áp dụng cơ chế **Fail-Closed** (drop gói tin) và cảnh báo. |
| **Spam cảnh báo hoặc tấn công API Control Plane gây DoS:** Khi bị tấn công volumetric với tần suất drop lớn hoặc spam API quản trị làm tràn kết nối DB. | Cao | Trung bình | Áp dụng thuật toán **Deduplication & Throttling** cho Telegram; đồng thời thiết lập **Rate Limiting Middleware** cho toàn bộ API Control Plane. |
| **Admin lạm dụng phiên giả lập hoặc lộ thông tin nhạy cảm:** Admin xem dữ liệu nhạy cảm hoặc giả mạo hành động khi giả lập khách hàng. | Cao | Thấp | Middleware API của Control Plane chặn cứng mọi thay đổi (POST/PUT/DELETE) với token giả lập. Token giả lập chứa cả `admin_user_id`, mọi phiên giả lập đều ghi log `admin_impersonation_logs` chi tiết. |
| **Đồng bộ Threat Feed khổng lồ gây nghẽn DB và tự chặn hạ tầng:** Threat Feed chứa hàng triệu dòng gây quá tải truy vấn và nguy cơ chứa IP của hệ thống. | Cao | Trung bình | So khớp CIDR bất đồng bộ theo batch. Duy trì danh sách **Whitelist Hạ tầng Cứng** không thể bị chặn bởi bất kỳ Threat Feed hay Blacklist nào. |

---

## 7. Kế hoạch Triển khai (Implementation Plan)

Kế hoạch triển khai dự án được chia làm 5 giai đoạn chính trong vòng 4 tuần:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'textColor': '#334155'}}}%%
gantt
    title Kế hoạch Triển khai dự án Anti-DDoS Scrubbing Gateway
    dateFormat  YYYY-MM-DD
    section Giai đoạn 1: Core & DB Setup
    Thiết lập cơ sở dữ liệu PostgreSQL (DDL, Triggers, RLS) :active, p1, 2026-06-26, 4d
    Biên dịch và thiết lập mã nguồn eBPF/XDP CO-RE ban đầu : p2, after p1, 4d
    section Giai đoạn 2: Node Agent & Data Plane
    Phát triển Node Agent Daemon (Double-buffering & ARP Resolver) : p3, after p2, 5d
    Tích hợp mTLS giữa Control Plane và Node Agent : p4, after p3, 3d
    section Giai đoạn 3: Control Plane APIs
    Xây dựng HTTP API, JWT, RBAC & Admin Impersonation Middleware : p5, after p4, 5d
    Xây dựng cơ chế biên dịch Snapshot chính sách & ký số Ed25519 : p6, after p5, 4d
    section Giai đoạn 4: Management & Frontend
    Phát triển Dashboard React (Vite & Vanilla CSS) : p7, after p6, 5d
    Tích hợp biểu đồ PPS/BPS realtime & Quản trị Snapshots/Rules : p8, after p7, 4d
    section Giai đoạn 5: Testing & Deployment
    Kiểm thử tích hợp, Load test hệ thống lọc và Rollout thử nghiệm : p9, after p8, 5d
```

### Chi tiết các công việc chính:
* **Tuần 1 (Giai đoạn 1 & 2):** Cấu hình toàn bộ cấu trúc DB PostgreSQL bao gồm RLS policies và Audit triggers. Viết chương trình eBPF/XDP C code cơ bản hỗ trợ LPM Trie và các Maps.
* **Tuần 2 (Giai đoạn 2 & 3):** Hoàn thiện Go Node Agent chạy quyền root. Hiện thực hóa logic ghi đệm kép (Double-Buffering) và đọc sự kiện drop từ perf ring buffer. Thiết lập cấu hình mTLS.
* **Tuần 3 (Giai đoạn 3 & 4):** Xây dựng các API REST ở Control Plane. Thiết lập hệ thống mã hóa tĩnh AES-256-GCM cho các token nhạy cảm. Viết bộ lập lịch đồng bộ Threat Feeds và kiểm tra xung đột IP.
* **Tuần 4 (Giai đoạn 4 & 5):** Phát triển giao diện Dashboard React. Tiến hành chạy kiểm thử tích hợp (integration tests) và đo đạc hiệu năng lọc (load test) với các công cụ sinh lưu lượng mạng.

---

## 8. Xem xét An ninh & Bảo mật (Security Considerations)

Hệ thống bảo vệ DDoS là một mục tiêu tấn công trọng điểm, do đó an ninh thiết kế phải được đặt lên hàng đầu:

### 8.1. Bảo mật dữ liệu tĩnh (Encryption at Rest)
* Các thông tin nhạy cảm lưu trong Database như `bot_token` của Telegram và credentials của Threat Feeds bắt buộc phải được mã hóa đối xứng bằng thuật toán **AES-256-GCM** ở tầng ứng dụng (Go API Server) trước khi ghi vào cơ sở dữ liệu.
* **Quản lý IV & Khóa:** Mỗi lần thực hiện mã hóa, ứng dụng bắt buộc phải tạo một Vector khởi tạo (Initialization Vector - IV/Nonce) ngẫu nhiên 12-byte bằng bộ sinh số ngẫu nhiên an toàn `crypto/rand` của Go. IV được lưu trữ đi kèm với bản mã trong DB để ngăn chặn tấn công tái sử dụng luồng khóa (key stream reuse). Có cơ chế xoay vòng khóa (key rotation) định kỳ.
* Khóa mã hóa được cấu hình qua biến môi trường của hệ thống và tuyệt đối không được ghi vết hoặc hiển thị ra log. Các API phản hồi thông tin cấu hình này ra Dashboard phải che dấu bằng chuỗi ký tự ẩn (`*****`).

### 8.2. Bảo mật truyền tải dữ liệu & Xác thực Node (Security in Transit & Node Auth)
* Giao tiếp giữa Control Plane và Node Agent bắt buộc phải đi qua giao thức **mTLS (Mutual TLS)** sử dụng chứng chỉ số được cấp phát nội bộ để đảm bảo cả hai bên đều xác thực được danh tính của nhau, ngăn chặn tấn công giả mạo (Man-in-the-Middle).
* **Định danh qua Client Cert:** Control Plane trích xuất thông tin định danh Common Name (CN) từ Client Certificate trong kết nối mTLS để thực hiện phân quyền và chứng thực thực thể cho Node Agent tương ứng, tránh việc phụ thuộc hoàn toàn vào Token tĩnh được lưu trên ổ đĩa của Node. Nếu có sử dụng Node Token bổ sung, file chứa token trên Agent phải được phân quyền giới hạn nghiêm ngặt (`0400` hoặc `0600`) chỉ cho phép tài khoản `root` đọc.
* Giao tiếp giữa Dashboard và Control Plane bắt buộc sử dụng HTTPS / TLS 1.3.

### 8.3. eBPF Security & Isolation
* Mã nguồn eBPF được biên dịch sẵn tại môi trường CI/CD an toàn theo định dạng **CO-RE (Compile Once - Run Everywhere)** để tránh việc cài đặt các công cụ biên dịch như `clang`, `llvm` và bộ nhân header trên Node Agent chạy thực tế, giúp giảm thiểu bề mặt tấn công.
* Node Agent chạy dưới quyền `root` để quản lý eBPF Maps nhưng giao tiếp với bên ngoài chỉ thông qua các cổng mạng nội bộ được giới hạn nghiêm ngặt.

### 8.4. Bảo vệ phiên giả lập của Admin
* Phiên giả lập (`Admin View-User Session`) sinh ra một JWT Token đặc biệt có chứa claim `view_owner_user_id`, `admin_user_id` (định danh Admin thực sự) và cờ `is_impersonation: true`.
* **Middlewares kiểm tra an toàn:** Lớp Middleware tại Go API Server sẽ chặn tất cả các yêu cầu thay đổi trạng thái (POST, PUT, PATCH, DELETE) nếu phát hiện token có chứa cờ giả lập, trả về lỗi `403 Forbidden` ngay lập tức.
* **Audit Trail chặt chẽ:** Tất cả các truy cập đọc (GET) hoặc hành vi khởi tạo phiên giả lập đều được lưu trữ vết cụ thể trong bảng `admin_impersonation_logs` để ngăn chặn việc xem trộm thông tin của khách hàng mà không có lý do/không được kiểm soát.
* **Hạn chế thời gian:** Token giả lập có thời gian hết hạn (TTL) rất ngắn, tối đa là 15 phút.

### 8.5. Giới hạn tần suất truy cập API Control Plane (API Rate Limiting)
* Tích hợp Middleware giới hạn tần suất truy cập (Rate Limiting) trên tất cả các REST API Endpoints của Control Plane để ngăn chặn các cuộc tấn công DoS/brute-force nhắm vào lớp quản trị trong lúc hệ thống đang chịu tải cao bởi tấn công DDoS ở Data Plane.
* Giới hạn tần suất chặt chẽ đối với các API tốn tài nguyên xử lý như `/api/v1/admin/impersonate` và `/api/v1/agent/snapshot`.

### 8.6. Phòng chống độc hại từ nguồn cấp ngoài (Threat Feed & Blacklist Sanitization)
* Duy trì một danh sách **Whitelist Hạ tầng Cứng (Hardcoded Infrastructure Whitelist)** bao gồm IP của các API Control Plane, máy chủ DNS, Router, và các IP Node Agent. Bộ lập lịch Policy Compiler sẽ tự động lọc bỏ các IP này khỏi bất kỳ danh sách chặn nào để đảm bảo hệ thống không bao giờ tự chặn chính mình.
* Việc kiểm tra xung đột CIDR giữa Threat Feed và Whitelist của Tenant được thiết kế bất đồng bộ để tránh gây nghẽn Database.

---

## 9. Chiến lược Kiểm thử (Testing Strategy)

Hệ thống yêu cầu các lớp kiểm thử đa tầng để đảm bảo tính ổn định của mã nguồn và tính chính xác của các thuật toán lọc:

### 9.1. Kiểm thử Tự động (Automated Tests)
* **Unit Tests (Kiểm thử đơn vị):** Viết cho các Go services tại Control Plane (xử lý logic, kiểm tra JWT, RBAC) và Node Agent (logic xử lý double-buffering, parser IP).
  * Lệnh chạy: `go test ./internal/control -run 'RBAC|DashboardAPIIntegration|ControlCoreIntegration|Server'`
* **Integration Tests (Kiểm thử tích hợp):** Kiểm thử tích hợp kết nối cơ sở dữ liệu, đảm bảo RLS hoạt động chuẩn xác và kiểm tra luồng cảnh báo.
  * Lệnh chạy: `make alerting-postgres-test`
* **Frontend Tests (Kiểm thử giao diện):** Sử dụng các thư viện kiểm thử UI để đảm bảo Dashboard hoạt động mượt mà.
  * Lệnh chạy: `make ui-test`
* **E2E Tests (Kiểm thử đầu-cuối):** Sử dụng Playwright để mô phỏng luồng đăng nhập, cấu hình dịch vụ, và giả lập thao tác của Admin.

### 9.2. Kiểm thử Tải mạng & Hiệu năng (Load & Performance Testing)
* Sử dụng công cụ sinh lưu lượng mạng (Traffic Generator) gửi các gói tin tấn công mô phỏng (TCP SYN flood, UDP flood) trực tiếp vào WAN Interface của máy chủ lọc.
* Kiểm tra tỷ lệ drop gói tin tấn công và đo đạc độ trễ xử lý gói tin sạch. Chỉ số mục tiêu là xử lý gói tin trong vòng vài chục nano-giây và không làm rớt gói tin sạch khi tải đạt ngưỡng 10Gbps+.

---

## 10. Giám sát & Cảnh báo (Monitoring & Observability)

Hệ thống tích hợp các cơ chế giám sát toàn diện để nhanh chóng phát hiện các bất thường trong vận hành:

### 10.1. Chỉ số đo đạc chính (Core Metrics)
* **Thông số card mạng (Interface Metrics):** Bps (Bits per second), Pps (Packets per second) trên card mạng WAN và LAN đầu ra.
* **Thông số eBPF (Data Plane Metrics):** Tần suất drop theo từng nguyên nhân (Blacklist, UDP Source Port, Custom Rules), số lượng byte và gói tin bị drop.
* **Thông số Node Agent (Node Health Metrics):** CPU usage, Memory usage, trạng thái kết nối tới Control Plane, và thời gian trễ của nhịp đập trái tim (Heartbeat delay).
* **Thông số Database (Database Metrics):** Số lượng kết nối hoạt động, thời gian thực thi các câu lệnh truy vấn mạng.

### 10.2. Hệ thống Cảnh báo sự cố (Alerting)
* **Cảnh báo qua Telegram:** Các sự kiện drop vượt ngưỡng cấu hình (ví dụ: > 10,000 pps drop trên một dịch vụ) sẽ kích hoạt cảnh báo gửi tới quản trị viên hoặc khách hàng thông qua Telegram Bot.
* **Phân loại mức độ nghiêm trọng:**
  * `Low` (Thấp): Có dấu hiệu quét cổng hoặc lưu lượng tăng nhẹ dưới ngưỡng.
  * `Medium` (Trung bình): Lưu lượng tấn công nhỏ được chặn thành công, dịch vụ hoạt động bình thường.
  * `High` (Cao): Tấn công quy mô lớn, tài nguyên máy chủ lọc bắt đầu tăng cao.
  * `Critical` (Nghiêm trọng): Xảy ra sự cố mất kết nối Node Agent, hoặc gateway không phân giải được ARP (Fail-Closed).

---

## 11. Kế hoạch Rollback (Rollback Plan)

Khi triển khai các bản cập nhật phần mềm hoặc cập nhật cấu hình mạng lớn, nếu xảy ra sự cố nghiêm trọng, hệ thống cần có quy trình khôi phục nhanh chóng:

### 11.1. Điều kiện kích hoạt Rollback (Rollback Triggers)
* Tỷ lệ gói tin hợp lệ bị rớt đột ngột tăng cao (> 1% gói tin sạch bị drop nhầm).
* Node Agent mất kết nối hoàn toàn với Control Plane sau khi cập nhật phiên bản mới.
* Chương trình eBPF/XDP gây ra lỗi hoảng loạn nhân hệ điều hành (Kernel Panic) hoặc làm treo card mạng vật lý.
* Lỗi di chuyển dữ liệu (migration) làm hỏng tính toàn vẹn của dữ liệu cấu hình.

### 11.2. Các bước thực hiện Rollback nhanh (< 5 phút)
1. **Khôi phục cấu hình qua Snapshots:** Nếu sự cố do cấu hình chính sách sai, sử dụng tính năng `Restore Snapshot` trên Dashboard để khôi phục phiên bản cấu hình ổn định gần nhất. Agent sẽ tự động kéo snapshot cũ và thực hiện Double-Buffering swap để quay lại trạng thái cũ.
2. **Hạ cấp phiên bản mã nguồn eBPF/Agent:**
   * Sử dụng kịch bản triển khai để nhanh chóng nạp lại file bytecode ELF eBPF cũ ổn định.
   * Restart dịch vụ Systemd của Node Agent để áp dụng phiên bản cũ.
3. **Phục hồi Database (nếu lỗi migration):**
   * Chạy câu lệnh down migration tương ứng để đảo ngược các thay đổi cấu trúc bảng.
   * Trong trường hợp xấu nhất, khôi phục lại dữ liệu từ bản sao lưu tự động trước thời điểm cập nhật.

---

## 12. Chỉ số Thành công (Success Metrics)

Hệ thống được coi là vận hành thành công nếu đạt được các chỉ số sau trong môi trường Production:

| Tên chỉ số | Trạng thái hiện tại | Mục tiêu hướng tới | Phương thức đo lường |
| :--- | :--- | :--- | :--- |
| **Độ trễ xử lý gói tin sạch** | Chưa đo đạc | $< 100$ nano-giây / gói tin | Đo trực tiếp trong mã eBPF bằng `bpf_ktime_get_ns()` |
| **Tỷ lệ mất gói tin hợp lệ** | N/A | $0\%$ khi tải dưới 10Gbps | Đo đạc lưu lượng đầu vào và đầu ra của card mạng sạch |
| **Thời gian cập nhật chính sách** | N/A | $< 500$ mili-giây từ Dashboard xuống Kernel | Ghi log mốc thời gian từ API Control Plane đến khi Agent hoàn tất swap map |
| **Tỷ lệ chặn chính xác IP Feeds** | N/A | $> 99.9\%$ | Kiểm thử so khớp tự động giữa dải IP xấu và danh sách chặn thực tế |
| **Thời gian khôi phục sự cố** | N/A | $< 5$ phút khi xảy ra lỗi cấu hình | Diễn tập khôi phục snapshot cấu hình cũ |

---

## 13. Thuật ngữ & Từ viết tắt (Glossary)

* **eBPF (Extended Berkeley Packet Filter):** Công nghệ cho phép chạy các chương trình bytecode an toàn bên trong nhân Linux mà không cần thay đổi mã nguồn nhân hoặc nạp thêm kernel module.
* **XDP (eXpress Data Path):** Một framework hiệu năng cao đi kèm eBPF, cho phép xử lý gói tin tại tầng driver mạng ngay khi gói tin vừa được nhận từ card mạng vật lý.
* **CO-RE (Compile Once - Run Everywhere):** Cơ chế giúp chương trình eBPF biên dịch một lần có thể chạy trên nhiều phiên bản nhân Linux khác nhau nhờ vào thông tin định dạng BTF.
* **LPM Trie (Longest Prefix Match Trie):** Cấu trúc dữ liệu dạng cây giúp tìm kiếm địa chỉ IP khớp với dải CIDR dài nhất một cách nhanh chóng.
* **RLS (Row-Level Security):** Tính năng bảo mật ở mức dòng trong cơ sở dữ liệu PostgreSQL, tự động giới hạn các dòng dữ liệu mà người dùng được phép truy cập.
* **mTLS (Mutual TLS):** Giao thức bảo mật TLS yêu cầu cả máy khách (Client) và máy chủ (Server) đều phải xuất trình chứng chỉ số để xác thực lẫn nhau.
* **Fail-Closed (Đóng an toàn):** Triết lý thiết kế hệ thống mạng khi gặp sự cố nghiêm trọng sẽ tự động ngắt kết nối để ngăn chặn các rủi ro bảo mật lớn hơn.

---

## 14. Các giải pháp thay thế đã cân nhắc (Alternatives Considered)

### 14.1. Sử dụng iptables / nftables thông thường
* **Ưu điểm:** Dễ cấu hình, có sẵn trên hầu hết các bản phân phối Linux, không yêu cầu viết mã nguồn C/eBPF phức tạp.
* **Nhược điểm:** Hiệu năng lọc kém khi gặp tấn công DDoS volumetric lớn do gói tin phải đi qua quá nhiều bước xử lý trong network stack của hệ điều hành, làm cạn kiệt CPU nhanh chóng.
* **Lý do không chọn:** Không đáp ứng được yêu cầu lọc tốc độ cao $10Gbps+$ và độ trễ nano-giây.

### 14.2. Sử dụng DPDK (Data Plane Development Kit)
* **Ưu điểm:** Hiệu năng cực kỳ vượt trội, chạy hoàn toàn ở User Space, bỏ qua hoàn toàn nhân Linux để truy cập trực tiếp vào card mạng vật lý.
* **Nhược điểm:** DPDK chiếm dụng độc quyền card mạng (phải thay thế driver Linux chuẩn), đòi hỏi tài nguyên CPU chạy vòng lặp vô hạn (polling mode driver), cấu hình và lập trình vô cùng phức tạp.
* **Lý do không chọn:** Làm mất đi khả năng sử dụng các tính năng mạng tiêu chuẩn của Linux trên máy chủ lọc và đòi hỏi chi phí vận hành, phần cứng quá cao so với giải pháp eBPF/XDP.
