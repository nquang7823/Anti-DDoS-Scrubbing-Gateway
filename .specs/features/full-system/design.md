# Anti-DDoS Scrubbing Gateway — Full System Design

**Spec**: `.specs/project/PROJECT.md`, `.specs/project/TDD.md`, `PRD.md`  
**Status**: Draft  

---

## Architecture Overview

Hệ thống Anti-DDoS Scrubbing Gateway được thiết kế theo kiến trúc **5 lớp vận hành biệt lập (5-Layer Operational Architecture)** để đảm bảo tính module hóa, bảo mật chiều sâu (defense-in-depth), và hiệu năng tối đa. Mỗi lớp chạy trong ngữ cảnh phần cứng/phần mềm khác nhau và giao tiếp qua các giao thức được ký số và mã hóa.

```mermaid
graph TD
    subgraph L5["Layer 5: Management Plane"]
        UI["React Dashboard<br/>(Vite + Vanilla CSS)"]
    end

    subgraph L4["Layer 4: Control Plane"]
        API["Go HTTP API Server"]
        PC["Policy Compiler"]
        AD["Alert Dispatcher"]
        FI["Feed Ingestion Scheduler"]
        API --> PC
        API --> AD
        API --> FI
    end

    subgraph L3["Layer 3: Database Layer"]
        DB[("PostgreSQL 15+<br/>RLS + GiST + Triggers")]
    end

    subgraph L2["Layer 2: Node Plane"]
        NA["Go Node Agent Daemon<br/>(Systemd root service)"]
        AR["ARP/Neighbor Resolver"]
        DB_BUF["Double-Buffer Manager"]
        NA --> AR
        NA --> DB_BUF
    end

    subgraph L1["Layer 1: Data Plane"]
        XDP["eBPF/XDP Program<br/>(CO-RE compiled)"]
        WAN["WAN NIC (RX Hook)"]
        LAN["Backend NIC (tx_devmap)"]
        WAN -->|"Ingress"| XDP
        XDP -->|"XDP_REDIRECT"| LAN
    end

    UI -->|"HTTPS/REST + JWT<br/>Port 8080"| API
    API -->|"SQL/TLS<br/>Port 5432"| DB
    NA -->|"mTLS + Ed25519<br/>Poll Snapshot"| API
    NA -->|"Syscall root/sysfs"| XDP
    XDP -->|"Perf Ring Buffer<br/>Drop Events"| NA
```

**Nguyên tắc kiến trúc cốt lõi:**

1. **Separation of Concerns**: Mỗi lớp có ranh giới rõ ràng — Data Plane chỉ lọc/chuyển tiếp, Node Plane chỉ đồng bộ maps, Control Plane xử lý logic nghiệp vụ, Database đảm bảo toàn vẹn dữ liệu, Dashboard chỉ hiển thị.
2. **Defense-in-Depth**: Bảo mật được triển khai ở mọi lớp (XDP fail-closed → Agent mTLS → API JWT/RBAC → DB RLS → UI read-only impersonation).
3. **Zero Packet Loss**: Cơ chế Double-Buffering A/B Map Swap đảm bảo cập nhật chính sách nguyên tử.
4. **Fail-Closed**: Khi bất kỳ thành phần nào gặp sự cố (ARP thất bại, chữ ký Snapshot sai), hệ thống chặn lưu lượng thay vì để qua.

---

## Code Reuse Analysis

### Existing Components to Leverage

Vì đây là dự án greenfield, không có mã nguồn cũ. Tuy nhiên, các thư viện chuẩn và mẫu thiết kế được tái sử dụng xuyên suốt:

| Component | Source | How to Use |
| --- | --- | --- |
| Go `net/http` stdlib | Go Standard Library | HTTP Server cho Control Plane — không dùng framework bên ngoài |
| Go `crypto/ed25519` | Go Standard Library | Ký số và xác thực PolicySnapshot |
| Go `crypto/aes` + `crypto/cipher` | Go Standard Library | Mã hóa AES-256-GCM cho bot_token, feed credentials |
| Go `crypto/rand` | Go Standard Library | Sinh Session Token CSPRNG, IV/Nonce ngẫu nhiên |
| Go `crypto/tls` | Go Standard Library | Cấu hình mTLS cho kết nối Control ↔ Node |
| `libbpf` + BTF Headers | Linux Kernel Source | CO-RE eBPF compilation, map management |
| `cilium/ebpf` (Go library) | Open Source | Go-side eBPF map read/write, program loading |
| PostgreSQL `uuid-ossp` | PostgreSQL Extension | Sinh UUID v4 tự động cho tất cả primary keys |
| PostgreSQL GiST Index | PostgreSQL Built-in | Chỉ mục CIDR tốc độ cao cho so khớp mạng |
| PostgreSQL RLS | PostgreSQL Built-in | Cô lập dữ liệu tenant ở mức database |

### Integration Points

| System | Integration Method |
| --- | --- |
| Telegram Bot API | HTTP POST gửi tin nhắn HTML, mã hóa token AES-256-GCM |
| External Threat Feeds | HTTP GET với anti-SSRF/DNS Rebinding, parse JSON format A/B |
| Linux Kernel (eBPF) | Syscall `bpf()`, pinned maps tại `/sys/fs/bpf/`, `sysfs` quản lý XDP attach |
| Systemd | Unit file cho Node Agent daemon, auto-restart, logging |

---

## Components

### Layer 1: Data Plane — eBPF/XDP Engine

#### 1.1. XDP Entry Program (`xdp_antiddos`)

- **Purpose**: Điểm vào duy nhất xử lý mọi gói tin tại driver card mạng WAN, quyết định Drop/Pass/Redirect trong vài nano-giây.
- **Location**: `dataplane/xdp_antiddos.c`
- **Interfaces**:
  - `SEC("xdp") int xdp_main(struct xdp_md *ctx)` — Entry point XDP hook
  - `SEC("xdp") int xdp_whitelist_check(struct xdp_md *ctx)` — Tail Call: tra cứu LPM Trie whitelist
  - `SEC("xdp") int xdp_blacklist_check(struct xdp_md *ctx)` — Tail Call: tra cứu LPM Trie blacklist + expiry
  - `SEC("xdp") int xdp_rules_check(struct xdp_md *ctx)` — Tail Call: duyệt custom rules array + rate limiting
  - `SEC("xdp") int xdp_redirect_engine(struct xdp_md *ctx)` — Chuyển tiếp gói tin qua `tx_devmap`
- **Dependencies**: Linux Kernel ≥ 5.15 (BTF support), `libbpf`, card mạng hỗ trợ XDP native
- **Reuses**: `libbpf` CO-RE macros (`BPF_MAP_TYPE_*`, `bpf_map_lookup_elem`, `bpf_redirect_map`)

**Cấu trúc Tail Calls Pipeline:**

```mermaid
graph LR
    A["xdp_main<br/>(Parse headers)"] -->|"Tail Call 0"| B["xdp_whitelist_check<br/>(LPM Trie lookup)"]
    B -->|"Miss → Tail Call 1"| C["xdp_blacklist_check<br/>(LPM Trie + expiry)"]
    C -->|"Miss → Tail Call 2"| D["xdp_rules_check<br/>(Array scan + rate limit)"]
    D -->|"Redirect action"| E["xdp_redirect_engine<br/>(tx_devmap redirect)"]
```

#### 1.2. eBPF Maps Definition

Tất cả maps cấu hình (trừ `active_slot_map`, `tx_devmap`, `rate_limit_stats`, `xdp_events_map`) đều chia đôi thành cặp `_0` / `_1` để hỗ trợ Double-Buffering.

| Map Name | Type | Key | Value | Max Entries | Purpose |
| --- | --- | --- | --- | --- | --- |
| `active_slot_map` | `ARRAY` | `__u32` (index=0) | `__u32` (0 or 1) | 1 | Chỉ slot đang hoạt động |
| `whitelist_map_0/1` | `LPM_TRIE` | `lpm_key_v4` | `__u8` (dummy) | 10,000 | Danh sách IP tin cậy |
| `blacklist_map_0/1` | `LPM_TRIE` | `lpm_key_v4` | `blacklist_value` | 100,000 | Danh sách IP chặn (Manual + Feeds) |
| `udp_ports_map_0/1` | `HASH` | `__u16` (port) | `__u8` (dummy) | 1,000 | Chặn cổng UDP nguồn |
| `custom_rules_map_0/1` | `ARRAY` | `__u32` (priority 0-255) | `custom_rule` | 256 | Luật lọc tùy biến |
| `rate_limit_stats` | `HASH` | `__u32` (rule index) | `rate_limit_entry` | 256 | Bộ đếm PPS/BPS per rule |
| `tx_devmap` | `DEVMAP` | `__u32` (ifindex) | `__u32` (ifindex) | 16 | Định tuyến redirect gói tin |
| `xdp_events_map` | `PERF_EVENT_ARRAY` | `__u32` (CPU) | `perf_event` | 0 (per-CPU) | Đẩy drop events về Agent |
| `tail_call_map` | `PROG_ARRAY` | `__u32` (index) | `fd` (program) | 8 | Chứa các chương trình Tail Call |

#### 1.3. Đặc tả eBPF Structs (Kernel-Space Data Structures)

*Nguồn: [TDD.md Section 4.3](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L166-L253)*

**1. active_slot_map:**
```c
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} active_slot_map SEC(".maps");
```

**2. lpm_key_v4 (Key cho Whitelist & Blacklist LPM Trie):**
```c
struct lpm_key_v4 {
    __u32 prefixlen; // Độ dài prefix mạng (ví dụ: 24 cho /24)
    __u32 ip;        // IPv4 Address (Network Byte Order)
};
```

**3. blacklist_value:**
```c
struct blacklist_value {
    __u8 source_type;  // 1 = Thủ công, 2 = Threat Feed
    __u64 expiry_time; // Thời gian hết hạn (nanoseconds lấy từ bpf_ktime_get_ns())
};
```

**4. blacklist_map_0 & blacklist_map_1:**
```c
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, struct blacklist_value);
    __uint(max_entries, 100000);
} blacklist_map_0 SEC(".maps"), blacklist_map_1 SEC(".maps");
```

**5. custom_rule:**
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

**6. custom_rules_map_0 & custom_rules_map_1:**
```c
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);          // Chỉ mục từ 0 đến 255 (Độ ưu tiên)
    __type(value, struct custom_rule);
    __uint(max_entries, 256);
} custom_rules_map_0 SEC(".maps"), custom_rules_map_1 SEC(".maps");
```

**7. xdp_drop_event (Đẩy về Agent qua perf buffer):**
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

#### 1.4. Luồng Xử lý Gói tin (Packet Processing Flow)

*Nguồn: [TDD.md Section 4.2.1](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L123-L162)*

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

### Layer 2: Node Plane — Go Node Agent

#### 2.1. Agent Core (`agent/`)

- **Purpose**: Daemon chạy quyền root trên máy chủ lọc, đồng bộ chính sách từ Control Plane xuống eBPF maps.
- **Location**: `agent/`
- **Interfaces**:
  - `func (a *Agent) Run(ctx context.Context) error` — Main loop: heartbeat + snapshot poll
  - `func (a *Agent) PollSnapshot() (*PolicySnapshot, error)` — GET snapshot từ Control Plane qua mTLS
  - `func (a *Agent) VerifySignature(snapshot *PolicySnapshot) error` — Xác thực chữ ký Ed25519
  - `func (a *Agent) ApplySnapshot(snapshot *PolicySnapshot) error` — Orchestrate double-buffering swap
- **Dependencies**: `cilium/ebpf`, `crypto/ed25519`, `crypto/tls`

#### 2.2. Double-Buffer Manager (`agent/buffer/`)

- **Purpose**: Quản lý logic ghi/xóa maps theo cơ chế A/B swap nguyên tử.
- **Location**: `agent/buffer/`
- **Interfaces**:
  - `func (m *Manager) GetInactiveSlot() (uint32, error)` — Đọc active_slot_map, trả về slot rảnh
  - `func (m *Manager) LoadMaps(slot uint32, snapshot *PolicySnapshot) error` — Xóa + ghi maps vào slot rảnh
  - `func (m *Manager) SwapSlot(newActive uint32) error` — Ghi nguyên tử active_slot_map[0] = newActive
  - `func (m *Manager) CleanupOldSlot(slot uint32) error` — Xóa dọn maps cũ sau Grace Period
- **Dependencies**: `cilium/ebpf`, pinned BPF maps tại `/sys/fs/bpf/`
- **Reuses**: eBPF map definitions từ Data Plane

**Invariant quan trọng:**

```
Grace Period: SwapSlot() → sleep(50-100ms) → CleanupOldSlot()
Mọi gói tin đang xử lý trên CPU cores khác phải kết thúc trước khi xóa map cũ.
```

**Sequence Diagram — Cơ chế Hoán đổi Map A/B:**

*Nguồn: [TDD.md Section 4.4.1](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L258-L283)*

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

#### 2.3. ARP/Neighbor Resolver (`agent/arp/`)

- **Purpose**: Phân giải MAC đích cho gateway kế tiếp và phát hiện ARP Spoofing.
- **Location**: `agent/arp/`
- **Interfaces**:
  - `func (r *Resolver) Resolve(ifname string, gatewayIP net.IP) (net.HardwareAddr, error)` — Phân giải ARP
  - `func (r *Resolver) Monitor(ctx context.Context) <-chan ARPChange` — Giám sát thay đổi ARP cache
  - `func (r *Resolver) ValidateMAC(ip net.IP, mac net.HardwareAddr, staticConfig *StaticARPConfig) error` — Xác thực MAC hợp lệ
- **Dependencies**: `net` stdlib, Linux ARP cache (`/proc/net/arp` hoặc netlink)

**Flowchart — Cơ chế phân giải ARP/Neighbor Discovery:**

*Nguồn: [TDD.md Section 4.4.2](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L286-L314)*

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

#### 2.4. Telemetry Reader (`agent/telemetry/`)

- **Purpose**: Đọc drop events từ perf ring buffer, gom nhóm và đẩy lên Control Plane.
- **Location**: `agent/telemetry/`
- **Interfaces**:
  - `func (t *Reader) Start(ctx context.Context) error` — Mở perf reader, bắt đầu đọc events
  - `func (t *Reader) Aggregate(events []XDPDropEvent, window time.Duration) []AggregatedEvent` — Gom events trùng lặp
  - `func (t *Reader) Flush(ctx context.Context) error` — Đẩy batch events lên Control Plane API
- **Dependencies**: `cilium/ebpf/perf`, `xdp_events_map`

#### 2.5. Heartbeat Reporter (`agent/heartbeat/`)

- **Purpose**: Báo cáo trạng thái node định kỳ mỗi 5 giây.
- **Location**: `agent/heartbeat/`
- **Interfaces**:
  - `func (h *Reporter) Report(ctx context.Context) error` — Thu thập metrics hệ thống + gửi POST lên Control Plane
- **Dependencies**: `/proc/stat`, `/sys/class/net/`, thông tin XDP program
- **Data struct**:
  ```go
  type HeartbeatPayload struct {
      Hostname       string  `json:"hostname"`
      WanIP          string  `json:"wan_ip"`
      OutputIface    string  `json:"output_interface"`
      XDPMode        string  `json:"xdp_mode"` // "native" | "generic"
      AgentVersion   string  `json:"agent_version"`
      PolicyVersion  int     `json:"policy_version"`
      CPUUsage       float64 `json:"cpu_usage_percent"`
      MemUsage       float64 `json:"mem_usage_percent"`
      WanPPS         uint64  `json:"wan_pps"`
      WanBPS         uint64  `json:"wan_bps"`
      Timestamp      int64   `json:"timestamp"`
  }
  ```

---

### Layer 3: Database Layer — PostgreSQL 15+

#### 3.1. Schema & Security Framework (`database/migrations/`)

- **Purpose**: Định nghĩa cấu trúc 15 bảng, triggers, RLS policies, GiST indexes.
- **Location**: `database/migrations/`
- **Interfaces**:
  - Migration files numbered `001_init_schema.up.sql`, `001_init_schema.down.sql`
  - Trigger functions: `check_tenant_ip_ownership()`, `log_services_change()`, `log_generic_change()`
  - RLS Policies: `services_tenant_isolation`, `whitelist_tenant_isolation`, `rules_tenant_isolation`, `telegram_configs_tenant_isolation`
- **Dependencies**: PostgreSQL 15+, `uuid-ossp` extension
- **Reuses**: PostgreSQL native network types (`CIDR`), GiST indexing, RLS

**Sơ đồ quan hệ thực thể (ERD):**

*Nguồn: [TDD.md Section 5](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L440-L464)*

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'edgeLabelBackground': '#ffffff', 'textColor': '#334155'}}}%%
erDiagram
    app_users ||--o{ tenant_ip_allocations : "sở hữu"
    app_users ||--o{ user_sessions : "tạo"
    app_users ||--o{ services : "cấu hình"
    app_users ||--o{ whitelist : "cấu hình"
    app_users ||--o{ blacklist : "chặn"
    app_users ||--o{ rules : "thiết lập"
    app_users ||--o{ udp_source_port_blocks : "chặn"
    app_users ||--o{ policy_snapshots : "ký duyệt"
    app_users ||--o{ telegram_configs : "cấu hình"
    app_users ||--o{ alerts : "nhận"
    app_users ||--o{ audit_logs : "thực hiện"

    feed_sources ||--o{ feed_runs : "ghi nhận"
    feed_sources ||--o{ reputation_entries : "chứa"
    reputation_entries ||--o{ feed_conflicts : "gây ra"
    whitelist ||--o{ feed_conflicts : "bị xung đột"
    services ||--o{ alerts : "bị ảnh hưởng"
```

**Bảng chính theo nhóm chức năng:**

```mermaid
graph TD
    subgraph Identity["Identity & Access"]
        AU["app_users"]
        US["user_sessions"]
        TIA["tenant_ip_allocations"]
    end
    
    subgraph Config["Tenant Configuration"]
        SV["services"]
        WL["whitelist"]
        BL["blacklist"]
        RL["rules"]
        UDP["udp_source_port_blocks"]
    end
    
    subgraph Policy["Policy & Snapshots"]
        PS["policy_snapshots"]
    end
    
    subgraph ThreatIntel["Threat Intelligence"]
        FS["feed_sources"]
        FR["feed_runs"]
        RE["reputation_entries"]
        FC["feed_conflicts"]
    end
    
    subgraph Alerting["Alerting & Audit"]
        TC["telegram_configs"]
        AL["alerts"]
        ALG["audit_logs"]
    end

    AU --> TIA
    AU --> US
    AU --> SV
    AU --> WL
    AU --> BL
    AU --> RL
    AU --> UDP
    AU --> PS
    AU --> TC
    AU --> AL
    AU --> ALG
    FS --> FR
    FS --> RE
    RE --> FC
    WL --> FC
    SV --> AL
```

**Chiến lược RLS:**

| Bảng | RLS Policy | Logic |
| --- | --- | --- |
| `services` | `services_tenant_isolation` | `owner_user_id = actor_id OR actor.role = 'admin'` |
| `whitelist` | `whitelist_tenant_isolation` | Tương tự |
| `rules` | `rules_tenant_isolation` | Tương tự |
| `telegram_configs` | `telegram_configs_tenant_isolation` | Tương tự |

**Chiến lược IP Ownership Check:**

```
BEFORE INSERT OR UPDATE ON {services, whitelist, blacklist, rules}
→ check_tenant_ip_ownership()
→ Verify: cidr <<= ANY(tenant_ip_allocations WHERE user_id = owner)
→ Fail: RAISE EXCEPTION (abort transaction)
```

---

### Layer 4: Control Plane — Go HTTP API Server

#### 4.1. HTTP Server & Router (`internal/control/server.go`)

- **Purpose**: Entry point API server, middleware chain, route registration.
- **Location**: `internal/control/`
- **Interfaces**:
  - `func NewServer(cfg *Config, db *sql.DB) *Server`
  - `func (s *Server) ListenAndServe(addr string) error`
  - Middleware chain: `RateLimit → CORS → Auth(JWT) → RBAC → ImpersonationGuard → Handler`
- **Dependencies**: Go `net/http`, `database/sql`, `crypto/tls`

#### 4.2. Authentication Module (`internal/control/auth/`)

- **Purpose**: Đăng ký, đăng nhập, sinh/xác thực JWT Token, quản lý session.
- **Location**: `internal/control/auth/`
- **Interfaces**:
  - `func (a *Auth) Register(username, password, role string) (*User, error)`
  - `func (a *Auth) Login(username, password string) (token string, err error)`
  - `func (a *Auth) ValidateJWT(tokenString string) (*Claims, error)`
  - `func (a *Auth) CreateImpersonationToken(adminID, targetUserID uuid.UUID, reason string) (token string, err error)`
- **Dependencies**: `golang.org/x/crypto/bcrypt`, `crypto/hmac`, `crypto/rand`

**JWT Claims Structure:**

```go
type Claims struct {
    UserID            uuid.UUID `json:"user_id"`
    Role              string    `json:"role"` // "admin" | "user"
    ViewOwnerUserID   *uuid.UUID `json:"view_owner_user_id,omitempty"`
    AdminUserID       *uuid.UUID `json:"admin_user_id,omitempty"`
    IsImpersonation   bool       `json:"is_impersonation"`
    jwt.RegisteredClaims
}
```

#### 4.3. RBAC Middleware (`internal/control/middleware/`)

- **Purpose**: Phân quyền dựa trên vai trò, chặn mutation khi impersonation.
- **Location**: `internal/control/middleware/`
- **Interfaces**:
  - `func RequireRole(roles ...string) func(http.Handler) http.Handler`
  - `func ImpersonationGuard() func(http.Handler) http.Handler` — Block POST/PUT/PATCH/DELETE khi `is_impersonation=true`
  - `func RateLimiter(rps int, burst int) func(http.Handler) http.Handler`
  - `func SetDBSession(db *sql.DB) func(http.Handler) http.Handler` — SET LOCAL `app.current_actor_id`, `app.current_reason`

#### 4.4. Policy Compiler (`internal/control/policy/`)

- **Purpose**: Biên dịch toàn bộ cấu hình tenant thành PolicySnapshot JSON, tính SHA-256, ký Ed25519.
- **Location**: `internal/control/policy/`
- **Interfaces**:
  - `func (c *Compiler) Compile(ownerUserID uuid.UUID) (*PolicySnapshot, error)` — Tổng hợp whitelist + blacklist + rules + udp_ports
  - `func (c *Compiler) ResolveConflicts(ownerUserID uuid.UUID, blacklist []BlacklistEntry) ([]BlacklistEntry, error)` — Loại bỏ IP trùng whitelist theo feed_conflicts
  - `func (c *Compiler) Sign(snapshot *PolicySnapshot) error` — Ký Ed25519 lên hash SHA-256
  - `func (c *Compiler) FilterInfrastructureIPs(entries []BlacklistEntry) []BlacklistEntry` — Loại bỏ Hardcoded Infrastructure Whitelist
- **Dependencies**: `crypto/ed25519`, `crypto/sha256`, Database queries

**PolicySnapshot Structure:**

```go
type PolicySnapshot struct {
    Version       int              `json:"version"`
    SHA256        string           `json:"sha256"`
    Signature     string           `json:"signature"` // Ed25519 hex
    Whitelist     []string         `json:"whitelist"` // CIDRs
    Blacklist     []BlacklistEntry `json:"blacklist"`
    UDPPortBlocks []uint16         `json:"udp_port_blocks"`
    Rules         []RuleEntry      `json:"rules"`
}

type BlacklistEntry struct {
    CIDR       string `json:"cidr"`
    SourceType int    `json:"source_type"` // 1=Manual, 2=ThreatFeed
    ExpiryTime int64  `json:"expiry_time"` // nanoseconds, 0=permanent
}

type RuleEntry struct {
    Priority       int    `json:"priority"`
    Protocol       int    `json:"protocol"`
    SrcCIDR        string `json:"src_cidr"`
    DstCIDR        string `json:"dst_cidr"`
    SrcPortMin     int    `json:"src_port_min"`
    SrcPortMax     int    `json:"src_port_max"`
    DstPortMin     int    `json:"dst_port_min"`
    DstPortMax     int    `json:"dst_port_max"`
    TCPFlagsMask   int    `json:"tcp_flags_mask"`
    TCPFlagsMatch  int    `json:"tcp_flags_match"`
    RateLimitPPS   int    `json:"rate_limit_pps"`
    RateLimitBPS   int64  `json:"rate_limit_bps"`
    Action         int    `json:"action"` // 0=Drop, 1=Accept, 2=Redirect
    RedirectIfindex int   `json:"redirect_ifindex"`
    DestMAC        string `json:"dest_mac"`
}
```

#### 4.5. Alert Dispatcher (`internal/control/alerting/`)

- **Purpose**: Tiếp nhận telemetry events từ Agent, dedup/throttle cảnh báo, gửi Telegram.
- **Location**: `internal/control/alerting/`
- **Interfaces**:
  - `func (d *Dispatcher) ProcessTelemetryBatch(events []AggregatedEvent) error`
  - `func (d *Dispatcher) ShouldDispatch(dedupeKey string, windowSec int) (bool, error)` — Kiểm tra dedup trong DB
  - `func (d *Dispatcher) SendTelegram(config *TelegramConfig, message string) error` — POST Telegram API
  - `func (d *Dispatcher) FormatAlertHTML(alert *Alert) string` — Render HTML template
- **Dependencies**: `net/http` (Telegram API), Database `alerts` table

**Dedup Key Format:** `"{severity}:{type}:{affected_service_id}"`

**Flowchart — Thuật toán Gộp Cảnh báo Telegram & Throttling:**

*Nguồn: [TDD.md Section 4.4.3](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L317-L333)*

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

#### 4.6. Feed Ingestion Scheduler (`internal/control/feeds/`)

- **Purpose**: Đồng bộ Threat Intelligence Feeds theo lịch Cron, phát hiện xung đột với Whitelist.
- **Location**: `internal/control/feeds/`
- **Interfaces**:
  - `func (s *Scheduler) Start(ctx context.Context) error` — Khởi chạy Cron scheduler
  - `func (s *Scheduler) IngestFeed(feedSource *FeedSource) (*FeedRun, error)` — Tải + parse + bulk insert
  - `func (s *Scheduler) DetectConflicts(feedSourceID uuid.UUID) (int, error)` — So khớp CIDR `&&` whitelist
  - `func (s *Scheduler) ValidateURL(rawURL string) error` — Chống SSRF: loại bỏ IP nội bộ/loopback
- **Dependencies**: Database, `net/http` (HTTP GET feeds)

**Chiến lược chống SSRF:**

```
1. DNS Resolve → Lấy IP
2. Kiểm tra IP ∉ {127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 0.0.0.0/8}
3. Kết nối HTTP trực tiếp đến IP đã kiểm tra
4. Đặt Host Header = domain gốc
5. Giới hạn: max 10MB, max 50,000 IPs/feed
```

**Flowchart — Giải quyết Xung đột Threat Feed & Whitelist:**

*Nguồn: [TDD.md Section 4.4.4](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L335-L367)*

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

#### 4.7. Encryption Service (`internal/control/crypto/`)

- **Purpose**: Mã hóa/giải mã AES-256-GCM cho dữ liệu nhạy cảm, masking khi xuất API.
- **Location**: `internal/control/crypto/`
- **Interfaces**:
  - `func (e *Encryptor) Encrypt(plaintext []byte) (ciphertext []byte, err error)` — AES-256-GCM + random 12-byte IV
  - `func (e *Encryptor) Decrypt(ciphertext []byte) (plaintext []byte, err error)`
  - `func MaskSensitive(value string) string` — Trả về `"*****"`
- **Dependencies**: `crypto/aes`, `crypto/cipher`, `crypto/rand`

**Key Management:**

```
Encryption Key = os.Getenv("ANTIDDOS_ENCRYPTION_KEY") (32 bytes, hex-encoded)
IV/Nonce = crypto/rand 12 bytes (mỗi lần mã hóa sinh mới)
Stored format = IV (12 bytes) || Ciphertext || GCM Tag (16 bytes)
```

---

### REST API Endpoints (Control Plane Contracts)

*Nguồn: [TDD.md Section 4.5](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L372-L437)*

Các API chính được phân quyền qua Middleware JWT:

#### API Quản lý Cấu hình Dịch vụ (Services)

| Method | Endpoint | Quyền hạn | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/api/v1/services` | `RoleUser` (chỉ của mình), `RoleAdmin` (toàn bộ hoặc giả lập) | Danh sách dịch vụ đang được bảo vệ |
| `POST` | `/api/v1/services` | `RoleUser`, `RoleAdmin` (không cho phép token giả lập) | Tạo dịch vụ mới + trigger audit log |
| `PUT` | `/api/v1/services/:id` | `RoleUser` (sở hữu), `RoleAdmin` | Cập nhật dịch vụ |
| `DELETE` | `/api/v1/services/:id` | `RoleUser` (sở hữu), `RoleAdmin` | Xóa dịch vụ |

**Ví dụ Request Body `POST /api/v1/services`:**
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

#### API Biên dịch và Lấy Snapshot Chính sách (Dành cho Agent)

| Method | Endpoint | Quyền hạn | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/api/v1/agent/snapshot` | `Daemon` (Node Token + mTLS) | Lấy PolicySnapshot mới nhất |
| `POST` | `/api/v1/agent/heartbeat` | `Daemon` | Gửi báo cáo trạng thái node |
| `POST` | `/api/v1/agent/telemetry` | `Daemon` | Gửi batch telemetry events |

**Ví dụ Response `GET /api/v1/agent/snapshot`:**
```json
{
  "version": 142,
  "sha256": "8f3c3a...7a2",
  "signature": "ed25519_signature_hex...",
  "whitelist": ["198.51.100.0/24"],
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

#### API Kích hoạt Phiên Giả lập (Admin Impersonation)

| Method | Endpoint | Quyền hạn | Mô tả |
| --- | --- | --- | --- |
| `POST` | `/api/v1/admin/impersonate` | Chỉ `RoleAdmin` | Sinh JWT token giả lập chỉ đọc (TTL tối đa 15 phút) |

**Request Body:** `{"target_user_id": "uuid-cua-khach-hang", "reason": "Lý do giả lập hỗ trợ kỹ thuật"}`

**Cơ chế ghi nhật ký:** Mỗi phiên giả lập ghi `admin_impersonation_logs` (admin, user bị giả lập, thời gian, lý do).

#### Các API CRUD khác

| Method | Endpoint | Quyền hạn | Mô tả |
| --- | --- | --- | --- |
| `GET/POST/PUT/DELETE` | `/api/v1/rules` | `RoleUser`, `RoleAdmin` | Quản lý luật lọc tùy chỉnh |
| `GET/POST/DELETE` | `/api/v1/whitelist` | `RoleUser`, `RoleAdmin` | Quản lý danh sách IP tin cậy |
| `GET/POST/DELETE` | `/api/v1/blacklist` | `RoleUser`, `RoleAdmin` | Quản lý danh sách IP chặn |
| `GET/POST/DELETE` | `/api/v1/udp-ports` | `RoleUser`, `RoleAdmin` | Quản lý chặn cổng UDP |
| `GET/POST` | `/api/v1/snapshots` | `RoleUser`, `RoleAdmin` | Backup/Restore snapshot chính sách |
| `GET` | `/api/v1/alerts` | `RoleUser` (của mình), `RoleAdmin` | Lịch sử sự cố |
| `GET` | `/api/v1/audit-logs` | `RoleUser` (của mình), `RoleAdmin` | Nhật ký thay đổi cấu hình |
| `GET/POST/PUT/DELETE` | `/api/v1/admin/feeds` | Chỉ `RoleAdmin` | Quản lý nguồn Threat Feed |
| `GET` | `/api/v1/admin/feed-runs` | Chỉ `RoleAdmin` | Lịch sử đồng bộ feed |
| `GET/PUT` | `/api/v1/admin/feed-conflicts` | Chỉ `RoleAdmin` | Quản lý xung đột IP |
| `GET/POST/PUT` | `/api/v1/telegram-configs` | `RoleUser`, `RoleAdmin` | Cấu hình cảnh báo Telegram |
| `GET` | `/api/v1/admin/nodes` | Chỉ `RoleAdmin` | Danh sách Node Agent |
| `GET/POST/PUT/DELETE` | `/api/v1/admin/accounts` | Chỉ `RoleAdmin` | Quản lý tài khoản người dùng |

---

### Layer 5: Management Plane — React Dashboard

#### 5.1. Application Shell (`ui/src/App.jsx`)

- **Purpose**: Layout chính, sidebar navigation, routing, authentication context.
- **Location**: `ui/src/`
- **Interfaces**:
  - Routes: `/dashboard`, `/incidents`, `/events`, `/services`, `/rules`, `/whitelist`, `/blacklist`, `/reputation`, `/udp-ports`, `/snapshots`, `/accounts`, `/nodes`
  - Auth Context: `useAuth()` → `{ user, token, isImpersonating, login, logout }`
- **Dependencies**: React, Vite, React Router

#### 5.2. API Client (`ui/src/api/`)

- **Purpose**: HTTP client wrapper tự động gắn JWT, xử lý errors, masking.
- **Location**: `ui/src/api/`
- **Interfaces**:
  - `apiClient.get(path)` / `.post(path, body)` / `.put(path, body)` / `.delete(path)`
  - Auto-attach `Authorization: Bearer {token}` header
  - Auto-redirect to login on 401

#### 5.3. Dashboard Page (`ui/src/pages/Dashboard.jsx`)

- **Purpose**: Biểu đồ PPS/BPS realtime, widget sự cố, bảng trạng thái Node Agent.
- **Location**: `ui/src/pages/`
- **Dependencies**: Chart library (lightweight), WebSocket hoặc polling cho realtime data

#### 5.4. Configuration Pages (`ui/src/pages/{Services,Rules,Whitelist,Blacklist,Reputation,UDPPorts}.jsx`)

- **Purpose**: CRUD forms cho từng loại cấu hình, bắt buộc nhập `reason` khi thay đổi.
- **Location**: `ui/src/pages/`
- **Interfaces**:
  - Form validation: CIDR format, port range, protocol enum
  - Impersonation banner: khi `isImpersonating=true`, ẩn tất cả nút ghi/xóa, hiển thị banner cảnh báo
  - Threat Feed entries: hiển thị icon khóa, `editable=false`

#### 5.5. Setting Pages (`ui/src/pages/{Snapshots,Accounts,Nodes}.jsx`)

- **Purpose**: Quản lý versioning chính sách, tài khoản user, danh sách Node Agent.
- **Location**: `ui/src/pages/`

---

## Data Models

### Core Data Flow

```mermaid
sequenceDiagram
    participant User as Tenant (Dashboard)
    participant API as Control Plane
    participant DB as PostgreSQL
    participant Agent as Node Agent
    participant XDP as eBPF/XDP
    
    User->>API: POST /api/v1/services (create config)
    API->>DB: SET LOCAL app.current_actor_id; INSERT services
    DB-->>DB: Trigger: check_tenant_ip_ownership()
    DB-->>DB: Trigger: log_services_change()
    DB-->>API: OK
    API->>DB: Compile PolicySnapshot (SELECT all config)
    DB-->>API: Config data
    API->>API: SHA-256 + Ed25519 Sign
    API->>DB: INSERT policy_snapshots
    
    loop Every 5s
        Agent->>API: GET /api/v1/agent/snapshot (mTLS)
        API-->>Agent: PolicySnapshot JSON
        Agent->>Agent: Verify Ed25519 signature
        Agent->>XDP: Load inactive maps (slot 1)
        Agent->>XDP: Atomic swap active_slot_map[0] = 1
        Agent->>Agent: Grace Period (50-100ms)
        Agent->>XDP: Cleanup old maps (slot 0)
    end
    
    XDP->>XDP: Process packet → Drop/Redirect
    XDP->>Agent: Perf Ring Buffer (drop event)
    Agent->>API: POST /api/v1/agent/telemetry (batch)
    API->>API: Dedup check (60s window)
    API->>API: Send Telegram (if new alert)
```

### Mối quan hệ giữa các Models chính

Các data models được định nghĩa đầy đủ trong [PRD.md Section 5](file:///home/trannam/Documents/AntiDDos/PRD.md#L129-L353) (15 bảng SQL) và [TDD.md Section 4.3](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L166-L253) (eBPF Maps structs). Design này tuân thủ hoàn toàn các đặc tả đó.

**Quan hệ trọng yếu:**

| Quan hệ | Ý nghĩa | Ràng buộc |
| --- | --- | --- |
| `app_users` → `tenant_ip_allocations` | User sở hữu dải IP | `ON DELETE CASCADE` |
| `tenant_ip_allocations` → `services/whitelist/blacklist/rules` | Mọi CIDR phải `<<=` allocation | Trigger `check_tenant_ip_ownership` |
| `feed_sources` → `reputation_entries` → `feed_conflicts` | Feed → IP entries → xung đột với whitelist | Cascade delete |
| `whitelist` → `feed_conflicts` | Whitelist bị xung đột bởi feed | `ON DELETE CASCADE` |
| `services` → `alerts` | Dịch vụ bị ảnh hưởng bởi sự cố | `ON DELETE SET NULL` |

---

## Error Handling Strategy

### Layer 1: Data Plane (eBPF/XDP)

| Error Scenario | Handling | User Impact |
| --- | --- | --- |
| Map lookup failure (`bpf_map_lookup_elem` returns NULL) | Apply default action (configurable: Drop or Pass) | Gói tin bị xử lý theo hành vi mặc định |
| Tail Call failure (program not found) | `XDP_DROP` (fail-closed) | Gói tin bị chặn an toàn |
| Redirect failure (`bpf_redirect_map` returns error) | `XDP_DROP` + emit perf event | Gói tin bị chặn, Agent nhận thông báo |
| Rate limit stats overflow | Reset counter, continue processing | Tạm thời không giới hạn tốc độ |

### Layer 2: Node Plane (Agent)

| Error Scenario | Handling | User Impact |
| --- | --- | --- |
| Control Plane unreachable | Retry với exponential backoff, giữ chính sách cũ | Chính sách không cập nhật, logging cảnh báo |
| Snapshot signature invalid | Reject snapshot, giữ maps hiện tại, gửi alert | Chính sách không cập nhật, admin nhận cảnh báo |
| ARP resolution failed | Fail-Closed: cấu hình rule drop, gửi Critical alert | Lưu lượng redirect bị chặn |
| ARP Spoofing detected | Giữ MAC cũ, gửi Critical alert, chờ admin xác nhận | Lưu lượng vẫn chuyển tiếp qua MAC cũ |
| eBPF map write failure | Retry 3 lần, nếu thất bại thì abort swap, giữ maps cũ | Chính sách không cập nhật |

### Layer 3: Database (PostgreSQL)

| Error Scenario | Handling | User Impact |
| --- | --- | --- |
| IP ownership check failed | `RAISE EXCEPTION` → abort transaction | API trả 403: "IP not allocated to tenant" |
| RLS policy denied | Query returns empty result | User chỉ thấy data của mình |
| Feed conflict detected | Auto-create `feed_conflicts` record, status=`unresolved` | IP bị xung đột không chặn (whitelist wins) |
| Migration failure | Down migration available, DB backup restore | Rollback theo kế hoạch Section 11 TDD |

### Layer 4: Control Plane (API)

| Error Scenario | Handling | User Impact |
| --- | --- | --- |
| JWT expired/invalid | Return 401 Unauthorized | User phải đăng nhập lại |
| Impersonation mutation attempt | Return 403 Forbidden | Admin không thể sửa khi đang giả lập |
| SSRF attempt (feed URL → internal IP) | Reject URL, log security event | Feed không được đồng bộ |
| Telegram API failure | Retry 3 lần với backoff, log error | Cảnh báo bị trễ nhưng vẫn lưu trong DB |
| Rate limit exceeded | Return 429 Too Many Requests | Client cần chờ |

### Layer 5: Dashboard (UI)

| Error Scenario | Handling | User Impact |
| --- | --- | --- |
| API error 4xx/5xx | Toast notification với thông báo rõ ràng | User thấy lỗi, có thể retry |
| Token expired | Auto-redirect to login page | User đăng nhập lại |
| WebSocket disconnect (realtime) | Auto-reconnect với exponential backoff | Biểu đồ tạm dừng, tự khôi phục |

---

## Tech Decisions (Non-obvious)

| Decision | Choice | Rationale |
| --- | --- | --- |
| HTTP Server | Go `net/http` stdlib (không framework) | Tối ưu tài nguyên, giảm dependency surface, đủ mạnh cho REST API |
| eBPF library (Go-side) | `cilium/ebpf` | Mature, pure Go, hỗ trợ CO-RE natively, không cần CGo |
| Tail Calls thay vì inline logic | Tách XDP thành 4 programs | Tránh vượt eBPF verifier limit (~1M instructions), dễ debug từng stage |
| LPM Trie cho IP matching | `BPF_MAP_TYPE_LPM_TRIE` | O(L) lookup thay vì O(N) array scan, hỗ trợ CIDR subnet matching |
| Grace Period 50-100ms | `time.Sleep` giữa swap và cleanup | Đảm bảo RCU-safe: tất cả CPU cores kết thúc xử lý gói tin ở map cũ |
| Session token = CSPRNG + SHA-256 hash | Hash token trước khi lưu DB | Ngay cả khi DB bị rò rỉ, attacker không thể tái sử dụng session |
| AES-256-GCM cho secrets | Encrypt at application layer | DB admin cũng không thể đọc Telegram token/Feed credentials |
| Ed25519 cho Snapshot signing | Asymmetric signature | Agent chỉ cần public key để verify, private key chỉ ở Control Plane |
| Vanilla CSS (không Tailwind) | Yêu cầu từ PROJECT.md | Tối ưu bundle size, kiểm soát hoàn toàn, không phụ thuộc build plugin |
| Polling thay vì WebSocket (Agent→CP) | Agent poll `/agent/snapshot` mỗi 5s | Đơn giản hóa mTLS, stateless, dễ scale Control Plane horizontally |

---

## Thư mục Dự án Đề xuất (Project Structure)

```
AntiDDos/
├── .specs/                          # TLC Spec-Driven documents
├── dataplane/                       # Layer 1: eBPF/XDP C source
│   ├── xdp_antiddos.c              # Main XDP program + Tail Calls
│   ├── xdp_maps.h                  # Map definitions & structs
│   ├── xdp_parser.h                # Packet parsing helpers
│   └── Makefile                    # CO-RE build with clang/llvm
├── agent/                           # Layer 2: Go Node Agent
│   ├── main.go                     # Entrypoint, CLI flags
│   ├── agent.go                    # Core Agent loop
│   ├── buffer/                     # Double-Buffer Manager
│   │   └── manager.go
│   ├── arp/                        # ARP Resolver & Spoofing Detection
│   │   └── resolver.go
│   ├── telemetry/                  # Perf Ring Buffer Reader
│   │   └── reader.go
│   ├── heartbeat/                  # Heartbeat Reporter
│   │   └── reporter.go
│   └── config/                     # Agent configuration
│       └── config.go
├── internal/                        # Layer 4: Control Plane (Go)
│   └── control/
│       ├── server.go               # HTTP Server & Router
│       ├── auth/                   # JWT, Bcrypt, Session management
│       │   └── auth.go
│       ├── middleware/             # RBAC, Impersonation Guard, Rate Limit
│       │   ├── rbac.go
│       │   ├── impersonation.go
│       │   └── ratelimit.go
│       ├── policy/                 # Policy Compiler & Snapshot Signing
│       │   └── compiler.go
│       ├── alerting/               # Telegram Dispatcher & Dedup
│       │   └── dispatcher.go
│       ├── feeds/                  # Threat Feed Ingestion & Conflict Detection
│       │   └── scheduler.go
│       ├── crypto/                 # AES-256-GCM Encryption Service
│       │   └── encryptor.go
│       └── handlers/               # HTTP route handlers
│           ├── services.go
│           ├── rules.go
│           ├── whitelist.go
│           ├── blacklist.go
│           ├── snapshots.go
│           ├── admin.go
│           ├── agent_api.go
│           └── nodes.go
├── database/                        # Layer 3: PostgreSQL
│   └── migrations/
│       ├── 001_init_schema.up.sql
│       └── 001_init_schema.down.sql
├── ui/                              # Layer 5: React Dashboard
│   ├── index.html
│   ├── vite.config.js
│   ├── src/
│   │   ├── App.jsx
│   │   ├── index.css               # Design system (Vanilla CSS)
│   │   ├── api/                    # API Client
│   │   │   └── client.js
│   │   ├── contexts/               # Auth Context
│   │   │   └── AuthContext.jsx
│   │   ├── components/             # Shared UI components
│   │   │   ├── Sidebar.jsx
│   │   │   ├── ImpersonationBanner.jsx
│   │   │   ├── DataTable.jsx
│   │   │   └── Charts.jsx
│   │   └── pages/                  # Route pages
│   │       ├── Dashboard.jsx
│   │       ├── Incidents.jsx
│   │       ├── Events.jsx
│   │       ├── Services.jsx
│   │       ├── Rules.jsx
│   │       ├── Whitelist.jsx
│   │       ├── Blacklist.jsx
│   │       ├── Reputation.jsx
│   │       ├── UDPPorts.jsx
│   │       ├── Snapshots.jsx
│   │       ├── Accounts.jsx
│   │       └── Nodes.jsx
│   └── package.json
├── cmd/                             # Entrypoints
│   ├── control/main.go             # Control Plane server
│   └── agent/main.go               # Node Agent daemon
├── configs/                         # Configuration templates
│   ├── control.example.yaml
│   ├── agent.example.yaml
│   └── systemd/
│       └── antiddos-agent.service
├── Makefile                         # Build orchestration
├── go.mod
├── go.sum
├── PRD.md
└── README.md
```

---

## Rủi ro & Biện pháp Khắc phục (Risks & Mitigation)

*Nguồn: [TDD.md Section 6](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L474-L484)*

| Rủi ro kỹ thuật | Mức độ | Khả năng | Biện pháp khắc phục |
| :--- | :--- | :--- | :--- |
| **Tràn bộ nhớ hoặc Verifier từ chối chương trình eBPF** do logic quá phức tạp | Cao | Trung bình | Tách nhỏ bằng Tail Calls, dùng LPM Trie $O(L)$ thay vì duyệt mảng $O(N)$ |
| **Race Condition khi hoán đổi Map A/B** — dọn map cũ quá sớm | Cao | Trung bình | Double-Buffering nguyên tử + **Grace Period 50-100ms** bắt buộc |
| **ARP Spoofing hoặc lỗi phân giải MAC** — giả mạo gateway | Cao | Trung bình | Giám sát ARP + xác thực MAC. ARP thay đổi → chặn + báo động. Fail → **Fail-Closed** |
| **Spam cảnh báo hoặc DoS API Control Plane** | Cao | Trung bình | **Deduplication & Throttling** 60s cho Telegram + **Rate Limiting Middleware** toàn bộ API |
| **Admin lạm dụng phiên giả lập** | Cao | Thấp | Middleware chặn mutation + JWT chứa `admin_user_id` + TTL 15 phút + log chi tiết |
| **Threat Feed khổng lồ gây nghẽn DB + tự chặn hạ tầng** | Cao | Trung bình | So khớp CIDR bất đồng bộ theo batch + **Hardcoded Infrastructure Whitelist** |

---

## Kế hoạch Triển khai (Implementation Plan)

*Nguồn: [TDD.md Section 7](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L487-L517)*

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4f46e5', 'primaryTextColor': '#ffffff', 'primaryBorderColor': '#3730a3', 'lineColor': '#94a3b8', 'secondaryColor': '#10b981', 'tertiaryColor': '#f59e0b', 'background': '#ffffff', 'mainBkg': '#f8fafc', 'nodeBorder': '#cbd5e1', 'clusterBkg': '#f1f5f9', 'clusterBorder': '#e2e8f0', 'titleColor': '#1e293b', 'textColor': '#334155'}}}%%
gantt
    title Kế hoạch Triển khai dự án Anti-DDoS Scrubbing Gateway
    dateFormat  YYYY-MM-DD
    section Giai đoạn 1: Core & DB Setup
    Thiết lập PostgreSQL (DDL, Triggers, RLS) :active, p1, 2026-06-26, 4d
    Biên dịch eBPF/XDP CO-RE ban đầu : p2, after p1, 4d
    section Giai đoạn 2: Node Agent & Data Plane
    Phát triển Node Agent Daemon (Double-buffering & ARP) : p3, after p2, 5d
    Tích hợp mTLS giữa Control Plane và Node Agent : p4, after p3, 3d
    section Giai đoạn 3: Control Plane APIs
    Xây dựng HTTP API, JWT, RBAC & Impersonation Middleware : p5, after p4, 5d
    Biên dịch Snapshot chính sách & ký số Ed25519 : p6, after p5, 4d
    section Giai đoạn 4: Management & Frontend
    Phát triển Dashboard React (Vite & Vanilla CSS) : p7, after p6, 5d
    Tích hợp biểu đồ PPS/BPS realtime & Quản trị Rules : p8, after p7, 4d
    section Giai đoạn 5: Testing & Deployment
    Kiểm thử tích hợp, Load test và Rollout : p9, after p8, 5d
```

**Chi tiết theo tuần:**
- **Tuần 1** (Giai đoạn 1 & 2): Schema DB, RLS, Audit triggers + eBPF/XDP C code + LPM Trie Maps
- **Tuần 2** (Giai đoạn 2 & 3): Go Node Agent, Double-Buffering, perf ring buffer + mTLS
- **Tuần 3** (Giai đoạn 3 & 4): REST APIs, AES-256-GCM encryption, Threat Feeds scheduler, Conflict detection
- **Tuần 4** (Giai đoạn 4 & 5): React Dashboard, Integration tests, Load tests

---

## Xem xét An ninh & Bảo mật (Security Considerations)

*Nguồn: [TDD.md Section 8](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L520-L551)*

### 8.1. Bảo mật dữ liệu tĩnh (Encryption at Rest)
- Telegram Bot Token và Feed credentials → mã hóa **AES-256-GCM** ở tầng ứng dụng
- Mỗi lần mã hóa: IV/Nonce ngẫu nhiên 12-byte từ `crypto/rand` — lưu kèm bản mã
- Khóa mã hóa qua biến môi trường — **không bao giờ** ghi vào log
- API response → che dấu bằng `*****`
- Hỗ trợ key rotation định kỳ

### 8.2. Bảo mật truyền tải & Xác thực Node (Security in Transit)
- Control Plane ↔ Node Agent: **mTLS** — xác thực hai chiều bằng chứng chỉ nội bộ
- Định danh Node Agent qua **Common Name (CN)** trong Client Certificate
- File Node Token trên Agent: phân quyền `0400`/`0600` chỉ `root` đọc
- Dashboard ↔ Control Plane: **HTTPS / TLS 1.3**

### 8.3. eBPF Security & Isolation
- Biên dịch sẵn CO-RE tại CI/CD — không cài `clang`/`llvm` trên Node Agent
- Agent chạy `root` nhưng chỉ giao tiếp qua cổng mạng nội bộ giới hạn

### 8.4. Bảo vệ phiên giả lập Admin
- JWT Token giả lập chứa: `view_owner_user_id`, `admin_user_id`, `is_impersonation: true`
- Middleware chặn tất cả POST/PUT/PATCH/DELETE → `403 Forbidden`
- TTL tối đa 15 phút
- Tất cả truy cập đọc được ghi vào `admin_impersonation_logs`

### 8.5. Rate Limiting API Control Plane
- Rate Limiting Middleware trên toàn bộ REST API endpoints
- Giới hạn chặt chẽ cho `/api/v1/admin/impersonate` và `/api/v1/agent/snapshot`

### 8.6. Phòng chống Threat Feed Sanitization
- **Hardcoded Infrastructure Whitelist**: IP Control Plane, DNS, Router, Node Agent → không bao giờ bị chặn
- CIDR conflict detection chạy bất đồng bộ theo batch

---

## Chiến lược Kiểm thử (Testing Strategy)

*Nguồn: [TDD.md Section 9](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L554-L570)*

### 9.1. Kiểm thử Tự động (Automated Tests)

| Loại | Mô tả | Lệnh chạy |
| --- | --- | --- |
| **Unit Tests** | Go services: RBAC, JWT, Double-buffering, IP parser | `go test ./internal/control -run 'RBAC\|DashboardAPIIntegration\|ControlCoreIntegration\|Server'` |
| **Integration Tests** | Kết nối DB, RLS hoạt động, luồng cảnh báo | `make alerting-postgres-test` |
| **Frontend Tests** | UI Dashboard hoạt động mượt | `make ui-test` |
| **E2E Tests** | Playwright: luồng đăng nhập, cấu hình, giả lập Admin | Playwright test suite |

### 9.2. Kiểm thử Tải & Hiệu năng (Load & Performance)
- Traffic Generator gửi TCP SYN flood, UDP flood trực tiếp vào WAN Interface
- Mục tiêu: xử lý gói tin trong vài chục nano-giây, không rớt gói tin sạch tại 10Gbps+

---

## Giám sát & Cảnh báo (Monitoring & Observability)

*Nguồn: [TDD.md Section 10](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L573-L590)*

### 10.1. Chỉ số đo đạc chính (Core Metrics)

| Nhóm | Chỉ số | Chi tiết |
| --- | --- | --- |
| **Interface** | Bps, Pps | Card mạng WAN và LAN đầu ra |
| **eBPF Data Plane** | Drop frequency by reason | Blacklist, UDP Port, Custom Rules, Rate Limit |
| **Node Agent** | CPU, Memory, CP connection status | Heartbeat delay monitoring |
| **Database** | Active connections, query latency | Network query execution time |

### 10.2. Hệ thống Cảnh báo sự cố (Alerting Severity Levels)

| Severity | Mô tả |
| --- | --- |
| `Low` | Dấu hiệu quét cổng, lưu lượng tăng nhẹ dưới ngưỡng |
| `Medium` | Tấn công nhỏ đã chặn, dịch vụ bình thường |
| `High` | Tấn công quy mô lớn, tài nguyên máy chủ lọc tăng cao |
| `Critical` | Mất kết nối Node Agent, ARP Fail-Closed |

---

## Kế hoạch Rollback (Rollback Plan)

*Nguồn: [TDD.md Section 11](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L593-L611)*

### 11.1. Điều kiện kích hoạt Rollback
- Tỷ lệ gói tin hợp lệ bị rớt đột ngột > 1% gói tin sạch
- Node Agent mất kết nối hoàn toàn sau cập nhật
- eBPF/XDP gây Kernel Panic hoặc treo card mạng
- Lỗi migration làm hỏng tính toàn vẹn dữ liệu

### 11.2. Các bước Rollback nhanh (< 5 phút)
1. **Khôi phục qua Snapshots:** Dashboard `Restore Snapshot` → Agent tự kéo snapshot cũ → Double-Buffering swap
2. **Hạ cấp eBPF/Agent:** Nạp lại bytecode ELF cũ + restart Systemd service
3. **Phục hồi Database:** Down migration hoặc restore từ backup tự động

---

## Chỉ số Thành công (Success Metrics)

*Nguồn: [TDD.md Section 12](file:///home/trannam/Documents/AntiDDos/.specs/project/TDD.md#L614-L625)*

| Tên chỉ số | Mục tiêu | Phương thức đo lường |
| :--- | :--- | :--- |
| **Độ trễ xử lý gói tin sạch** | < 100 nano-giây / gói tin | `bpf_ktime_get_ns()` trong mã eBPF |
| **Tỷ lệ mất gói tin hợp lệ** | 0% khi tải dưới 10Gbps | Đo lưu lượng đầu vào/đầu ra card mạng sạch |
| **Thời gian cập nhật chính sách** | < 500 mili-giây (Dashboard → Kernel) | Log mốc thời gian từ API đến Agent swap map |
| **Tỷ lệ chặn chính xác IP Feeds** | > 99.9% | So khớp tự động giữa IP xấu và blacklist thực tế |
| **Thời gian khôi phục sự cố** | < 5 phút khi lỗi cấu hình | Diễn tập khôi phục snapshot |

---

## Checklist Xác nhận Thiết kế

- [x] Tất cả 5 lớp đều có ranh giới rõ ràng và giao tiếp qua giao thức an toàn
- [x] Double-Buffering A/B Map Swap + Grace Period đảm bảo zero packet loss
- [x] Defense-in-Depth: XDP fail-closed → mTLS → Ed25519 → JWT/RBAC → RLS → UI read-only
- [x] Tenant Isolation: RLS + IP Ownership Check Trigger + CIDR validation
- [x] Hardcoded Infrastructure Whitelist không bao giờ bị chặn
- [x] Telegram Dedup/Throttle trong vòng 60 giây
- [x] ARP Spoofing Detection + Fail-Closed khi không phân giải được MAC
- [x] Feed Ingestion: chống SSRF, DNS Rebinding, size limit, IP sanitization
- [x] Encryption at rest: AES-256-GCM cho secrets, masking `*****` trên API
- [x] Audit Trail: triggers tự động cho tất cả bảng cấu hình nhạy cảm
- [x] Admin Impersonation: read-only enforcement ở cả API middleware và UI
- [x] REST API Endpoints đặc tả đầy đủ với response/request examples
- [x] eBPF C structs chi tiết (lpm_key_v4, blacklist_value, custom_rule, xdp_drop_event)
- [x] ERD (Entity Relationship Diagram) cho 15 bảng Database
- [x] Risks & Mitigation table cho 6 rủi ro kỹ thuật chính
- [x] Implementation Plan Gantt 4 tuần, 5 giai đoạn
- [x] Security Considerations toàn diện 6 lĩnh vực
- [x] Testing Strategy: Unit, Integration, Frontend, E2E, Load test
- [x] Monitoring: 4 nhóm metrics, 4 severity levels
- [x] Rollback Plan < 5 phút với 3 chiến lược phục hồi
- [x] Success Metrics: 5 KPIs định lượng cho Production
