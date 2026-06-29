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

#### 2.3. ARP/Neighbor Resolver (`agent/arp/`)

- **Purpose**: Phân giải MAC đích cho gateway kế tiếp và phát hiện ARP Spoofing.
- **Location**: `agent/arp/`
- **Interfaces**:
  - `func (r *Resolver) Resolve(ifname string, gatewayIP net.IP) (net.HardwareAddr, error)` — Phân giải ARP
  - `func (r *Resolver) Monitor(ctx context.Context) <-chan ARPChange` — Giám sát thay đổi ARP cache
  - `func (r *Resolver) ValidateMAC(ip net.IP, mac net.HardwareAddr, staticConfig *StaticARPConfig) error` — Xác thực MAC hợp lệ
- **Dependencies**: `net` stdlib, Linux ARP cache (`/proc/net/arp` hoặc netlink)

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
