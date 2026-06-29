# Anti-DDoS Scrubbing Gateway — Full System Tasks

**Design**: `.specs/features/full-system/design.md`  
**Status**: Draft  

---

## Testing Conventions (Greenfield)

Vì dự án chưa có TESTING.md, dưới đây là các quy ước kiểm thử áp dụng:

| Code Layer | Test Type | Gate Command | Parallel-Safe |
| --- | --- | --- | --- |
| Database (SQL DDL/Triggers/RLS) | integration | `make alerting-postgres-test` | No |
| Go Control Plane (API, logic) | unit | `go test ./internal/control/...` | Yes |
| Go Node Agent (daemon, buffer) | unit | `go test ./agent/...` | Yes |
| eBPF/XDP (C code) | build | `make -C dataplane build` | Yes |
| React Dashboard (UI) | unit | `make ui-test` | Yes |
| E2E (cross-layer) | e2e | Playwright test suite | No |

**Gate check commands:**
- **Quick**: `go test ./... -short` hoặc `make ui-test`
- **Full**: `go test ./...` + `make alerting-postgres-test`
- **Build**: `make build` (compile all binaries + eBPF)

---

## Execution Plan

### Phase 1: Foundation — Database & Project Setup (Sequential)

Khởi tạo project Go, PostgreSQL schema, triggers, RLS. Phải hoàn thành trước khi code Go/React.

```
T1 → T2 → T3 → T4 → T5
```

### Phase 2: Core Control Plane (Parallel OK)

Sau khi DB sẵn sàng, các module Go Control Plane có thể phát triển song song.

```
        ┌→ T6  ─┐
        ├→ T7  ─┤
T5 ─────┼→ T8  ─┼──→ T14
        ├→ T9  ─┤
        ├→ T10 ─┤
        ├→ T11 ─┤
        ├→ T12 ─┘
        └→ T13 ─────→ T14
```

### Phase 3: eBPF/XDP Data Plane (Sequential)

Chương trình eBPF cần build tuần tự.

```
T14 → T15 → T16 → T17
```

### Phase 4: Node Agent (Sequential after T17)

Agent phụ thuộc vào eBPF maps definition và Control Plane API.

```
T17 → T18 → T19 → T20 → T21 → T22
```

### Phase 5: Threat Feeds & Alerting (Parallel OK, after T14)

```
        ┌→ T23 ─┐
T14 ────┤       ├──→ T25
        └→ T24 ─┘
```

### Phase 6: React Dashboard (Parallel OK, after T14)

```
        ┌→ T27 ─┐
T26 ────┼→ T28 ─┤
        ├→ T29 ─┼──→ T33
        ├→ T30 ─┤
        ├→ T31 ─┤
        └→ T32 ─┘
```

### Phase 7: Integration & Polish (Sequential)

```
T33 → T34 → T35
```

---

## Task Breakdown

---

### Phase 1: Foundation — Database & Project Setup

---

### T1: Khởi tạo Go Module & Project Structure

**What**: Tạo cấu trúc thư mục dự án Go theo design, khởi tạo `go.mod`, `Makefile` cơ bản, và thư mục stub.  
**Where**: `go.mod`, `Makefile`, `cmd/`, `internal/`, `agent/`, `dataplane/`, `database/`, `ui/`, `configs/`  
**Depends on**: None  
**Reuses**: None  

**Done when**:
- [x] `go.mod` khởi tạo với module name `github.com/antiddos/scrubbing-gateway`
- [x] Makefile có targets: `build`, `test`, `ui-test`, `ui-build`, `alerting-postgres-test`
- [x] Tất cả thư mục từ Project Structure trong design.md được tạo
- [x] `go build ./...` chạy không lỗi (dù chưa có code)


**Tests**: none  
**Gate**: build — `go build ./...`

**Commit**: `chore: initialize project structure and Go module`

---

### T2: Tạo PostgreSQL Schema — Identity & Tenant Tables

**What**: Viết migration `001_init_schema.up.sql` cho các bảng Identity & Access: `app_users`, `user_sessions`, `tenant_ip_allocations`. Kèm GiST index cho `tenant_ip_allocations.cidr`.  
**Where**: `database/migrations/001_init_identity.up.sql`, `database/migrations/001_init_identity.down.sql`  
**Depends on**: T1  
**Reuses**: DDL từ PRD.md Section 5  

**Done when**:
- [x] 3 bảng `app_users`, `user_sessions`, `tenant_ip_allocations` được tạo
- [x] `uuid-ossp` extension được kích hoạt
- [x] GiST index `idx_tenant_ip_allocations_cidr` tồn tại
- [x] B-Tree index `idx_tenant_ip_allocations_user` tồn tại
- [x] Down migration xóa sạch 3 bảng
- [x] Migration chạy thành công trên PostgreSQL 15+


**Tests**: integration  
**Gate**: full — `psql -f 001_init_identity.up.sql` + verify tables exist

**Commit**: `feat(db): add identity and tenant IP allocation tables`

---

### T3: Tạo PostgreSQL Schema — Configuration Tables

**What**: Viết migration cho các bảng cấu hình tenant: `services`, `whitelist`, `blacklist`, `rules`, `udp_source_port_blocks`, `policy_snapshots`. Kèm GiST indexes cho CIDR columns.  
**Where**: `database/migrations/002_init_config.up.sql`, `database/migrations/002_init_config.down.sql`  
**Depends on**: T2  
**Reuses**: DDL từ PRD.md Section 5  

**Done when**:
- [x] 6 bảng được tạo với đúng constraints (CHECK, FK references)
- [x] GiST indexes cho `services.backend_cidr`, `whitelist.cidr`, `blacklist.cidr`
- [x] B-Tree indexes cho `owner_user_id` trên mỗi bảng
- [x] Down migration xóa sạch 6 bảng
- [x] Migration chạy thành công


**Tests**: integration  
**Gate**: full — verify tables + indexes exist

**Commit**: `feat(db): add tenant configuration and policy snapshot tables`

---

### T4: Tạo PostgreSQL Schema — Threat Intel, Alerting & Audit Tables + Triggers + RLS

**What**: Viết migration cho `feed_sources`, `feed_runs`, `reputation_entries`, `feed_conflicts`, `telegram_configs`, `alerts`, `audit_logs`. Kèm trigger functions (`check_tenant_ip_ownership`, `log_services_change`, `log_generic_change`), RLS policies cho 4 bảng.  
**Where**: `database/migrations/003_init_threatintel_alerting_audit.up.sql`, `.down.sql`  
**Depends on**: T3  
**Reuses**: DDL, Trigger functions, RLS policies từ PRD.md Sections 5.2, 5.3  

**Done when**:
- [x] 7 bảng mới được tạo (feed_sources, feed_runs, reputation_entries, feed_conflicts, telegram_configs, alerts, audit_logs)
- [x] GiST index `idx_reputation_entries_cidr` tồn tại
- [x] B-Tree index `idx_alerts_dedupe` tồn tại
- [x] Trigger `check_tenant_ip_ownership()` hoạt động trên `services`, `whitelist`, `blacklist`, `rules`
- [x] Trigger `log_services_change()` + `log_generic_change()` hoạt động trên tất cả 6 bảng nhạy cảm
- [x] RLS enabled + policies cho `services`, `whitelist`, `rules`, `telegram_configs`
- [x] Down migration xóa sạch tất cả


**Tests**: integration  
**Gate**: full — migration up + verify triggers fire + RLS filters data

**Commit**: `feat(db): add threat intel, alerting, audit tables with triggers and RLS`

---

### T5: Integration Test cho Database Schema

**What**: Viết integration tests Go xác minh toàn bộ schema: RLS cô lập data giữa tenants, IP ownership trigger từ chối CIDR sai, audit logs tự động ghi vết.  
**Where**: `database/integration_test.go`  
**Depends on**: T4  
**Reuses**: None  

**Done when**:
- [x] Test RLS: User A không thấy services của User B (≥3 test cases)
- [x] Test IP Ownership: INSERT services với CIDR ngoài tenant_ip_allocations → RAISE EXCEPTION (≥2 test cases)
- [x] Test Audit Trail: INSERT/UPDATE/DELETE trên services → audit_logs ghi nhận đúng actor + reason (≥3 test cases)
- [x] Test Admin bypass RLS: Admin thấy tất cả records
- [x] Gate check passes: `make alerting-postgres-test`
- [x] Test count: ≥11 tests pass


**Tests**: integration  
**Gate**: full — `make alerting-postgres-test`

**Commit**: `test(db): add integration tests for RLS, IP ownership, and audit trails`

---

### Phase 2: Core Control Plane (Parallel OK)

---

### T6: Go HTTP Server & Router Setup [P]

**What**: Tạo HTTP Server cơ bản với route registration, middleware chain skeleton, CORS handler, và graceful shutdown.  
**Where**: `internal/control/server.go`, `cmd/control/main.go`  
**Depends on**: T5  
**Reuses**: Go `net/http` stdlib  

**Done when**:
- [x] `NewServer(cfg, db)` constructor hoạt động
- [x] `ListenAndServe` khởi chạy server trên port cấu hình
- [x] Middleware chain: `RateLimit → CORS → Auth → RBAC → Handler` (stubs)
- [x] Graceful shutdown với context cancellation
- [x] Health check endpoint `GET /healthz` trả về 200
- [x] Unit tests: ≥3 tests (server init, health check, graceful shutdown)
- [x] Gate check passes: `go test ./internal/control/...`


**Tests**: unit  
**Gate**: quick — `go test ./internal/control/ -run Server`

**Commit**: `feat(control): add HTTP server with middleware chain and graceful shutdown`

---

### T7: Authentication Module — JWT & Session Management [P]

**What**: Implement Register, Login, ValidateJWT, session token sinh bằng CSPRNG + SHA-256 hash.  
**Where**: `internal/control/auth/auth.go`  
**Depends on**: T5  
**Reuses**: `golang.org/x/crypto/bcrypt`, `crypto/rand`, `crypto/sha256`  

**Done when**:
- [x] `Register(username, password, role)` → hash Bcrypt + INSERT app_users
- [x] `Login(username, password)` → verify Bcrypt + sinh JWT token
- [x] `ValidateJWT(token)` → parse + verify claims + return `Claims` struct
- [x] Session token = 32-byte CSPRNG → SHA-256 hash → stored in `user_sessions.token_hash`
- [x] JWT Claims struct đúng design: `UserID, Role, ViewOwnerUserID, AdminUserID, IsImpersonation`
- [x] Unit tests: ≥6 tests (register, login success, login fail, JWT valid, JWT expired, session creation)
- [x] Gate check passes: `go test ./internal/control/auth/...`


**Tests**: unit  
**Gate**: quick — `go test ./internal/control/auth/`

**Commit**: `feat(auth): add JWT authentication with Bcrypt and CSPRNG session tokens`

---

### T8: RBAC Middleware — Role-Based Access Control [P]

**What**: Implement `RequireRole`, `ImpersonationGuard`, `SetDBSession` middlewares.  
**Where**: `internal/control/middleware/rbac.go`, `internal/control/middleware/impersonation.go`  
**Depends on**: T5  
**Reuses**: JWT Claims from T7 interface (interface-compatible, not import-dependent)  

**Done when**:
- [x] `RequireRole("admin")` → 403 nếu role không khớp
- [x] `ImpersonationGuard()` → 403 cho POST/PUT/PATCH/DELETE khi `is_impersonation=true`
- [x] `ImpersonationGuard()` → cho phép GET khi `is_impersonation=true`
- [x] `SetDBSession(db)` → `SET LOCAL app.current_actor_id`, `SET LOCAL app.current_reason` trước mỗi handler
- [x] Unit tests: ≥5 tests (role match, role reject, impersonation block mutation, impersonation allow read, DB session set)
- [x] Gate check passes: `go test ./internal/control/middleware/...`


**Tests**: unit  
**Gate**: quick — `go test ./internal/control/middleware/ -run 'RBAC|Impersonation'`

**Commit**: `feat(middleware): add RBAC role check and impersonation guard`

---

### T9: Rate Limiter Middleware [P]

**What**: Implement token bucket rate limiter middleware cho API endpoints.  
**Where**: `internal/control/middleware/ratelimit.go`  
**Depends on**: T5  
**Reuses**: `golang.org/x/time/rate` hoặc custom token bucket  

**Done when**:
- [x] `RateLimiter(rps, burst)` middleware hoạt động
- [x] Trả 429 Too Many Requests khi vượt ngưỡng
- [x] Per-IP rate limiting
- [x] Unit tests: ≥3 tests (under limit pass, over limit block, burst allowance)
- [x] Gate check passes: `go test ./internal/control/middleware/ -run RateLimit`


**Tests**: unit  
**Gate**: quick

**Commit**: `feat(middleware): add per-IP rate limiter with token bucket`

---

### T10: AES-256-GCM Encryption Service [P]

**What**: Implement `Encrypt`, `Decrypt`, `MaskSensitive` cho dữ liệu nhạy cảm.  
**Where**: `internal/control/crypto/encryptor.go`  
**Depends on**: T5  
**Reuses**: `crypto/aes`, `crypto/cipher`, `crypto/rand`  

**Done when**:
- [x] `Encrypt(plaintext)` → AES-256-GCM với random 12-byte IV
- [x] `Decrypt(ciphertext)` → giải mã thành công
- [x] Stored format: `IV (12 bytes) || Ciphertext || GCM Tag (16 bytes)`
- [x] Key loaded từ `os.Getenv("ANTIDDOS_ENCRYPTION_KEY")` (32-byte hex)
- [x] `MaskSensitive(value)` → `"*****"`
- [x] Encrypt → Decrypt roundtrip hoạt động
- [x] Unit tests: ≥4 tests (encrypt/decrypt roundtrip, wrong key fails, mask output, nil/empty input)
- [x] Gate check passes: `go test ./internal/control/crypto/...`


**Tests**: unit  
**Gate**: quick

**Commit**: `feat(crypto): add AES-256-GCM encryption service with key rotation support`

---

### T11: Admin Impersonation Token Generator [P]

**What**: Implement `CreateImpersonationToken` sinh JWT token giả lập chỉ đọc với TTL 15 phút.  
**Where**: `internal/control/auth/impersonation.go`  
**Depends on**: T5  
**Reuses**: JWT Claims struct  

**Done when**:
- [x] `CreateImpersonationToken(adminID, targetUserID, reason)` sinh JWT chứa `view_owner_user_id`, `admin_user_id`, `is_impersonation: true`
- [x] TTL tối đa 15 phút
- [x] Ghi `admin_impersonation_logs` entry vào DB khi sinh token
- [x] Unit tests: ≥3 tests (token generation, TTL validation, claims extraction)
- [x] Gate check passes: `go test ./internal/control/auth/...`


**Tests**: unit  
**Gate**: quick

**Commit**: `feat(auth): add admin impersonation token with 15-minute TTL`

---

### T12: Policy Compiler — Snapshot Builder & Ed25519 Signing [P]

**What**: Implement `Compile`, `Sign`, `ResolveConflicts`, `FilterInfrastructureIPs` cho PolicySnapshot.  
**Where**: `internal/control/policy/compiler.go`  
**Depends on**: T5  
**Reuses**: `crypto/ed25519`, `crypto/sha256`  

**Done when**:
- [x] `Compile(ownerUserID)` → SELECT whitelist + blacklist + rules + udp_ports → `PolicySnapshot` JSON struct
- [x] `Sign(snapshot)` → tính SHA-256 → ký Ed25519 → ghi vào `signature` field
- [x] `ResolveConflicts(ownerUserID, blacklist)` → loại bỏ IP trùng whitelist dựa trên `feed_conflicts` status
- [x] `FilterInfrastructureIPs(entries)` → loại bỏ Hardcoded Infrastructure Whitelist
- [x] PolicySnapshot struct đúng design (Version, SHA256, Signature, Whitelist, Blacklist, UDPPortBlocks, Rules)
- [x] Unit tests: ≥5 tests (compile output, sign verify, conflict resolution unresolved, conflict resolution blocked, infra filter)
- [x] Gate check passes: `go test ./internal/control/policy/...`


**Tests**: unit  
**Gate**: quick

**Commit**: `feat(policy): add policy compiler with Ed25519 signing and conflict resolution`

---

### T13: REST API Handlers — CRUD Services, Rules, Whitelist, Blacklist, Snapshots

**What**: Implement HTTP handlers cho tất cả CRUD API endpoints theo design REST API Endpoints section.  
**Where**: `internal/control/handlers/services.go`, `rules.go`, `whitelist.go`, `blacklist.go`, `snapshots.go`, `admin.go`, `agent_api.go`, `nodes.go`  
**Depends on**: T5  
**Reuses**: Database queries, middleware interfaces  

**Done when**:
- [x] `GET/POST/PUT/DELETE /api/v1/services` hoạt động
- [x] `GET/POST/PUT/DELETE /api/v1/rules` hoạt động
- [x] `GET/POST/DELETE /api/v1/whitelist` hoạt động
- [x] `GET/POST/DELETE /api/v1/blacklist` hoạt động
- [x] `GET/POST /api/v1/snapshots` hoạt động (backup/restore)
- [x] `GET /api/v1/agent/snapshot` trả PolicySnapshot JSON
- [x] `POST /api/v1/admin/impersonate` sinh impersonation token
- [x] `GET /api/v1/alerts`, `GET /api/v1/audit-logs` hoạt động
- [x] Tất cả handlers bắt buộc nhập `reason` cho mutations
- [x] Sensitive fields được mask (`*****`) trong responses
- [x] Unit tests: ≥12 tests (CRUD success + permission denied + impersonation block cho mỗi resource type)
- [x] Gate check passes: `go test ./internal/control/handlers/...`

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(handlers): add REST API handlers for all CRUD endpoints`

---

### T14: Wire Server — Kết nối tất cả modules Control Plane

**What**: Kết nối T6-T13 lại với nhau: đăng ký routes, inject middleware chain, wire database, start server.  
**Where**: `internal/control/server.go` (update), `cmd/control/main.go` (update)  
**Depends on**: T6, T7, T8, T9, T10, T11, T12, T13  
**Reuses**: Tất cả modules từ T6-T13  

**Done when**:
- [x] Server khởi chạy thành công với đầy đủ routes
- [x] Middleware chain hoạt động end-to-end: RateLimit → CORS → Auth(JWT) → RBAC → ImpersonationGuard → Handler
- [x] Config loaded từ YAML file hoặc env vars
- [x] Integration test: POST /api/v1/services → trigger DB audit log → verify
- [x] Gate check passes: `go test ./internal/control/ -run 'ControlCoreIntegration|DashboardAPIIntegration'`
- [x] Test count: ≥5 integration tests pass

**Tests**: integration  
**Gate**: full

**Commit**: `feat(control): wire all modules into HTTP server with full middleware chain`

---

### Phase 3: eBPF/XDP Data Plane (Sequential)

---

### T15: eBPF Maps & Structs Header File

**What**: Tạo header file định nghĩa tất cả eBPF map structures và data types theo design Section 1.2-1.3.  
**Where**: `dataplane/xdp_maps.h`  
**Depends on**: T14  
**Reuses**: C struct definitions từ design  

**Done when**:
- [ ] Tất cả 9 map definitions: `active_slot_map`, `whitelist_map_0/1`, `blacklist_map_0/1`, `udp_ports_map_0/1`, `custom_rules_map_0/1`, `rate_limit_stats`, `tx_devmap`, `xdp_events_map`, `tail_call_map`
- [ ] Tất cả struct definitions: `lpm_key_v4`, `blacklist_value`, `custom_rule`, `xdp_drop_event`
- [ ] Biên dịch thành công với `clang -target bpf`
- [ ] Gate check: `make -C dataplane build` (compile only)

**Tests**: build  
**Gate**: build

**Commit**: `feat(dataplane): add eBPF map definitions and data structures`

---

### T16: eBPF Packet Parser Header

**What**: Tạo helper functions phân tích Ethernet/IPv4/TCP/UDP headers từ `xdp_md *ctx`.  
**Where**: `dataplane/xdp_parser.h`  
**Depends on**: T15  
**Reuses**: `libbpf` CO-RE macros  

**Done when**:
- [ ] `parse_ethhdr()` → trích xuất Ethernet header
- [ ] `parse_iphdr()` → trích xuất IPv4 header + bounds checking
- [ ] `parse_tcphdr()` / `parse_udphdr()` → trích xuất L4 headers
- [ ] Bounds checking đảm bảo eBPF verifier không từ chối
- [ ] Biên dịch thành công

**Tests**: build  
**Gate**: build

**Commit**: `feat(dataplane): add packet parsing helper functions`

---

### T17: eBPF XDP Main Program + Tail Calls

**What**: Implement `xdp_main`, `xdp_whitelist_check`, `xdp_blacklist_check`, `xdp_rules_check`, `xdp_redirect_engine` theo Packet Processing Flow trong design.  
**Where**: `dataplane/xdp_antiddos.c`  
**Depends on**: T15, T16  
**Reuses**: Maps từ T15, parser từ T16  

**Done when**:
- [ ] `xdp_main` → parse headers → đọc `active_slot_map` → tail call đến whitelist check
- [ ] `xdp_whitelist_check` → LPM Trie lookup → XDP_PASS (hit) hoặc tail call blacklist (miss)
- [ ] `xdp_blacklist_check` → LPM Trie lookup + expiry check → XDP_DROP (hit) hoặc tail call rules (miss/expired)
- [ ] `xdp_rules_check` → array scan 256 rules + rate limiting → action (Drop/Accept/Redirect)
- [ ] `xdp_redirect_engine` → `bpf_redirect_map(tx_devmap)` → XDP_DROP on failure
- [ ] Drop events → `bpf_perf_event_output` gửi `xdp_drop_event` về userspace
- [ ] Biên dịch CO-RE thành công → bytecode ELF file
- [ ] eBPF verifier chấp nhận chương trình
- [ ] Gate check: `make -C dataplane build` + verifier pass

**Tests**: build  
**Gate**: build — `clang -target bpf -O2 -g -c xdp_antiddos.c -o xdp_antiddos.o`

**Commit**: `feat(dataplane): implement XDP packet processing pipeline with tail calls`

---

### Phase 4: Node Agent (Sequential)

---

### T18: Agent Core — Main Loop & Configuration

**What**: Tạo Agent entrypoint: CLI flags, config loading, main loop với heartbeat timer + snapshot polling.  
**Where**: `agent/agent.go`, `agent/config/config.go`, `cmd/agent/main.go`  
**Depends on**: T17  
**Reuses**: None  

**Done when**:
- [ ] Config loaded từ YAML: control_plane_url, mtls_cert_path, mtls_key_path, poll_interval, wan_interface, output_interface
- [ ] Main loop: heartbeat mỗi 5s + snapshot poll
- [ ] Context-based graceful shutdown
- [ ] Unit tests: ≥3 tests (config loading, loop lifecycle, shutdown)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(agent): add core agent loop with configuration and graceful shutdown`

---

### T19: Agent mTLS Client & Snapshot Polling

**What**: Implement `PollSnapshot` với mTLS authentication, `VerifySignature` Ed25519 verification.  
**Where**: `agent/agent.go` (update)  
**Depends on**: T18  
**Reuses**: `crypto/tls`, `crypto/ed25519`  

**Done when**:
- [ ] `PollSnapshot()` → GET `/api/v1/agent/snapshot` qua mTLS
- [ ] mTLS config: Client cert + CA cert verification
- [ ] `VerifySignature(snapshot)` → verify Ed25519 signature trên SHA-256 hash
- [ ] Reject snapshot nếu signature invalid → giữ maps hiện tại
- [ ] Exponential backoff khi Control Plane unreachable
- [ ] Unit tests: ≥4 tests (poll success, signature valid, signature invalid reject, backoff behavior)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(agent): add mTLS snapshot polling with Ed25519 signature verification`

---

### T20: Double-Buffer Manager

**What**: Implement `GetInactiveSlot`, `LoadMaps`, `SwapSlot`, `CleanupOldSlot` với Grace Period.  
**Where**: `agent/buffer/manager.go`  
**Depends on**: T19  
**Reuses**: `cilium/ebpf`  

**Done when**:
- [ ] `GetInactiveSlot()` → đọc `active_slot_map[0]` → return slot rảnh (0→1, 1→0)
- [ ] `LoadMaps(slot, snapshot)` → xóa maps cũ + bulk write whitelist/blacklist/rules/udp_ports vào slot tương ứng
- [ ] `SwapSlot(newActive)` → ghi nguyên tử `active_slot_map[0] = newActive`
- [ ] `CleanupOldSlot(slot)` → xóa dọn maps cũ **SAU** Grace Period (50-100ms)
- [ ] Full flow: GetInactiveSlot → LoadMaps → SwapSlot → sleep(GracePeriod) → CleanupOldSlot
- [ ] Unit tests: ≥4 tests (slot toggle, load maps, swap atomic, grace period timing)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(agent/buffer): implement double-buffering A/B map swap with grace period`

---

### T21: ARP/Neighbor Resolver & Spoofing Detection

**What**: Implement `Resolve`, `Monitor`, `ValidateMAC` theo ARP Resolver Flowchart trong design.  
**Where**: `agent/arp/resolver.go`  
**Depends on**: T20  
**Reuses**: `net` stdlib, Linux `/proc/net/arp`  

**Done when**:
- [ ] `Resolve(ifname, gatewayIP)` → query ARP cache → return MAC
- [ ] `Monitor(ctx)` → giám sát thay đổi ARP cache → emit `ARPChange` events
- [ ] `ValidateMAC()` → kiểm tra MAC thay đổi + so sánh static ARP config
- [ ] Fail-Closed: nếu Resolve thất bại → cấu hình rule drop + gửi Critical alert
- [ ] ARP Spoofing: MAC thay đổi + có static ARP → giữ MAC cũ + cảnh báo khẩn cấp
- [ ] Unit tests: ≥4 tests (resolve success, resolve fail → fail-closed, MAC change detected, spoofing alert)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(agent/arp): add ARP resolver with spoofing detection and fail-closed`

---

### T22: Telemetry Reader & Heartbeat Reporter

**What**: Implement perf ring buffer reader cho drop events + heartbeat reporter.  
**Where**: `agent/telemetry/reader.go`, `agent/heartbeat/reporter.go`  
**Depends on**: T21  
**Reuses**: `cilium/ebpf/perf`  

**Done when**:
- [ ] `Reader.Start(ctx)` → mở perf reader trên `xdp_events_map`
- [ ] `Aggregate(events, window)` → gom events trùng lặp (cùng src/dst IP, port, reason) → count
- [ ] `Flush(ctx)` → POST batch events lên `/api/v1/agent/telemetry`
- [ ] `HeartbeatPayload` struct đúng design (Hostname, WanIP, XDPMode, PolicyVersion, CPU/Mem, PPS/BPS)
- [ ] `Reporter.Report(ctx)` → thu thập metrics + POST `/api/v1/agent/heartbeat`
- [ ] Unit tests: ≥4 tests (event aggregation, flush batch, heartbeat payload, reporter interval)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(agent): add telemetry reader with event aggregation and heartbeat reporter`

---

### Phase 5: Threat Feeds & Alerting

---

### T23: Feed Ingestion Scheduler [P]

**What**: Implement Cron scheduler, feed download với anti-SSRF, bulk insert, conflict detection.  
**Where**: `internal/control/feeds/scheduler.go`  
**Depends on**: T14  
**Reuses**: `net/http`, Database  

**Done when**:
- [ ] `Start(ctx)` → khởi chạy Cron jobs per feed_source
- [ ] `IngestFeed(feedSource)` → HTTP GET → parse JSON format A/B → bulk insert `reputation_entries`
- [ ] `ValidateURL()` → chặn SSRF: loại bỏ IP 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
- [ ] DNS Rebinding protection: kết nối trực tiếp đến IP + Host Header
- [ ] Size limit: max 10MB, max 50,000 IPs/feed
- [ ] `DetectConflicts(feedSourceID)` → so khớp CIDR `&&` whitelist → tạo `feed_conflicts` records
- [ ] Ingestion Isolation: mỗi feed trong DB transaction riêng, xóa entries cũ trước bulk insert
- [ ] Unit tests: ≥6 tests (ingest success, SSRF blocked, size limit, DNS rebind protection, conflict detection, isolation)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(feeds): add threat feed ingestion with anti-SSRF and conflict detection`

---

### T24: Telegram Alert Dispatcher [P]

**What**: Implement deduplication/throttling cảnh báo Telegram theo Telegram Dedup Flowchart trong design.  
**Where**: `internal/control/alerting/dispatcher.go`  
**Depends on**: T14  
**Reuses**: `net/http`, Database `alerts` table  

**Done when**:
- [ ] `ProcessTelemetryBatch(events)` → xử lý batch events từ Agent
- [ ] `ShouldDispatch(dedupeKey, 60)` → query DB: tìm alert cùng key trong 60s
- [ ] Nếu tìm thấy → increment `dispatch_count` + update `metadata` JSONB → KHÔNG gửi Telegram
- [ ] Nếu không tìm thấy → INSERT alert mới → format HTML → POST Telegram API
- [ ] `FormatAlertHTML(alert)` → render HTML template cho Telegram message
- [ ] `SendTelegram(config, message)` → POST Telegram Bot API + retry 3 lần với backoff
- [ ] Telegram bot_token giải mã từ AES-256-GCM trước khi gọi API
- [ ] Unit tests: ≥5 tests (dedup found skip, dedup not found send, HTML format, API retry, token decrypt)
- [ ] Gate check passes

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(alerting): add Telegram dispatcher with deduplication and throttling`

---

### T25: Integration Test — Feed Conflict + Alert Flow

**What**: Integration test end-to-end: ingest feed → detect conflict → verify whitelist wins → fire alert → verify dedup.  
**Where**: `internal/control/feeds/integration_test.go`, `internal/control/alerting/integration_test.go`  
**Depends on**: T23, T24  
**Reuses**: Database  

**Done when**:
- [ ] Test: Add whitelist IP → ingest feed chứa IP đó → verify `feed_conflicts` record created
- [ ] Test: Compile snapshot → verify conflicting IP loại bỏ khỏi blacklist (whitelist wins)
- [ ] Test: Fire 10 alerts cùng dedupe_key → verify chỉ 1 tin nhắn Telegram, `dispatch_count = 10`
- [ ] Gate check passes: `make alerting-postgres-test`
- [ ] Test count: ≥3 integration tests pass

**Tests**: integration  
**Gate**: full

**Commit**: `test: add integration tests for feed conflict resolution and alert deduplication`

---

### Phase 6: React Dashboard

---

### T26: React Project Initialization & Design System

**What**: Khởi tạo Vite + React project, setup Vanilla CSS design system, font, color palette.  
**Where**: `ui/` (toàn bộ)  
**Depends on**: T14 (cần API endpoints để test)  
**Reuses**: Vite template  

**Done when**:
- [ ] `npx create-vite@latest ./ui --template react`
- [ ] `index.css` chứa design system: CSS variables, typography (Inter/Roboto), color palette, dark mode
- [ ] React Router configured với tất cả routes từ design
- [ ] `App.jsx` có sidebar layout + route rendering
- [ ] `npm run dev` khởi chạy thành công
- [ ] `npm run build` build thành công không lỗi

**Tests**: build  
**Gate**: build — `make ui-build`

**Commit**: `feat(ui): initialize React dashboard with Vite and Vanilla CSS design system`

---

### T27: Auth Context & API Client [P]

**What**: Implement `AuthContext` (login, logout, token management) và `apiClient` HTTP wrapper.  
**Where**: `ui/src/contexts/AuthContext.jsx`, `ui/src/api/client.js`  
**Depends on**: T26  
**Reuses**: `fetch` API  

**Done when**:
- [ ] `useAuth()` hook: `{ user, token, isImpersonating, login, logout }`
- [ ] `apiClient.get/post/put/delete` auto-attach JWT `Authorization: Bearer` header
- [ ] Auto-redirect to `/login` on 401
- [ ] Impersonation state detection từ JWT claims
- [ ] Login page functional
- [ ] Unit tests: ≥3 tests (auth state, API client header, 401 redirect)

**Tests**: unit  
**Gate**: quick — `make ui-test`

**Commit**: `feat(ui): add auth context and API client with JWT auto-attach`

---

### T28: Shared UI Components — Sidebar, DataTable, ImpersonationBanner [P]

**What**: Implement reusable UI components: Sidebar navigation, DataTable, ImpersonationBanner, Charts placeholder.  
**Where**: `ui/src/components/Sidebar.jsx`, `DataTable.jsx`, `ImpersonationBanner.jsx`, `Charts.jsx`  
**Depends on**: T26  
**Reuses**: Vanilla CSS design system  

**Done when**:
- [ ] Sidebar: 3 nhóm (Operation, Configuration, Setting) + active state highlighting
- [ ] DataTable: sortable columns, pagination, search filter
- [ ] ImpersonationBanner: hiển thị khi `isImpersonating=true`, cảnh báo read-only
- [ ] Charts placeholder: component wrapper cho biểu đồ realtime
- [ ] Unit tests: ≥3 tests (sidebar rendering, table pagination, banner visibility)

**Tests**: unit  
**Gate**: quick — `make ui-test`

**Commit**: `feat(ui): add shared sidebar, data table, and impersonation banner components`

---

### T29: Dashboard Page — PPS/BPS Charts & Node Status [P]

**What**: Implement Dashboard page với biểu đồ realtime PPS/BPS và bảng trạng thái Node Agent.  
**Where**: `ui/src/pages/Dashboard.jsx`  
**Depends on**: T26  
**Reuses**: Charts component, DataTable, API client  

**Done when**:
- [ ] Biểu đồ PPS (Packets per second) realtime (polling hoặc WebSocket)
- [ ] Biểu đồ BPS (Bits per second) realtime
- [ ] Widget sự cố mới nhất (severity, type, affected service)
- [ ] Bảng trạng thái Node Agent (hostname, version, status, last heartbeat)
- [ ] Auto-refresh data mỗi 5 giây
- [ ] Unit tests: ≥2 tests (chart rendering, node table data)

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(ui): add dashboard page with realtime PPS/BPS charts and node status`

---

### T30: Configuration Pages — Services, Rules, Whitelist, Blacklist [P]

**What**: Implement CRUD pages cho Services, Rules, Whitelist, Blacklist.  
**Where**: `ui/src/pages/Services.jsx`, `Rules.jsx`, `Whitelist.jsx`, `Blacklist.jsx`  
**Depends on**: T26  
**Reuses**: DataTable, API client, form validation  

**Done when**:
- [ ] Services: list + create/edit form + delete (CIDR validation, required reason field)
- [ ] Rules: list + create/edit form + delete (protocol, port range, action)
- [ ] Whitelist: list + add/remove (CIDR validation)
- [ ] Blacklist: list + add/remove. Threat Feed entries hiển thị icon khóa `editable=false`
- [ ] Tất cả forms ẩn nút ghi/xóa khi `isImpersonating=true`
- [ ] Unit tests: ≥4 tests (form submission, validation, impersonation hide, feed lock icon)

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(ui): add CRUD pages for services, rules, whitelist, and blacklist`

---

### T31: Operation Pages — Incidents, Events [P]

**What**: Implement Incidents (admin-only: Telegram config + alert history) và Events (audit logs) pages.  
**Where**: `ui/src/pages/Incidents.jsx`, `Events.jsx`  
**Depends on**: T26  
**Reuses**: DataTable, API client  

**Done when**:
- [ ] Incidents: Telegram config form (bot_token masked, chat_id, parse_mode) + test alert button
- [ ] Incidents: Alert history table (severity, type, dispatch_count, metadata expand)
- [ ] Events: Audit log table với search (keyword, actor_id, timestamp range)
- [ ] Admin-only access check cho Incidents
- [ ] Unit tests: ≥3 tests

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(ui): add incidents and events pages for operations monitoring`

---

### T32: Setting Pages — Snapshots, Accounts, Nodes, Reputation, UDPPorts [P]

**What**: Implement Snapshots (backup/restore), Accounts (admin CRUD + View Config), Nodes, Reputation Feeds, UDP Ports.  
**Where**: `ui/src/pages/Snapshots.jsx`, `Accounts.jsx`, `Nodes.jsx`, `Reputation.jsx`, `UDPPorts.jsx`  
**Depends on**: T26  
**Reuses**: DataTable, API client  

**Done when**:
- [ ] Snapshots: version grid + Backup (with reason) + Restore buttons
- [ ] Accounts (admin-only): create/suspend user + "View Config" impersonation button
- [ ] Nodes: list (hostname, WAN IP, XDP mode, version, last heartbeat)
- [ ] Reputation (admin-only): feed source CRUD + manual sync button + conflict management table
- [ ] UDP Ports: add/remove port block entries
- [ ] Unit tests: ≥4 tests

**Tests**: unit  
**Gate**: quick

**Commit**: `feat(ui): add setting pages for snapshots, accounts, nodes, and reputation`

---

### T33: Wire Dashboard — Kết nối tất cả UI pages

**What**: Kết nối tất cả pages vào router, verify full navigation, responsive layout.  
**Where**: `ui/src/App.jsx` (update)  
**Depends on**: T27, T28, T29, T30, T31, T32  
**Reuses**: React Router  

**Done when**:
- [ ] Tất cả 12 routes hoạt động và navigate chính xác
- [ ] Sidebar highlighting đúng cho route hiện tại
- [ ] Login → redirect to Dashboard
- [ ] Admin routes hiển thị/ẩn theo role
- [ ] Impersonation mode hoạt động end-to-end (banner + readonly)
- [ ] `npm run build` thành công không warnings
- [ ] Gate check: `make ui-build` + `make ui-test`

**Tests**: unit  
**Gate**: full — `make ui-test` + `make ui-build`

**Commit**: `feat(ui): wire all dashboard pages with routing and responsive layout`

---

### Phase 7: Integration & Polish

---

### T34: Systemd Service Files & Configuration Templates

**What**: Tạo systemd unit file cho Agent daemon, example YAML configs cho Control Plane và Agent.  
**Where**: `configs/systemd/antiddos-agent.service`, `configs/control.example.yaml`, `configs/agent.example.yaml`  
**Depends on**: T22  
**Reuses**: None  

**Done when**:
- [ ] Systemd unit file: `Type=simple`, `Restart=always`, `User=root`, `ExecStart`
- [ ] `control.example.yaml`: listen_addr, db_dsn, jwt_secret, ed25519_private_key, encryption_key
- [ ] `agent.example.yaml`: control_plane_url, mtls_cert, mtls_key, wan_interface, output_interface, poll_interval
- [ ] `systemctl daemon-reload` không lỗi

**Tests**: none  
**Gate**: build

**Commit**: `chore: add systemd service file and configuration templates`

---

### T35: End-to-End Integration Test

**What**: Kiểm thử luồng hoàn chỉnh: Dashboard → API → DB → Agent → eBPF maps.  
**Where**: `tests/e2e/`  
**Depends on**: T33, T34  
**Reuses**: Playwright (nếu cần UI test), Go test framework  

**Done when**:
- [ ] Test: User login → create service → verify audit log → compile snapshot → verify snapshot JSON
- [ ] Test: Admin impersonate → verify read-only → verify 403 on mutation
- [ ] Test: Agent poll snapshot → verify Ed25519 → load maps → verify active_slot_map swap
- [ ] Test: Alert dedup: fire 100 events → verify 1 Telegram dispatch, dispatch_count=100
- [ ] Test: Feed ingest → conflict detect → whitelist wins in snapshot
- [ ] Gate check passes: all e2e tests pass
- [ ] Test count: ≥5 e2e tests

**Tests**: e2e  
**Gate**: full

**Commit**: `test: add end-to-end integration tests for full system flow`

---

## Parallel Execution Map

```
Phase 1 (Sequential):
  T1 ──→ T2 ──→ T3 ──→ T4 ──→ T5

Phase 2 (Parallel after T5):
  T5 complete, then:
    ├── T6  [P]  ┐
    ├── T7  [P]  │
    ├── T8  [P]  │
    ├── T9  [P]  ├── All merge → T14
    ├── T10 [P]  │
    ├── T11 [P]  │
    ├── T12 [P]  │
    └── T13      ┘

Phase 3 (Sequential after T14):
  T14 ──→ T15 ──→ T16 ──→ T17

Phase 4 (Sequential after T17):
  T17 ──→ T18 ──→ T19 ──→ T20 ──→ T21 ──→ T22

Phase 5 (Parallel after T14):
  T14 complete, then:
    ├── T23 [P]  ┐
    └── T24 [P]  ├── T25
                 ┘

Phase 6 (Sequential init → Parallel after T26):
  T14 ──→ T26, then:
    ├── T27 [P]  ┐
    ├── T28 [P]  │
    ├── T29 [P]  ├── All merge → T33
    ├── T30 [P]  │
    ├── T31 [P]  │
    └── T32 [P]  ┘

Phase 7 (Sequential):
  T22, T25, T33 complete, then:
    T34 ──→ T35
```

**Lưu ý:** Phase 3+4 (eBPF/Agent) có thể chạy song song với Phase 5+6 (Feeds/UI) vì không phụ thuộc nhau. Chỉ Phase 7 cần tất cả hoàn thành.

---

## Task Granularity Check

| Task | Scope | Status |
| --- | --- | --- |
| T1: Project structure | Files + dirs setup | ✅ Granular |
| T2: Identity tables | 3 tables + indexes | ✅ Granular |
| T3: Config tables | 6 tables + indexes | ✅ Granular |
| T4: Threat/Alert/Audit + Triggers + RLS | 7 tables + triggers + RLS | ⚠️ Cohesive (triggers/RLS depend on all tables) |
| T5: DB Integration tests | 1 test file | ✅ Granular |
| T6: HTTP Server | 1 server + 1 entrypoint | ✅ Granular |
| T7: Auth module | 1 module (4 functions) | ✅ Granular |
| T8: RBAC middleware | 2 files (same concern) | ✅ Granular |
| T9: Rate limiter | 1 middleware | ✅ Granular |
| T10: Encryption service | 1 module (3 functions) | ✅ Granular |
| T11: Impersonation token | 1 function + 1 DB write | ✅ Granular |
| T12: Policy compiler | 1 module (4 functions) | ✅ Granular |
| T13: REST API handlers | 8 handler files | ⚠️ Cohesive (all share same pattern) |
| T14: Wire server | 1 integration point | ✅ Granular |
| T15: eBPF maps header | 1 header file | ✅ Granular |
| T16: Packet parser header | 1 header file | ✅ Granular |
| T17: XDP main program | 1 C file (5 tail call functions) | ⚠️ Cohesive (tail calls must be in 1 file) |
| T18: Agent core | 2 files (main + config) | ✅ Granular |
| T19: mTLS + polling | 1 function update | ✅ Granular |
| T20: Double-buffer manager | 1 module | ✅ Granular |
| T21: ARP resolver | 1 module | ✅ Granular |
| T22: Telemetry + heartbeat | 2 files (same concern) | ✅ Granular |
| T23: Feed ingestion | 1 module | ✅ Granular |
| T24: Telegram dispatcher | 1 module | ✅ Granular |
| T25: Feed/Alert integration test | 1 test file | ✅ Granular |
| T26: React project init | Project setup | ✅ Granular |
| T27: Auth context + API client | 2 files (same concern) | ✅ Granular |
| T28: Shared UI components | 4 components (same layer) | ⚠️ Cohesive |
| T29: Dashboard page | 1 page | ✅ Granular |
| T30: Config pages | 4 pages (same CRUD pattern) | ⚠️ Cohesive |
| T31: Operation pages | 2 pages | ✅ Granular |
| T32: Setting pages | 5 pages (same pattern) | ⚠️ Cohesive |
| T33: Wire dashboard | 1 integration point | ✅ Granular |
| T34: Systemd + configs | Config files only | ✅ Granular |
| T35: E2E tests | 1 test suite | ✅ Granular |

**Tất cả ⚠️ đều là "cohesive" — các file liên quan chặt chẽ cùng pattern, không nên tách rời vì gây phân mảnh context.**

---

## Diagram-Definition Cross-Check

| Task | Depends On (body) | Diagram Shows | Status |
| --- | --- | --- | --- |
| T1 | None | None (start) | ✅ Match |
| T2 | T1 | T1 → T2 | ✅ Match |
| T3 | T2 | T2 → T3 | ✅ Match |
| T4 | T3 | T3 → T4 | ✅ Match |
| T5 | T4 | T4 → T5 | ✅ Match |
| T6 | T5 | T5 → T6 [P] | ✅ Match |
| T7 | T5 | T5 → T7 [P] | ✅ Match |
| T8 | T5 | T5 → T8 [P] | ✅ Match |
| T9 | T5 | T5 → T9 [P] | ✅ Match |
| T10 | T5 | T5 → T10 [P] | ✅ Match |
| T11 | T5 | T5 → T11 [P] | ✅ Match |
| T12 | T5 | T5 → T12 [P] | ✅ Match |
| T13 | T5 | T5 → T13 | ✅ Match |
| T14 | T6-T13 | T6-T13 → T14 | ✅ Match |
| T15 | T14 | T14 → T15 | ✅ Match |
| T16 | T15 | T15 → T16 | ✅ Match |
| T17 | T15, T16 | T15,T16 → T17 | ✅ Match |
| T18 | T17 | T17 → T18 | ✅ Match |
| T19 | T18 | T18 → T19 | ✅ Match |
| T20 | T19 | T19 → T20 | ✅ Match |
| T21 | T20 | T20 → T21 | ✅ Match |
| T22 | T21 | T21 → T22 | ✅ Match |
| T23 | T14 | T14 → T23 [P] | ✅ Match |
| T24 | T14 | T14 → T24 [P] | ✅ Match |
| T25 | T23, T24 | T23,T24 → T25 | ✅ Match |
| T26 | T14 | T14 → T26 | ✅ Match |
| T27 | T26 | T26 → T27 [P] | ✅ Match |
| T28 | T26 | T26 → T28 [P] | ✅ Match |
| T29 | T26 | T26 → T29 [P] | ✅ Match |
| T30 | T26 | T26 → T30 [P] | ✅ Match |
| T31 | T26 | T26 → T31 [P] | ✅ Match |
| T32 | T26 | T26 → T32 [P] | ✅ Match |
| T33 | T27-T32 | T27-T32 → T33 | ✅ Match |
| T34 | T22 | T22 → T34 | ✅ Match |
| T35 | T33, T34 | T33,T34 → T35 | ✅ Match |

**Kết quả: 35/35 ✅ Match — Không có mismatch.**

---

## Test Co-location Validation

| Task | Code Layer | Matrix Requires | Task Says | Status |
| --- | --- | --- | --- | --- |
| T1 | Project setup | none | none | ✅ OK |
| T2 | Database DDL | integration | integration | ✅ OK |
| T3 | Database DDL | integration | integration | ✅ OK |
| T4 | Database DDL + Triggers + RLS | integration | integration | ✅ OK |
| T5 | Database test | integration | integration | ✅ OK |
| T6 | Go Control Plane | unit | unit | ✅ OK |
| T7 | Go Control Plane | unit | unit | ✅ OK |
| T8 | Go Control Plane | unit | unit | ✅ OK |
| T9 | Go Control Plane | unit | unit | ✅ OK |
| T10 | Go Control Plane | unit | unit | ✅ OK |
| T11 | Go Control Plane | unit | unit | ✅ OK |
| T12 | Go Control Plane | unit | unit | ✅ OK |
| T13 | Go Control Plane | unit | unit | ✅ OK |
| T14 | Go Control Plane (integration) | integration | integration | ✅ OK |
| T15 | eBPF/XDP | build | build | ✅ OK |
| T16 | eBPF/XDP | build | build | ✅ OK |
| T17 | eBPF/XDP | build | build | ✅ OK |
| T18 | Go Node Agent | unit | unit | ✅ OK |
| T19 | Go Node Agent | unit | unit | ✅ OK |
| T20 | Go Node Agent | unit | unit | ✅ OK |
| T21 | Go Node Agent | unit | unit | ✅ OK |
| T22 | Go Node Agent | unit | unit | ✅ OK |
| T23 | Go Control Plane | unit | unit | ✅ OK |
| T24 | Go Control Plane | unit | unit | ✅ OK |
| T25 | Go Control Plane (integration) | integration | integration | ✅ OK |
| T26 | React Dashboard | build | build | ✅ OK |
| T27 | React Dashboard | unit | unit | ✅ OK |
| T28 | React Dashboard | unit | unit | ✅ OK |
| T29 | React Dashboard | unit | unit | ✅ OK |
| T30 | React Dashboard | unit | unit | ✅ OK |
| T31 | React Dashboard | unit | unit | ✅ OK |
| T32 | React Dashboard | unit | unit | ✅ OK |
| T33 | React Dashboard | unit | unit | ✅ OK |
| T34 | Config files | none | none | ✅ OK |
| T35 | E2E (cross-layer) | e2e | e2e | ✅ OK |

**Kết quả: 35/35 ✅ OK — Không có VIOLATION.**
