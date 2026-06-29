# Trạng thái Dự án

**Cập nhật Cuối:** 2026-06-29T13:50:00+07:00  
**Công việc Hiện tại:** TASKS Phase — 35 atomic tasks đã chia xong, chờ phê duyệt trước khi EXECUTE

---

## Các Quyết định Gần đây (Trong 60 ngày)

### AD-001: Sử dụng quy trình phát triển TLC Spec-Driven Development (2026-06-25)

**Quyết định:** Áp dụng phương pháp luận Spec-Driven của Tech Lead's Club để thiết kế và thực thi toàn bộ dự án này.  
**Lý do:** Dự án Anti-DDoS Scrubbing Gateway liên quan đến lập trình hệ thống cấp thấp (eBPF/XDP trong Kernel) và tích hợp các lớp phức tạp (Control Plane Go, Database RLS/Triggers, UI React). Cần có thiết kế và đặc tả cực kỳ rõ ràng để tránh sai sót.  
**Đánh đổi:** Tốn thêm thời gian chuẩn bị và lập kế hoạch ban đầu, nhưng giảm thiểu lỗi kiến trúc và thời gian sửa lỗi về sau.  
**Tác động:** Tất cả các tính năng tiếp theo đều sẽ đi qua các pha Specify → Design → Tasks → Execute trước khi lập trình.

### AD-002: Full System Design — Kiến trúc 5 lớp vận hành (2026-06-29)

**Quyết định:** Tạo design.md toàn hệ thống cho tất cả 4 milestones, định nghĩa đầy đủ component interfaces, data models, error handling và project structure.  
**Lý do:** Dự án có độ phức tạp Complex (multi-component: eBPF kernel C + Go Agent + Go Control Plane + PostgreSQL + React). Cần thiết kế tổng thể trước khi chia tasks để đảm bảo các lớp tương thích và giao tiếp đúng.  
**Đánh đổi:** Design doc dài nhưng bao quát, giúp mọi task phía sau đều có context rõ ràng.  
**Tác động:** File `.specs/features/full-system/design.md` là nguồn tham chiếu chính cho mọi task implementation.

---

## Các Blockers đang hoạt động

Hiện tại chưa ghi nhận blocker nào.

---

## Bài học Kinh nghiệm

Chưa có bài học nào được ghi nhận cho đến thời điểm hiện tại.

---

## Các Tác vụ Nhanh đã Hoàn thành

| #   | Mô tả | Ngày | Commit | Trạng thái |
| --- | ----- | ---- | ------ | ---------- |

---

## Các Ý tưởng Tạm hoãn

Các ý tưởng ghi nhận trong quá trình phát triển sẽ được đưa vào đây để tránh phình to phạm vi của v1 (scope creep).

---

## Danh sách Todos

Ghi nhận các luồng suy nghĩ và hành động đang thực hiện dở dang không nằm trong danh sách tasks chính.

- [ ] Thực hiện phân tích codebase/ brownfield mapping nếu có mã nguồn được thêm vào.

---

## Tùy chọn Ưu tiên (Preferences)

**Hướng dẫn Mô hình đã Hiển thị:** 2026-06-25T09:31:00+07:00
