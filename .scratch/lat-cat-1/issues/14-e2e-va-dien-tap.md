# 14: E2E và diễn tập trong CI

**Status:** needs-triage
**Loại:** test
**Khu vực:** ops
**Bài học:** `docs/bai-hoc/lat-cat-1/14-test-tien-trinh-that.md`, "Test một tiến trình thật: `os/exec`, tín hiệu, và chờ mà không `Sleep`"

**What to build:** Mỗi lần push, CI dựng siem-go thật trên lab, phá nó theo các cách đã biết, và chứng minh sáu tiêu chí thoát.

**Blocked by:** 07, 08, 13

- [ ] Test build binary rồi chạy bằng `os/exec`, database và cổng ngẫu nhiên, dọn sạch cả khi test hỏng
- [ ] `TestE2E_BruteforceOneAlert_NFR13` (tiêu chí 1 và 6): so với tệp đáp án của `loggen`; chờ thêm ba nhịp rồi đếm lại vẫn một
- [ ] `TestE2E_KillAfter200_INV01` (tiêu chí 2, F-04): `kill -9` ở 20 thời điểm ngẫu nhiên có seed; số dòng trong kho ≥ số đã báo nhận, và mọi `event_id` đã báo nhận đều có mặt
- [ ] `TestE2E_StoreOutage_INV01` (tiêu chí 3): cắt ClickHouse bằng proxy TCP trong test; không container lab nào bị dừng
- [ ] Tiêu chí 4 và 5 chạy trên tiến trình thật
- [ ] NFR-03: đọc thấy sự kiện ngay sau 200. NFR-04: đo từ 200 tới cảnh báo với nhịp 60 s một lần, ghi vào spec
- [ ] Xanh 10 lần liên tiếp trên CI; tổng thời gian ghi vào LLD mục 18
- [ ] Sáu tiêu chí thoát tích trong `spec.md`, mỗi dòng trỏ tới test

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
