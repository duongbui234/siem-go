# 23: `jobs` giữ quyền chạy từng luật và dời mốc

**Status:** done
**Loại:** feature
**Khu vực:** detect, app, siemctl
**Thiết kế:** mục 3.7, 3.8, 3.11, 7 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/23-skip-locked-va-synctest.md`, `FOR UPDATE SKIP LOCKED`, gia hạn bằng goroutine, `testing/synctest`

**What to build:** Target `jobs` đăng ký luật, nhận quyền từng luật, gia hạn, dời mốc theo nhịp và nhả quyền. Chưa tính cảnh báo. `siemctl rule status` cho thấy mốc đang đi.

**Blocked by:** 20, 22

**Kiểm nhanh:** `go test -race -tags integration ./internal/detect/... && bin/siemctl rule status`

- [x] Đăng ký, nhận quyền, gia hạn, trả quyền bằng đúng câu SQL ở mục 3.7, 3.8
- [x] `TestLease_Synctest` với kho giả: chạy xong nhả quyền; gia hạn trúng 0 dòng thì huỷ; hết 25 giây không gia hạn được thì huỷ; tắt êm
- [x] `TestLease_TwoInstances` trên PostgreSQL thật: mỗi luật một chủ; thế hệ cũ không dời được mốc (INV-14)
- [x] PostgreSQL chết lúc khởi động: `jobs` không thoát, đăng ký ở nhịp sau
- [x] Cấu hình `jobs.*`; `siem_detect_mark_age_seconds`; `siemctl rule status`

## Comments

Xong ngày 25/12/2026. `detect.Scheduler`, `PostgresState`, `Service`; `siemctl rule status`. Khoá cấu hình mới chỉ có `jobs.rules_dir`; tài khoản ClickHouse của `jobs` thêm cùng việc tính cửa sổ (ticket 24). Cho tới lúc đó `jobs` dời mốc mà không xét gì, nên log tới trong khoảng đó sẽ không bao giờ được xét: chỉ chạy trên lab. `TestLease_TwoInstances` không bắt được việc bỏ `FOR UPDATE`, nên thêm `TestStateStore_ConcurrentAcquire`. Đã chạy `-target=jobs` trên lab.
