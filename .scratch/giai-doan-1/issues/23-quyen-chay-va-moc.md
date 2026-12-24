# 23: `jobs` giữ quyền chạy từng luật và dời mốc

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** detect, app, siemctl
**Thiết kế:** mục 3.7, 3.8, 3.11, 7 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/23-skip-locked-va-synctest.md`, `FOR UPDATE SKIP LOCKED`, gia hạn bằng goroutine, `testing/synctest`

**What to build:** Target `jobs` đăng ký luật, nhận quyền từng luật, gia hạn, dời mốc theo nhịp và nhả quyền. Chưa tính cảnh báo. `siemctl rule status` cho thấy mốc đang đi.

**Blocked by:** 20, 22

**Kiểm nhanh:** `go test -race -tags integration ./internal/detect/... && bin/siemctl rule status`

- [ ] Đăng ký, nhận quyền, gia hạn, trả quyền bằng đúng câu SQL ở mục 3.7, 3.8
- [ ] `TestLease_Synctest` với kho giả: chạy xong nhả quyền; gia hạn trúng 0 dòng thì huỷ; hết 25 giây không gia hạn được thì huỷ; tắt êm
- [ ] `TestLease_TwoInstances` trên PostgreSQL thật: mỗi luật một chủ; thế hệ cũ không dời được mốc (INV-14)
- [ ] PostgreSQL chết lúc khởi động: `jobs` không thoát, đăng ký ở nhịp sau
- [ ] Cấu hình `jobs.*`; `siem_detect_mark_age_seconds`; `siemctl rule status`

## Comments
