# 24: Tính cửa sổ bị chạm, ghi cảnh báo và mốc trong một giao dịch

**Status:** done
**Loại:** feature
**Khu vực:** detect, storage, app
**Thiết kế:** mục 3.9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/24-mot-lan-chay-va-context.md`, `context.WithCancelCause`, giao dịch gồm nhiều việc ghi

**What to build:** Một đợt dò mật khẩu gửi qua HTTP thành đúng một cảnh báo đọc được qua API trong 2 phút.

**Blocked by:** 18, 23

**Kiểm nhanh:** `go test -race -tags integration ./internal/detect/... && make run  # rồi các lệnh ở mục 2`

- [x] Các bước 1 tới 6 của mục 3.9; dời mốc có `lease_epoch` và `covered_until` trong `WHERE`; commit không rõ thì đọc lại
- [x] `TestRule_LateEvents_INV07`: trễ 1 giờ và 25 giờ vẫn ra cảnh báo, chạy lại không ra cái thứ hai (INV-05)
- [x] `TestRule_FrozenWorker_INV14`: đứng hình quá hạn quyền rồi tỉnh, lần ghi bị từ chối
- [x] `TestRule_ClockSkew10s`: mốc không tăng; `TestRule_EmptyEntityStillAlerts` (ADR-0036 mục 2)
- [x] `TestQuery_OneConnection_Nano24`: pool một kết nối, truy vấn và lần chạy luật vẫn xong
- [x] Kho chết: giữ mốc, sống lại thì bù; `siem_detect_runs_total`, `siem_alerts_total`; log không có giá trị thực thể
- [x] Lệnh ở mục 2 ra một cảnh báo đúng IP trên lab

## Comments

Xong ngày 25/12/2026. Lab: cảnh báo đọc được sau 62 giây, `src_endpoint.ip = 42.112.160.30`, 38 sự kiện (không phải `45.9.1.2`, 31 như mục 2 dự kiến; đã sửa LLD). Làm khác thiết kế một chỗ: câu dời mốc đứng đầu giao dịch (LLD 04 mục 3.9). Metric đường đọc hứa ở ticket 17 là `siem_detect_store_errors_total{kind}`. `TestQuery_OneConnection_Nano24` chỉ canh chắc phía PostgreSQL: với kết quả nhỏ, `clickhouse-go` trả kết nối trước khi ta duyệt, nên bỏ `Close` không làm bài đỏ.
