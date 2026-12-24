# 24: Tính cửa sổ bị chạm, ghi cảnh báo và mốc trong một giao dịch

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** detect, storage, app
**Thiết kế:** mục 3.9 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/24-mot-lan-chay-va-context.md`, `context.WithCancelCause`, giao dịch gồm nhiều việc ghi

**What to build:** Một đợt dò mật khẩu gửi qua HTTP thành đúng một cảnh báo đọc được qua API trong 2 phút.

**Blocked by:** 18, 23

**Kiểm nhanh:** `go test -race -tags integration ./internal/detect/... && make run  # rồi các lệnh ở mục 2`

- [ ] Các bước 1 tới 6 của mục 3.9; dời mốc có `lease_epoch` và `covered_until` trong `WHERE`; commit không rõ thì đọc lại
- [ ] `TestRule_LateEvents_INV07`: trễ 1 giờ và 25 giờ vẫn ra cảnh báo, chạy lại không ra cái thứ hai (INV-05)
- [ ] `TestRule_FrozenWorker_INV14`: đứng hình quá hạn quyền rồi tỉnh, lần ghi bị từ chối
- [ ] `TestRule_ClockSkew10s`: mốc không tăng; `TestRule_EmptyEntityStillAlerts` (ADR-0036 mục 2)
- [ ] `TestQuery_OneConnection_Nano24`: pool một kết nối, truy vấn và lần chạy luật vẫn xong
- [ ] Kho chết: giữ mốc, sống lại thì bù; `siem_detect_runs_total`, `siem_alerts_total`; log không có giá trị thực thể
- [ ] Lệnh ở mục 2 ra một cảnh báo đúng IP trên lab

## Comments
