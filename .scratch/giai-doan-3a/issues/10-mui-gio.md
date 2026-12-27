# 10: Giờ theo múi giờ của bản cài

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, siemctl, web, alert, notify, ops
**Thiết kế:** mục 3.8 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/10-time-location.md`, `time.Location`, `time/tzdata`, giờ mùa hè, cùng một thời điểm in ra hai kiểu

**What to build:** Web, câu "vì sao", thư và tin in `28/12 09:06 +07:00`. Đổi bằng `siemctl install timezone Asia/Ho_Chi_Minh`. JSON vẫn UTC.

**Blocked by:** 08 (một cảnh báo)

**Kiểm nhanh:** đổi múi giờ, tải lại trang: giờ đổi ngay, không phải khởi động lại

- [ ] `TestReason_ShowsOffset`: mọi giờ in cho người đều có độ lệch, ở web, thư, tin
- [ ] `TestRule_WindowIgnoresTimeZone_INV05`: đổi múi giờ rồi chạy lại cửa sổ cũ, `alert_id` không đổi
- [ ] Tên múi giờ sai bị từ chối; chưa khai thì UTC và ghi `+00:00`
- [ ] Bản cài mới lấy múi giờ của máy; bản cài đang chạy không tự đổi
- [ ] JSON của REST và webhook không đổi một byte
