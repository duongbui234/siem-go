# 10: Giờ theo múi giờ của bản cài

**Status:** done
**Loại:** feat
**Khu vực:** platform, siemctl, web, alert, notify, ops
**Thiết kế:** mục 3.8 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/10-time-location.md`, `time.Location`, `time/tzdata`, giờ mùa hè, cùng một thời điểm in ra hai kiểu

**What to build:** Web, câu "vì sao", thư và tin in `28/12 09:06 +07:00`. Đổi bằng `siemctl install timezone Asia/Ho_Chi_Minh`. JSON vẫn UTC.

**Blocked by:** 08 (một cảnh báo)

**Kiểm nhanh:** đổi múi giờ, tải lại trang: giờ đổi ngay, không phải khởi động lại

- [x] `TestReason_ShowsOffset`: mọi giờ in cho người đều có độ lệch, ở web, thư, tin
- [x] `TestRule_WindowIgnoresTimeZone_INV05`: đổi múi giờ rồi chạy lại cửa sổ cũ, `alert_id` không đổi
- [x] Tên múi giờ sai bị từ chối; chưa khai thì UTC và ghi `+00:00`
- [x] Bản cài mới lấy múi giờ của máy; bản cài đang chạy không tự đổi
- [x] JSON của REST và webhook không đổi một byte

## Comments

- 28/12/2026: xong. `TestRule_WindowIgnoresTimeZone_INV05` xanh ngay lần đầu: `detect` không đọc múi giờ, nên bài chỉ là chốt giữ chỗ đó.
- Webhook giữ từng byte cũ, kể cả tiêu đề và thân tin trong JSON của nó; chỉ thư, Telegram và Slack đổi sang múi giờ của bản cài.
- Thư của bản cài đang chạy đổi cách viết giờ ngay khi nâng (`2026-12-28T02:06:00Z` thành `28/12 02:06 +00:00`); múi giờ thì chỉ đổi khi gõ `siemctl install timezone`.
- Đã thử trên bản chạy thử: đổi múi giờ lúc `siem-go` đang chạy, tải lại trang thì giờ đổi ngay; `/v1/alerts/{id}` vẫn trả UTC.
