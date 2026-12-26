# 37: Chuông canh ở ngoài

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** notify, ops
**Thiết kế:** mục 3.9 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/37-http-client-co-han.md`, `http.Client` có hạn, vì sao `http.DefaultClient` là bẫy

**What to build:** siem-go chết hẳn, máy mất điện, hay mọi kênh gửi đều kẹt thì một dịch vụ ở ngoài báo cho bạn. Tắt máy êm thì không.

**Blocked by:** 29 (HTTP ra ngoài); 31 (Lá thư đầu tiên)

**Kiểm nhanh:** `docker compose down` trên lab, một thư từ Healthchecks.io trong 5 phút

- [ ] **Cần ddevtk:** tài khoản Healthchecks.io, một mục canh, khoá API của riêng dự án đó. Thử lệnh tạm dừng lúc tắt máy trước khi viết tiếp
- [x] `TestHeartbeat_StopsWhenBlind`: mọi kênh kẹt 15 phút thì ngừng nhịp
- [x] `TestHeartbeat_BodyIsEmpty_T11`: bên ngoài không biết gì ngoài "còn sống"
- [x] Unit tạm dừng gắn vào việc tắt **máy**, không gắn vào `siem-go.service`

## Comments

**26/12/2026, Claude:** phần nhịp chuông xong, thử với bên nhận giả. Còn hai ô cần ddevtk: tài khoản Healthchecks.io, và unit tạm dừng lúc tắt máy (chưa viết, vì phải thử lệnh đó đúng lúc máy tắt).

- Khi có địa chỉ: thêm dòng `SIEM_NOTIFY_HEARTBEAT_URL=…` vào `/etc/siem-go/secrets.env` rồi lên lại.

**27/12/2026, Claude:** ddevtk đã tạo tài khoản và khoá; chuông đã khai trên bản cài hằng ngày, nhịp tới nơi, địa chỉ không có trong log. Phần tạm dừng đã viết: hai unit, tắt máy và ngủ. Lệnh tạm dừng thử thật: `down` → `paused`, nhịp kế tiếp đưa về `up`. Viết trước khi thử lúc tắt máy, trái thứ tự ở ô đầu: phép thử đó cần unit đã cài. Còn lại: ddevtk bật hai unit bằng `sudo`, tắt máy một lần và không có thư.
