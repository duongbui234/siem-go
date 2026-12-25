# 37: Chuông canh ở ngoài

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** notify, ops
**Thiết kế:** mục 3.9 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/37-http-client-co-han.md`, `http.Client` có hạn, vì sao `http.DefaultClient` là bẫy

**What to build:** siem-go chết hẳn, máy mất điện, hay mọi kênh gửi đều kẹt thì một dịch vụ ở ngoài báo cho bạn. Tắt máy êm thì không.

**Blocked by:** 29 (HTTP ra ngoài); 31 (Lá thư đầu tiên)

**Kiểm nhanh:** `docker compose down` trên lab, một thư từ Healthchecks.io trong 5 phút

- [ ] **Cần ddevtk:** tài khoản Healthchecks.io, một mục canh, khoá API của riêng dự án đó. Thử lệnh tạm dừng lúc tắt máy trước khi viết tiếp
- [ ] `TestHeartbeat_StopsWhenBlind`: mọi kênh kẹt 15 phút thì ngừng nhịp
- [ ] `TestHeartbeat_BodyIsEmpty_T11`: bên ngoài không biết gì ngoài "còn sống"
- [ ] Unit tạm dừng gắn vào việc tắt **máy**, không gắn vào `siem-go.service`

## Comments
