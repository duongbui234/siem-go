# 40: Bật nửa sau trên bản cài hằng ngày

**Status:** ready-for-agent
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 8 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày tự báo cho bạn khi có gì hỏng: thư cho mọi sự cố, Telegram cho sự cố gấp, chuông canh khi nó chết.

**Blocked by:** 38 (`siemctl smoke`); 39 (Báo động nào cũng kêu được)

**Kiểm nhanh:** `/etc/siem-go/siemctl smoke`

- [ ] **Cần ddevtk:** nhập bí mật của các kênh, bật unit tạm dừng bằng `sudo`
- [ ] Bài thoát 4: tắt một nguồn, đúng một thư trong 10 phút, bật lại tự đóng
- [ ] Bài thoát 5: `docker compose down` thì chuông kêu trong 5 phút; tắt laptop êm thì không có thư
- [ ] Một tuần chạy thật: đếm số tin thừa, chỉnh ngưỡng

## Comments
