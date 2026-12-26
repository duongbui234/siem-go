# 40: Bật nửa sau trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 8 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày tự báo cho bạn khi có gì hỏng: thư cho mọi sự cố, Telegram cho sự cố gấp, chuông canh khi nó chết.

**Blocked by:** 38 (`siemctl smoke`); 39 (Báo động nào cũng kêu được)

**Kiểm nhanh:** `/etc/siem-go/siemctl smoke`

- [ ] **Cần ddevtk:** nhập bí mật của các kênh, bật unit tạm dừng bằng `sudo`
- [x] Bài thoát 4: tắt một nguồn, đúng một thư trong 10 phút, bật lại tự đóng
- [ ] Bài thoát 5: `docker compose down` thì chuông kêu trong 5 phút; tắt laptop êm thì không có thư
- [ ] Một tuần chạy thật: đếm số tin thừa, chỉnh ngưỡng

## Comments

**26/12/2026, Claude:** kênh `mail` (mọi tin) và `dien-thoai` (Telegram, từ mức 4 và sự cố gấp) đã khai. Bài thoát 4 đạt: dừng `loggen` lúc 16:32:48Z, sự cố `source-silent:gia-lap` mở sau 522 giây, máy chủ thư nhận một tin sau đó 5 giây, không tin Telegram vì sự cố nhẹ; bật lại thì tự đóng sau 53 giây, không tin nào thêm. Còn chuông canh (ticket 37), bài thoát 5 và một tuần chạy thật. Ticket 39 (bài thoát 7) chưa xong mà bài 4 không phụ thuộc nó, nên làm trước.

**27/12/2026, Claude:** bài thoát 5, phần một đạt: `docker compose down` lúc 16:58:45Z, Healthchecks.io báo `down` sau 215 giây, bật lại thì về `up`. Phần tắt laptop êm chờ bật unit tạm dừng (ticket 37).
