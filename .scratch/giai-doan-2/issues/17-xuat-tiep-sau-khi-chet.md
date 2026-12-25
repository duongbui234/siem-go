# 17: Xuất tiếp sau khi chết giữa chừng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** archive
**Thiết kế:** mục 3.11 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/17-lam-lai-an-toan.md`, làm lại được nhờ bản ghi "đã xong", tệp tạm và `defer`

**What to build:** Giết `jobs` ở bước nào của việc xuất rồi chạy lại thì các dải vẫn nối nhau, không thiếu, không chồng. PostgreSQL quay về hôm qua cũng vậy.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá)

**Kiểm nhanh:** `go test -race -tags integration -run Archive ./internal/archive/...`

- [ ] `TestArchive_KillEveryStep_INV12`: chín bước ở mục 3.11, mỗi bước một ca
- [ ] `TestArchive_PostgresRestoredToYesterday`: nhận lại bản kê có sẵn, không ghi thêm tệp
- [ ] `TestArchive_TopicRecreatedSameDay`: hai topic, hai tên tệp
- [ ] Tệp tạm của lần chết trước được dọn; phiên bản mồ côi được đếm
- [ ] Kho đối tượng chết rồi sống lại: xuất bù theo thứ tự

## Comments
