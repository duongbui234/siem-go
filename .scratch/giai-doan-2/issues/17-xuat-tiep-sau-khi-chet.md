# 17: Xuất tiếp sau khi chết giữa chừng

**Status:** done
**Loại:** feat
**Khu vực:** archive
**Thiết kế:** mục 3.11 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/17-lam-lai-an-toan.md`, làm lại được nhờ bản ghi "đã xong", tệp tạm và `defer`

**What to build:** Giết `jobs` ở bước nào của việc xuất rồi chạy lại thì các dải vẫn nối nhau, không thiếu, không chồng. PostgreSQL quay về hôm qua cũng vậy.

**Blocked by:** 16 (Xuất sự kiện đã kiểm, có mã hoá)

**Kiểm nhanh:** `go test -race -tags integration -run Archive ./internal/archive/...`

- [x] `TestArchive_KillEveryStep_INV12`: chín bước ở mục 3.11, mỗi bước một ca
- [x] `TestArchive_PostgresRestoredToYesterday`: nhận lại bản kê có sẵn, không ghi thêm tệp
- [x] `TestArchive_TopicRecreatedSameDay`: hai topic, hai tên tệp
- [x] Tệp tạm của lần chết trước được dọn. Đếm phiên bản mồ côi thì chuyển sang ticket 18, nơi danh sách phiên bản được đọc mỗi ngày
- [x] Kho đối tượng chết rồi sống lại: xuất bù theo thứ tự

## Comments

**25/12/2026, Claude:** xong. Mười ba cú giết ở chín bước, gồm cả trước và sau lúc hệ ngoài nhận: không ca nào hở hay chồng. Đúng ba ca để lại một phiên bản mồ côi, đều là chết giữa "tệp đã gửi" và "bản kê đã gửi".

Bản đầu quyết định có tìm bản kê hay không theo lỗi của lượt trước. Bài "tiến trình còn sống" cho thấy lượt bị ngắt lúc tắt không ghi lỗi nào, nên hai bản `jobs` thay nhau có thể xuất trùng. Nay dựa vào số thế hệ của quyền chạy. Thêm so với ticket: bản kê tìm thấy phải qua kiểm mới được nhận, vì ai có khoá ghi bucket cũng đặt được một bản giả vào đúng chỗ.
