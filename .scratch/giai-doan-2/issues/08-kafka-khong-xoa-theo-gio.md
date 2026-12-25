# 08: Kafka không xoá theo giờ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** platform, siemctl
**Thiết kế:** mục 3.5 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/08-gia-tri-dac-biet.md`, giá trị −1 nghĩa là "mãi mãi" và phép so sánh hỏng vì nó

**What to build:** Log chưa đọc không bị Kafka xoá chỉ vì để lâu. Bản cài cũ quên `migrate up` thì tiến trình thoát và nói đúng lệnh cần chạy.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/...`

- [ ] `TestTopics_NoTimeRetention_INV01`: topic đang 7 ngày bị `migrate up` đổi thành −1; chưa đổi thì Guard từ chối
- [ ] Phép so "mạnh hơn": bảng đủ các cặp của −1, nhỏ hơn, bằng, lớn hơn; chạy trên mã cũ trước và ghi lại rằng ca (7 ngày, −1) đỏ
- [ ] Hai topic lỗi vẫn có hạn giờ
- [ ] `lab-check.sh`, README: bỏ câu "không quá 7 ngày"

## Comments
