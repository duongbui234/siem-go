# 08: Kafka không xoá theo giờ

**Status:** done
**Loại:** feat
**Khu vực:** platform, siemctl
**Thiết kế:** mục 3.5 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/08-gia-tri-dac-biet.md`, giá trị −1 nghĩa là "mãi mãi" và phép so sánh hỏng vì nó

**What to build:** Log chưa đọc không bị Kafka xoá chỉ vì để lâu. Bản cài cũ quên `migrate up` thì tiến trình thoát và nói đúng lệnh cần chạy.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/kafkax/...`

- [x] `TestTopics_NoTimeRetention_INV01`: topic đang 7 ngày bị `migrate up` đổi thành −1; chưa đổi thì Guard từ chối
- [x] Phép so "mạnh hơn": bảng đủ các cặp của −1, nhỏ hơn, bằng, lớn hơn; chạy trên mã cũ trước và ghi lại rằng ca (7 ngày, −1) đỏ
- [x] Hai topic lỗi vẫn có hạn giờ
- [x] `lab-check.sh`, README: bỏ câu "không quá 7 ngày"

## Comments

**25/12/2026, Claude:** xong. Bảng so chạy trên mã cũ trước: ba ca đỏ, đều có `-1` ở phía cần, trong đó (7 ngày, −1) ra "mạnh hơn". Mở rộng: mọi dòng lỗi về cấu hình topic giờ nêu `siemctl migrate up`; số partition và số bản sao thì không, vì lệnh đó không tự sửa được. `lab-check.sh` vốn không nhắc 7 ngày nên không phải sửa. Đã thử trên lab: bản mới từ chối topic 7 ngày với mã thoát 1, `migrate up` đổi cả hai topic, chạy lại thì `/readyz` 200.
