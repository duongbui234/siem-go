# 02: Bộ thử Kafka không còn chập chờn

**Status:** done
**Loại:** test
**Khu vực:** platform
**Thiết kế:** mục 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/02-tim-goc-truoc-khi-cho.md`, Đọc log tìm gốc, `t.Cleanup`, tuỳ chọn dạng hàm

**What to build:** Test nào tạo topic qua bộ thử thì dùng được topic ngay, ở mọi broker. Bên ghi gặp topic mà broker chưa biết thì chờ, không bỏ bản ghi.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/...`

- [x] Hàm tạo topic của bộ thử chỉ trả về khi từng broker thấy đủ partition, bản chính và bản sao; broker không trả lời thì test dừng và nêu tên broker
- [x] `TestTopic_VisibleOnEveryBroker`: 200 lần liền không lần nào thiếu
- [x] `TestProducer_UnknownTopicThenCreated`: ghi trước, tạo topic sau, bản ghi vẫn tới
- [x] Mọi test chạm Kafka qua client của bộ thử hoặc của sản phẩm; linter cấm tạo client trần ở chỗ khác và có ca chứng minh nó bắt được
- [x] TD-22 đổi thành đã trả trong sổ nợ

## Comments

**24/12/2026.**

- `TestTopic_VisibleOnEveryBroker` trên `testkit.Topic` cũ: đỏ ở lần 91, broker `localhost:19092` trả mã lỗi 3. Sau khi sửa: 3 lượt liền, 600 lần, không lần nào thiếu. In tạm ra thì 6 trên 200 lần broker `19092` chưa biết topic ở câu hỏi đầu tiên.
- `TestProducer_UnknownTopicThenCreated` trên producer cũ: đỏ, bản ghi bị bỏ sau 1,0 giây. Sau khi sửa: xanh 3 lượt.
- Linter liệt kê đúng 7 chỗ tạo client trần ở 5 tệp test; đã thay bằng client của bộ thử.
- Ca chứng minh luật bắt được: `scripts/lint-proof.sh`, chạy trong `make lint-go`. Đã thử làm hỏng mẫu: script đỏ.
- `make test-integration`: xanh.
