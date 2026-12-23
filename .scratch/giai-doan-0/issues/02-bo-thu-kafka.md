# 02: Bộ thử Kafka không còn chập chờn

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** platform
**Thiết kế:** mục 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/02-tim-goc-truoc-khi-cho.md`, Đọc log tìm gốc, `t.Cleanup`, tuỳ chọn dạng hàm

**What to build:** Test nào tạo topic qua bộ thử thì dùng được topic ngay, ở mọi broker. Bên ghi gặp topic mà broker chưa biết thì chờ, không bỏ bản ghi.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/...`

- [ ] Hàm tạo topic của bộ thử chỉ trả về khi từng broker thấy đủ partition, bản chính và bản sao; broker không trả lời thì test dừng và nêu tên broker
- [ ] `TestTopic_VisibleOnEveryBroker`: 200 lần liền không lần nào thiếu
- [ ] `TestProducer_UnknownTopicThenCreated`: ghi trước, tạo topic sau, bản ghi vẫn tới
- [ ] Mọi test chạm Kafka qua client của bộ thử hoặc của sản phẩm; linter cấm tạo client trần ở chỗ khác và có ca chứng minh nó bắt được
- [ ] TD-22 đổi thành đã trả trong sổ nợ

## Comments
