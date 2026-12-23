# 04: Bài thử đi hết đường, viết trên mã cũ

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** app, siemctl, platform, ingest, sink
**Thiết kế:** mục 3.2, 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/04-chay-ca-chuong-trinh-trong-test.md`, `main` mỏng, build tag, bọc một `net.Conn`

**What to build:** Một bài thử chạy nguyên chương trình: áp lược đồ, bật mọi target, gửi log qua cửa syslog TLS, rồi đếm đúng số dòng trong kho. Nó phải xanh trên mã **trước** khi sửa hợp đồng, để canh mọi ticket phía sau.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/e2e/... ./internal/platform/config/...`

- [ ] `TestE2E_SyslogToStore`: gửi N dòng, kho có đúng N
- [ ] Cấu hình `kafka.topic_prefix` áp cho mọi topic và nhóm đọc; hai bài chạy cùng lúc không thấy dữ liệu của nhau
- [ ] Khoá đè tên topic riêng của từng target bị bỏ
- [ ] Ba proxy TCP trong test gộp thành một trong bộ thử: cắt, làm nghẽn, khôi phục
- [ ] Test làm nghẽn được Kafka giữa chừng bằng cách thay cách nối tới broker; tuỳ chọn đó chỉ test dùng

## Comments
