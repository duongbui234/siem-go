# 04: Bài thử đi hết đường, viết trên mã cũ

**Status:** done
**Loại:** test
**Khu vực:** app, siemctl, platform, ingest, sink
**Thiết kế:** mục 3.2, 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/04-chay-ca-chuong-trinh-trong-test.md`, `main` mỏng, build tag, `net.Conn` và thay cách quay số

**What to build:** Một bài thử chạy nguyên chương trình: áp lược đồ, bật mọi target, gửi log qua cửa syslog TLS, rồi đếm đúng số dòng trong kho. Nó phải xanh trên mã **trước** khi sửa hợp đồng, để canh mọi ticket phía sau.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration ./internal/e2e/... ./internal/platform/config/...`

- [x] `TestE2E_SyslogToStore`: gửi N dòng, kho có đúng N
- [x] Cấu hình `kafka.topic_prefix` áp cho mọi topic và nhóm đọc; hai bài chạy cùng lúc không thấy dữ liệu của nhau
- [x] Khoá đè tên topic riêng của từng target bị bỏ
- [x] Ba proxy TCP trong test gộp thành một trong bộ thử: cắt, làm nghẽn, khôi phục
- [x] Test làm nghẽn được Kafka giữa chừng bằng cách thay cách nối tới broker; tuỳ chọn đó chỉ test dùng

## Comments

Chạy ngày 24/12/2026 trên lab, mã chưa đổi hợp đồng dữ liệu.

- `TestE2E_SyslogToStore` (hai bản cài song song, 100 và 150 dòng) và `TestE2E_KafkaStall` xanh 3 lần liền; `go test -race -tags integration ./...` 629 test xanh.
- Đã thử cho hỏng: bỏ tiền tố của nhóm đọc thì cả hai bài đỏ; bỏ `WithKafkaDial` thì bài nghẽn đỏ với `kho có 100 dòng khi Kafka đang nghẽn, muốn 50`; bỏ chỗ chặn trong `Gate.copy` thì `proxy_test.go` đỏ.

**Khác với ticket:**

- Đường mạng giả chèn một kết nối TCP thật, không bọc `net.Conn`: bọc thì `Read` đang đứng không thấy hạn đọc và không tỉnh khi `Close`.
- Thêm `testkit.NewDialer` cạnh `NewProxy`: cùng công tắc, cho client tự quay số.
- Ba target bỏ luôn tên topic và nhóm mặc định trong mã. Thiếu tên thì `New` báo lỗi, thay vì lặng lẽ đọc topic không tiền tố.
- `siemctl -config` chưa làm: bài này chỉ cần biến môi trường quản trị sẵn có.
