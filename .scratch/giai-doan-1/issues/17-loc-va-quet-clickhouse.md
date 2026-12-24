# 17: Dịch bộ lọc sang ClickHouse, quét, và phân loại lỗi đọc

**Status:** done
**Loại:** feature
**Khu vực:** storage, ops
**Thiết kế:** mục 3.2 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/17-tham-so-phia-may-chu.md`, tham số phía máy chủ, thoát chuỗi, `errors.As`

**What to build:** `storage` cài `query.Scanner`: điều kiện đẩy được thì ClickHouse lọc, phần còn lại Go lọc lại. Một câu chạy trên kho thật ra đúng kết quả của bộ tính bằng Go. Lỗi của kho ra đúng nhóm: sai mật khẩu không làm tiến trình dừng, chạm trần thành `LimitError`.

**Blocked by:** 16

**Kiểm nhanh:** `go test -race -tags integration ./internal/storage/... ./internal/sink/...`

- [x] Mỗi nút cho ra SQL và "đúng hẳn hay gần đúng"; bảng ở mục 3.2 là bảng ca test
- [x] `TestFilter_ParamEscaping_INV08`: `'`, `\`, `a\\b`, tab, xuống dòng, NUL, UTF-8 hỏng, tiếng Việt, trên ClickHouse thật
- [x] Chỉ `LIMIT` khi bộ lọc đúng hẳn; `NOT` của nút gần đúng không đẩy
- [x] IP đọc 16 byte rồi Go viết chữ: `::ffff:45.9.1.2` ra `45.9.1.2`, `::` ra rỗng
- [x] Mã 516, 497, 60, 158, 396, 159, 241 ra đúng nhóm; hạn client 40 giây
- [x] `TestSink_PasswordChanged_Nano1`: offset đứng yên, trả lại mật khẩu thì ghi tiếp
- [x] `accounts.sql`: hồ sơ `siem_reader` như mục 3.2; `siemctl migrate up` chạy lại được trên lab

## Comments

Đã làm khác thiết kế một chỗ, ghi vào LLD 04 mục 3.2: câu quét đặt `max_result_rows = 0`, vì trần 200.000 của hồ sơ áp cả lên kết quả đi theo luồng và sẽ chặn đường Go trước trần 1.000.000 dòng của nó (`TestScan_BeyondResultRows_INV10`).

Metric "báo động" cho 516 và 497: đường ghi đã có `siem_sink_insert_errors_total{kind="authentication_failed"|"access_denied"}`. Đường đọc chưa có metric riêng; ticket 24 thêm khi `jobs` đếm kết quả mỗi lần chạy luật.

Chạy `siemctl migrate up` lại trên lab (tiền tố topic `gd1.`): không lỗi.
