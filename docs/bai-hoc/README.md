# Bài học Go qua siem-go

Mỗi ticket có mã đi kèm một bài. Đọc theo thứ tự ticket; mỗi bài đọc được khi mở mã bên cạnh.

Người đọc: biết TypeScript và NestJS, đang học Go. `docs/hoc/` là tài liệu của lịch học cũ, chỉ để tra cứu.

## Danh sách bài

Chưa có bài nào. Danh sách của mỗi giai đoạn được chốt cùng LLD và ticket của nó; khái niệm Go của từng khối ở mục 5 của tệp giai đoạn trong [ke-hoach/](../ke-hoach/README.md). Bài nằm ở `docs/bai-hoc/giai-doan-N/`, xuất hiện cùng commit với mã của ticket.

Bảng dưới là dự kiến của kế hoạch cũ ("lát cắt 1", đã ngừng 22/12/2026). Phần lớn khái niệm dùng lại ở giai đoạn 0 và 1, số bài sẽ khác.

| Bài | Khái niệm chính |
|---|---|
| 01 `do-thi-import` | Gói và đồ thị import, `go list`, `go mod tidy`, vì sao Go cấm vòng import |
| 02 `kieu-du-lieu` | Kiểu riêng, zero value, con trỏ và giá trị, thẻ struct, refactor theo trình biên dịch |
| 03 `embed-va-migration` | `//go:embed`, `io/fs`, `database/sql` và `defer` |
| 04 `token-va-loi-sentinel` | `crypto/rand`, băm, `errors.Is`, bọc lỗi bằng `%w` |
| 05 `interface-nho` | Interface ở phía người dùng, thoả ngầm, `errors.As`, slice và mảng bên dưới |
| 06 `net-http` | `http.Handler`, middleware là hàm bọc hàm, `context`, `MaxBytesReader` |
| 07 `http-client` | `http.Client`, dùng lại kết nối, đóng thân phản hồi, thử lại |
| 08 `channel-va-gom-lo` | Goroutine, channel, `select`, ai sở hữu trạng thái, tắt êm |
| 09 `lexer-parser` | Rune và byte, parser đệ quy, interface đóng và type switch, fuzz |
| 10 `iter-seq2` | Range trên hàm, dọn dẹp khi `break`, generics cơ bản |
| 11 `servemux-va-upsert` | `http.ServeMux` có mẫu đường dẫn, giao dịch pgx, `ON CONFLICT` |
| 12 `ghep-interface` | Truyền phụ thuộc bằng tham số, giải mã YAML nghiêm ngặt |
| 13 `ticker-va-synctest` | `time.Ticker`, thời gian giả trong `testing/synctest` |
| 14 `test-tien-trinh-that` | `os/exec`, tín hiệu, `t.Cleanup`, chờ có hạn |
| 15 `slog-logvaluer` | `slog`, `LogValuer`, method trên kiểu riêng |

## Khuôn một bài

Tệp `NN-ten.md`, dài vừa đủ đọc trong một lần ngồi. Sáu phần, theo thứ tự:

1. **Ticket này làm gì.** Ba tới năm câu, kèm một lệnh chạy thử và kết quả thấy được.
2. **Đi theo một đầu vào.** Chọn **một** đầu vào cụ thể và đi qua mã thật. Kết quả trung gian đặt ngay cạnh từng dòng; nói rõ nhánh nào chạy, nhánh nào không.
3. **Khái niệm Go mới.** Mỗi khái niệm: nó là gì, trông thế nào trong mã của ticket, giống và khác TypeScript hoặc NestJS ở đâu, bẫy hay gặp.
4. **Vì sao không làm cách khác.** Một hoặc hai phương án đã loại, nói bằng hậu quả cụ thể.
5. **Thử phá.** Hai tới ba thay đổi nhỏ để tự làm và xem test nào đỏ. Người viết bài phải đã tự thử.
6. **Tự kiểm.** Ba tới năm câu hỏi, đáp án trong khối `<details>`.

Quy tắc:

- Dẫn mã theo **tên hàm và tệp**, không theo số dòng: số dòng sai ngay ở commit sau.
- Đoạn mã trong bài chép từ mã thật. Rút gọn thì ghi `// …`.
- Giá trị trong ví dụ phải là giá trị đã chạy ra, không phải đoán.
- Ticket sau đổi mã mà một bài cũ đang giải thích thì sửa bài cũ trong cùng commit, hoặc thêm một dòng ở đầu bài nói mã đã đổi ở ticket nào.
- Khái niệm đã dạy thì trỏ về bài cũ, không giảng lại.

Phần 2 trông như thế này:

```go
line = bytes.TrimSuffix(line, []byte("\r")) // "xin chào\r" → "xin chào"
if len(bytes.TrimSpace(line)) == 0 {        // còn 9 byte → không vào nhánh này
	continue                                 // (dòng trống thì dừng ở đây, không đếm)
}
n++                                          // n: 2 → 3, là số dòng trong event_id
```
