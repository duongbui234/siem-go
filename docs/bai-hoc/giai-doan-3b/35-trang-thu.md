# Bài 35: Thử bằng đúng đường thật

## 1. Ticket này làm gì

Thêm trang "Parser": xem parser nào đạt mấy cổng, dán vài dòng log để xem sự kiện ra, rồi mới lưu. Trước đó chỉ làm được bằng `siemctl`, và `siemctl parser test` chỉ chấm mẫu, không cho xem sự kiện.

```bash
# web: đăng nhập quản trị → Parser → Viết parser mới → dán tệp, dán vài dòng log → "Thử, không lưu"
go test ./internal/normalize/ -run Trial
go test ./internal/web/ -run Parsers
go test -tags integration ./internal/app/ -run ParserAdmin   # cần lab
```

## 2. Đi theo một đầu vào

Ở trang của `sshd`, dán một dòng rồi bấm "Thử, không lưu":

```text
{"log":"<86>Dec 30 10:05:07 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 51234 ssh2","stream":"stdout"}
```

```text
web.parserTry                đọc form (trần 2 MiB), đưa chữ cho bàn làm việc
api.ParserDesk.Try           đòi xem được mọi nguồn; cắt thành dòng (≤ 20); múi giờ rỗng → UTC
app.parserAdmin.Try
  gate.Run(tệp, mẫu)         → sáu cổng, kể cả cổng hỏng cùng lý do
  normalize.Trial(tệp, dòng) → dựng Normalizer với một nguồn giả, gọi process như thật:
      maskRecord             không có bí mật
      unwrap                 vỏ JSON → dòng syslog bên trong; "stream" vào unmapped["envelope.stream"]
      parser                 Failed password → class 3002, status 2
      build                  trường siem.*, raw_data là cả dòng đã gõ
web/templates/parser.html    in JSON bằng {{.Event}}: html/template thoát mọi ký tự
```

Không có gì được ghi: bản ghi giả chỉ sống trong một lời gọi hàm.

## 3. Khái niệm Go mới

### Interface một phương thức để thay phụ thuộc trong mã thật

```go
type Sources interface {
	Lookup(ctx context.Context, sourceID string) (src Source, ok bool, err error)
}
type trialSources struct{ src Source }
func (s trialSources) Lookup(context.Context, string) (Source, bool, error) { return s.src, true, nil }
```

`Normalizer` hỏi về nguồn qua interface này. Bản thật đọc bản chụp PostgreSQL; `Trial` đưa một struct trả lời cùng một cấu hình cho mọi mã nguồn. Không phải khai `implements`: có phương thức đúng chữ ký là đủ. Trong NestJS việc này là đăng ký một provider khác trong module; ở Go là truyền một giá trị khác vào hàm dựng.

### Kiểu lỗi mang dữ liệu và `errors.As`

```go
type ParserError struct {
	Msg      string
	Conflict bool
}
var bad *ParserError
if errors.As(err, &bad) && bad.Conflict { /* 409 */ }
```

`errors.Is` so với một giá trị có sẵn (`ErrNoParser`). `errors.As` tìm trong chuỗi bọc một lỗi có **kiểu** đó và gán nó vào `bad`, để đọc được các trường. Gần với `if (e instanceof ParserError)` của TypeScript, nhưng nhìn xuyên qua các lớp `fmt.Errorf("…: %w", err)`.

## 4. Vì sao không làm cách khác

- **Viết một hàm thử riêng** (biên dịch rồi gọi parser). Ngắn hơn, nhưng người xem sẽ thấy sự kiện không qua che bí mật, không bóc vỏ, không có trường hệ thống: thứ họ duyệt khác thứ vào kho.
- **Tự sinh dòng mẫu từ kết quả thử.** Bấm một nút là cổng 3 đạt, và mẫu chỉ chép lại điều parser đang làm, kể cả chỗ sai. Mẫu phải do người viết nói "dòng này là chuyện gì".
- **Chỉ cho thử, lưu vẫn bằng `siemctl`.** Biên tin cậy hẹp hơn (`siem_api` chỉ đọc parser), nhưng người không có shell trên máy không thêm được parser, trái ADR-0032. Cái giá đã nhận: xem mô hình đe doạ T-13.
- **Đặt đường thử ở `/parsers/try`.** `try` là một id parser hợp lệ, nên trang của parser đó sẽ đụng. Đường thử là `/parser-try`.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026:

1. Trong [`Trial`](../../../internal/normalize/trial.go), đổi `CHANNEL_HTTP` thành `CHANNEL_SYSLOG_TLS`. `TestTrial_SamePath_T39` đỏ: dòng bọc JSON thành Base Event `syntax`.
2. Trong [web/parsers.go](../../../internal/web/parsers.go), đặt thẳng chữ đã gõ vào `data.Source…` thay cho slot của `typed`. `TestWeb_Parsers_Try` đỏ: `⚠️` bị bộ lọc ký tự giấu mặt viết lại thành `⚠⟨U+FE0F⟩`, và gửi lại là lưu chuỗi đó.
3. Trong migration [00047](../../../migrations/postgres/siem/00047_parser_web.sql), bỏ `GRANT INSERT`. `TestParserAdmin_SiemAPI_T13` đỏ: `permission denied for table parsers`. Bài trên kho giả ở gói `web` không thấy lỗi này.

## 6. Tự kiểm

1. Vì sao bước `sample` không bao giờ loại dòng khi thử?
2. Người dùng lưu lại đúng tệp đang chạy. Có dòng kiểm toán mới không?
3. `siem_api` không có `UPDATE` trên `parser_versions`. Vậy "Lưu bản mới" làm thế nào?

<details>
<summary>Đáp án</summary>

1. `sample` chọn theo mã sự kiện (`Sample % n`), mà bản ghi giả mang mã toàn số 0: `0 % n == 0` nên luôn giữ.
2. Không: `ErrUnchanged` thành `audit.ErrNoChange`, giao dịch bị huỷ, và trang nói không có gì đổi.
3. Thêm một dòng `parser_versions` mang `revision` kế tiếp, rồi đổi cột `revision` của `parsers`. Bản cũ còn nguyên, nên sự kiện cũ vẫn tra được tệp đã sinh ra nó.

</details>
