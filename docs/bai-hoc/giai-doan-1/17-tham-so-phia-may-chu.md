# Bài 17. Tham số phía máy chủ, thoát chuỗi, `errors.As`

> **Đã đổi ở giai đoạn 3A, ticket 22:** câu danh sách nay `LIMIT` cả khi lọc gần đúng, và `query.Run` hỏi lại với `LIMIT` gấp mười khi thiếu; câu gom vẫn chỉ `LIMIT` khi lọc đúng hẳn. Danh sách phép được đẩy cũng dài hơn nhiều ([bài 22](../giai-doan-3a/22-dich-cay-sang-sql.md)).

## 1. Ticket này làm gì

Câu truy vấn giờ chạy được trên ClickHouse thật. `internal/storage` dịch phần điều kiện đẩy được thành `WHERE`, đọc dòng theo luồng, còn `query.Run` lọc lại bằng Go. Kèm theo: sai mật khẩu kho không còn làm `event-sink` dừng, và mỗi trần của máy chủ thành một `*query.LimitError`.

```console
$ go test -race -tags integration -count=1 ./internal/storage/ ./internal/sink/
ok  	github.com/duongbui234/siem-go/internal/storage	9.821s
ok  	github.com/duongbui234/siem-go/internal/sink	74.225s
```

## 2. Đi theo một đầu vào

```text
status_id=2 src_endpoint.port<1024 (user.name="a\\b" OR user.name=007)
```

Tên đăng nhập cần tìm là `a\b`: trong câu, `\\` là một dấu `\`.

`translator.condition` (trong `filter.go`) đi từ trên xuống, mỗi nút trả hai thứ, SQL và "đúng hẳn hay không":

```go
case *query.And:                    // gốc: And có ba nhánh
	exact = true
	for _, a := range n.Args {
		s, x := t.condition(a)
		exact = exact && x
		if s != "" {
			parts = append(parts, s)
		}
	}
// nhánh 1: status_id=2            → "status_id = {p0:Float64}", true
// nhánh 2: src_endpoint.port<1024 → "(src_port != 0 AND src_port < {p1:Float64})", true
//                                    0 là "không có cổng", không được khớp "< 1024"
// nhánh 3: Or(user.name="a\b", user.name=007)
//          user.name="a\b" → "lower(user_name) = lower({p2:String})", true
//          user.name=007   → "", false       (so chữ thì "7" không bằng "007")
//          Or có một nhánh không đẩy được → cả Or trả "", false
```

Kết quả:

```text
(status_id = {p0:Float64} AND (src_port != 0 AND src_port < {p1:Float64}))    exact = false
params: p0 = 2, p1 = 1024, p2 = a\\b
```

`p2` đã tạo rồi không dùng: máy chủ bỏ qua tham số thừa. `p2` chứa **hai** dấu `\`, vì `Params.String` đã thoát cho máy chủ.

`scanSQL` (trong `events.go`) ghép câu. Vì `exact = false` nên **không** có `LIMIT {max}`: cắt 101 dòng ở kho rồi mới lọc `user.name` bằng Go thì có thể mất hết dòng khớp. Cũng không có `LIMIT 1 BY event_id` (bỏ bản trùng): kho mà giữ một bản trước khi Go lọc thì có thể giữ đúng bản không khớp. Go tự bỏ trùng (bài 18).

```sql
SELECT time, toUInt64(status_id), toUInt64(src_port), src_ip, user_name, lower(hex(event_id)) FROM events
WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})
  AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')})
  AND (status_id = {p0:Float64} AND (src_port != 0 AND src_port < {p1:Float64}))
ORDER BY time DESC, event_id DESC
SETTINGS max_result_rows = 0
```

Hai điều kiện trên `toStartOfHour(time)` chỉ để kho dùng được khoá sắp xếp của bảng: ClickHouse không tự suy chúng từ điều kiện trên `time`, thiếu thì câu hỏi 15 phút đọc cả ngày (thêm ở giai đoạn 3A, xem [bài 17 giai đoạn 3A](../giai-doan-3a/17-trinh-duyet-that.md)).

Giá trị không bao giờ nằm trong chuỗi SQL. ClickHouse nhận câu và bảng tham số riêng nhau.

`Events.Scan` đọc từng dòng, `rowReader.row` đổi về dạng của `query.Row`:

```go
case query.KindIP:
	if a := r.addr[i]; a != netip.IPv6Unspecified() { // kho ghi 45.9.1.2 thành ::ffff:45.9.1.2
		out.Values[f] = a.Unmap().String()             // → "45.9.1.2"; "::" thì để rỗng
	}
```

Rồi `query.Run` lọc lại **toàn bộ** điều kiện, kể cả phần kho đã lọc. Thừa một lần so, đổi lại nghĩa của câu chỉ nằm ở một chỗ.

**Đường lỗi.** Câu chạy quá 30 giây: máy chủ trả mã 159.

```go
rows.Err()                              // *chquery.Error{Code: 159}, đã bỏ thông điệp của máy chủ
readError(err)                          // che.Limit() == LimitTime
                                        // → &query.LimitError{Limit: "time", Err: err}
```

## 3. Khái niệm Go mới

### Tham số phía máy chủ

Với `pg` trong Node, ta viết `$1` và truyền mảng giá trị. ClickHouse viết `{tên:Kiểu}` và nhận một map chữ → chữ. Khác một chỗ quan trọng: **giá trị chữ vẫn được máy chủ đọc theo cú pháp thoát**. Gửi `a\b` thô thì máy chủ hiểu `\b` là ký tự backspace, câu chạy không lỗi và trả sai.

Vì vậy `chquery.Params` không phải là `map`:

```go
type Params struct{ values map[string]string }   // values không xuất

func (p *Params) String(name, value string) { p.set(name, stringEscaper.Replace(value)) }
```

Gói ngoài không chạm được `values`, nên không có cách nào gửi chuỗi chưa thoát. Kiểu làm việc mà một quy ước "nhớ thoát trước" không làm được. TypeScript có `private`, nhưng chỉ lúc biên dịch; ở Go, chữ thường là không truy cập được, hết.

`Params{}` (chưa khởi tạo gì) dùng được: `set` tự tạo map ở lần đầu. Đó là thói quen "zero value dùng được" của Go.

### `errors.As` và `errors.AsType`

Lỗi được bọc nhiều lớp. Muốn biết bên trong có lỗi **kiểu** nào:

```go
che, ok := errors.AsType[*chquery.Error](err)   // Go 1.26
// cách cũ, vẫn gặp nhiều:
var che *chquery.Error
ok := errors.As(err, &che)
```

Gần với `err instanceof HttpException`, nhưng đi qua cả chuỗi bọc. `LimitError` có `Unwrap()`, nên `errors.As` từ một `LimitError` vẫn lấy ra được `*chquery.Error` bên trong.

### Huỷ rồi mới đóng

```go
ctx, cancel := context.WithTimeout(ctx, e.timeout)
// …
defer func() {
	cancel()           // trước
	_ = rows.Close()   // sau
}()
```

`rows.Close()` của clickhouse-go đọc cho hết dữ liệu còn lại để trả kết nối về pool. Vòng lặp dừng ở dòng 101 trên 250.000 dòng mà đóng ngay thì vẫn tải đủ 250.000. Huỷ context trước thì phần còn lại bị bỏ. Viết hai `defer` riêng thì dễ sai: `defer` chạy theo thứ tự **ngược**, cái khai sau chạy trước.

## 4. Vì sao không làm cách khác

**Ghép giá trị vào SQL rồi tự thoát.** Thoát trong câu SQL có nhiều quy tắc hơn thoát tham số, và sai một lần là tiêm được SQL (T-44). Luật lint còn cấm `Sprintf` trong `internal/storage`.

**Tin kho đã lọc đúng, không lọc lại.** Khi đó mỗi chỗ dịch gần đúng (chữ số, gập hoa thường) phải dịch đúng tuyệt đối, và không có gì bắt được chỗ sai. Lọc lại tốn 0,2 giây mỗi triệu dòng (bài 16).

**Giữ trần 200.000 dòng kết quả cho cả câu quét.** Đường Go sẽ lỗi ở 200.001 dòng trong khi trần thiết kế là một triệu: câu `user.name=7 | stats count` chết trên kho vừa phải.

## 5. Thử phá

Ba thay đổi dưới đã làm thử.

1. Trong `insert_errors.go`, xoá dòng `proto.ErrAuthenticationFailed: errclass.Transient,`. `TestSink_PasswordChanged_Nano1` đỏ với `sink.Run returned early: clickhouse: AUTHENTICATION_FAILED (516)`: một lần xoay mật khẩu lệch nhịp làm đường ống dừng.
2. Trong `scanSQL`, bỏ dòng ghi `SETTINGS max_result_rows = 0`. `TestScan_BeyondResultRows_INV10` đỏ với `TOO_MANY_ROWS_OR_BYTES (396)`.
3. Trong `Params.String`, gửi `value` thô. `TestFilter_ParamEscaping_INV08` đỏ theo ba kiểu khác nhau: `\` lỗi mã 25, tab và xuống dòng lỗi mã 457, còn `a\\b` thì **không lỗi gì, chỉ trả sai**. Kiểu thứ ba là kiểu đáng sợ.

## 6. Tự kiểm

1. Vì sao `NOT` không đẩy được khi nhánh bên trong chỉ "gần đúng"?
2. `class_uid=1 user.name=7` đẩy được gì, và `class_uid=1 OR user.name=7` đẩy được gì?
3. Vì sao test thoát ký tự đếm dòng ở `events.Scan` chứ không ở `query.Run`?
4. Đổi mật khẩu `siem_writer` rồi mà kết nối đang mở vẫn ghi được. Test ép sink phải xác thực lại bằng cách nào?

<details><summary>Đáp án</summary>

1. SQL gần đúng giữ nhiều dòng hơn câu. Phủ định của "nhiều hơn" là "ít hơn", mà Go không lấy lại được dòng kho đã bỏ.
2. `AND`: đẩy `class_uid = 1`, đánh dấu gần đúng. `OR`: không đẩy gì, vì sự kiện khớp `user.name=7` có thể có `class_uid` khác.
3. Cả hai đều bắt được lỗi trả thiếu. Đếm ở `Scan` còn cho thấy kho đã lọc đúng dòng đó, không nhờ Go cứu khi kho trả thừa.
4. Cho nó nối qua một proxy rồi cắt proxy: kết nối cũ đứt, kết nối mới phải xác thực bằng mật khẩu cũ và bị từ chối.

</details>
