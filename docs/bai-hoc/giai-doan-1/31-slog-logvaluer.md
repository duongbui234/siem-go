# Bài 31. Kiểu tự che, và kiểm rằng nó che thật

## 1. Ticket này làm gì

siem-go cầm hai thứ không được lộ: bí mật (token, mật khẩu) và nội dung log của khách. Từ giai đoạn 0 đã có kiểu tự che và vài test lẻ. Ticket này thêm một bài đi từ ngoài vào: đưa **chuỗi mồi** qua log, token và cấu hình, đẩy từng đường lỗi, rồi tìm mồi ở mọi nơi nó không được có mặt.

```sh
make lab-up
go test -race -tags integration,e2e -run 'TestOutputs|TestScanner' -v ./internal/e2e/
```

Đây là bài thoát số 8 của giai đoạn 1, chạy trong `make e2e`.

## 2. Đi theo một đầu vào

Một lệnh log lỡ tay đưa cả mật khẩu vào:

```go
dsn := logging.Secret("postgres://siem_app:moi-dsn-77e1c4a9@db/siem")
log.Info("connecting", logging.KeyConfig, dsn)
// slog thấy dsn có LogValue() → gọi nó → slog.StringValue("[redacted]")
// ra: {"level":"INFO","msg":"connecting","config":"[redacted]"}
fmt.Sprintf("%v", dsn)   // fmt thấy có String()        → "[redacted]"
fmt.Sprintf("%#v", dsn)  // fmt thấy có GoString()      → "[redacted]"
json.Marshal(dsn)        // json thấy có MarshalJSON()  → "[redacted]"
string(dsn)              // chuyển kiểu: KHÔNG gọi hàm nào → cả DSN
dsn.Reveal()             // cố ý lấy giá trị thật       → cả DSN
```

Kiểu tự che chặn đường lỡ tay, không chặn đường cố ý, và không chặn được chuỗi đã rời khỏi kiểu: mật khẩu nằm trong câu lỗi của driver, hay dòng log nằm trong giá trị `panic`. Vì vậy phải có bài quét.

Đường đi của một mồi trong bài:

```go
failedLogins(1, canaryUser, canaryIP, panicTrigger+" password="+canaryPassword)
// "<86>1 … Failed password for moi-user-9f3ac1 from 203.0.113.77 port 40000 ssh2: parser-phai-panic password=moi-pass-000000"
// ingest      → trả 200; dòng log của lô chỉ có số đếm, không có nội dung
// normalizer  → parser panic với cả dòng trong giá trị panic
//             → safeParse: recover, log "parser panic" với stack, KHÔNG log giá trị
//             → bản tin lỗi: value = cả bản ghi (đúng việc của nó), error = một câu cố định
```

Rồi bài gom mọi nơi vào một map `seen` (tên nơi → chữ) và chạy bộ quét trên từng mục:

```go
for _, where := range slices.Sorted(maps.Keys(seen)) {
	for _, leaked := range secrets.find(seen[where]) {
		t.Errorf("%s: lộ %s", where, leaked)
	}
}
```

## 3. Khái niệm Go mới

**`slog.LogValuer`** là interface một phương thức:

```go
type LogValuer interface{ LogValue() slog.Value }
```

Handler gặp giá trị thoả nó thì ghi kết quả của `LogValue()` thay cho giá trị. Đó là "kiểu quyết định mình được in ra thế nào", gần với `toJSON()` của TypeScript. Khác ở chỗ Go có ba đường in riêng (`slog`, `fmt`, `encoding/json`), mỗi đường hỏi một phương thức khác, nên `Secret` phải có đủ. Và `slog.Any` của một **struct** không gọi `LogValue` của trường con, vì handler đưa struct cho `encoding/json`; thiếu `MarshalJSON` là lộ.

**`[]byte` đi qua `slog` thành base64.** `JSONHandler` mã hoá `[]byte` như `encoding/json`, nên một lệnh log nhầm cả bản ghi không để lại chữ nào mà `grep` thấy. Bộ quét tìm cả ba cách một chuỗi có thể nằm trong base64 (base64 đổi từng khối 3 byte, nên chuỗi đứng lệch 0, 1 hay 2 byte ra ba kết quả khác nhau).

**Thay một phần của chương trình bằng cách nhúng.** Bài cần một parser panic mà vẫn là parser `sshd`:

```go
type panicParser struct{ parsers.Parser } // nhúng parser sshd đi kèm: có sẵn Name, Version, Format

func (p panicParser) Parse(ctx context.Context, in parsers.Input) (ocsf.Event, error) {
	if bytes.Contains(in.Payload, []byte(panicTrigger)) {
		panic("parser bug on " + string(in.Payload))
	}
	return p.Parser.Parse(ctx, in)
}
```

Tiến trình con đưa nó vào bằng `app.WithParser`, một tuỳ chọn chỉ test dùng.

## 4. Vì sao không làm cách khác

**Chỉ viết unit test cho từng chỗ log.** Đã có vài bài như vậy. Chúng chỉ canh chỗ người viết đã nghĩ tới. Bài quét đọc đầu ra thật, nên một lệnh log mới thêm ở đâu cũng bị nhìn, miễn đường đó có chạy.

**Quét cả topic lỗi và kho.** Chúng phải giữ nguyên dòng log. Chỉ câu lỗi đi kèm bản tin lỗi mới được quét.

**Tin rằng xanh là sạch.** Bài có thể xanh vì không đường lỗi nào chạy, vì mức log không phải `debug`, hay vì bộ quét mù. Mỗi điều đó có một phép kiểm riêng: mỗi đường lỗi phải để lại metric hay câu lỗi; `ingest` và `jobs` phải có dòng `DEBUG`; và cuối bài cố ý ghi mồi ra để bộ quét bắt.

**Một giới hạn còn lại.** Bài chỉ canh những đường nó đi qua. Từ giai đoạn 3B ([bài 06](../giai-doan-3b/06-do-de-doi.md)), dòng gốc còn mang kiểu `RawLine` nên một lệnh log nhận cả nó cũng chỉ in độ dài; đổi tường minh sang `string` thì lớp đó mất, và khi ấy lại chỉ còn bài này.

## 5. Thử làm hỏng

Mỗi lần sửa một chỗ trong mã sản phẩm rồi chạy bài.

Thêm `logging.KeyError, v` vào dòng log `parser panic` trong `normalize.safeParse`:

```text
đầu ra của normalizer: lộ mật khẩu trong log: …Failed password for moi-user-9f3ac1 from 203.0.113.77 port 40000 ssh2: parser-phai-panic password=moi-p…
```

Đổi `fmt.Sprintf("%T", p)` thành `fmt.Sprintf("%T %v", p, p)` trong `Scheduler.panicked`:

```text
đầu ra của jobs: lộ mật khẩu ClickHouse: …"panic_type":"string rule bug with 203.0.113.77 … lab-only-c…
```

Giữ thông điệp của máy chủ trong `chquery.Error` (`clientError`): bài **vẫn xanh**. `event-sink` không log gì khi một dòng bị từ chối, còn câu lỗi của bản tin được dựng từ tên và mã lỗi (`writer.rejection`), nên có hai lớp che. Bỏ cả hai:

```text
câu lỗi trong …-events.norm.dlq: lộ tên kho từ chối: …is violated at row 1. Expression: (user_name != 'moi-kho-4471ab'). Column values: user_name = 'moi-kho-…
```

Đó là lý do `chquery.Error` không bao giờ mang thông điệp của máy chủ: ClickHouse chép giá trị của dòng vào câu lỗi.

## 6. Tự kiểm tra

<details><summary><code>log.Info("x", "r", struct{ Token logging.Secret }{t})</code> có lộ không, và vì sao?</summary>

Không. `LogValue` của trường con không được gọi, nhưng handler JSON mã hoá struct bằng `encoding/json`, và `Secret` có `MarshalJSON`.

</details>

<details><summary>Vì sao thân 404 được bỏ trường <code>instance</code> trước khi quét?</summary>

Nó chép đường dẫn mà chính người gọi vừa gửi; bài cố ý đặt mồi vào đường dẫn để xem server có log nó không. Chỉ đúng bản chép đó bị bỏ, nên chuỗi truy vấn hay chữ khác lọt vào trường này vẫn làm bài đỏ.

</details>

<details><summary>Một người thêm lệnh <code>log.Debug("frame", "data", f.Data)</code> ở cửa syslog. Bài này có đỏ không?</summary>

Bài này không đi cửa syslog nên không thấy. Nhưng cũng không lộ: từ giai đoạn 3B `f.Data` là `logging.RawLine`, `slog` gọi `LogValue` và chỉ in độ dài. Viết `string(f.Data)` thì lộ, và không bài nào đỏ.

</details>
