# Bài 04: Chạy cả chương trình trong một test

Ticket [04](../../../.scratch/giai-doan-0/issues/04-bai-thu-di-het-duong.md). Mã: `internal/e2e/e2e_test.go`, `internal/app/app.go`, `internal/platform/testkit/proxy.go`.

> Ticket 24 đổi `TestE2E_KafkaStall` thành `TestE2E_KafkaStalled_INV01`: nghẽn đủ 60 giây, log tới đều trong lúc đó. Bài này giải thích bản ngắn lúc viết; bản mới ở bài [24](24-synctest.md).

## Ticket này làm gì

Trước ticket này mỗi target được thử riêng, không bài nào chứng minh một dòng log gửi vào syslog thì tới được kho. Giờ có hai bài chạy nguyên `siem-go -target=all` ngay trong tiến trình test: một bài chạy hai bản cài cùng lúc, một bài làm nghẽn Kafka giữa chừng. Kèm theo là cấu hình `kafka.topic_prefix` để hai bản cài dùng chung một cụm Kafka mà không thấy dữ liệu của nhau.

```sh
make lab-up
go test -race -count=1 -v -tags integration ./internal/e2e/
# --- PASS: TestE2E_SyslogToStore
# --- PASS: TestE2E_KafkaStall (13.22s)
```

## Đi theo một đầu vào

Đầu vào: `TestE2E_KafkaStall`. Một lần chạy của tôi cho các giá trị dưới đây.

Bài dựng một bản cài rồi khởi động chương trình, đưa vào một cách quay số riêng:

```go
kafka := testkit.NewDialer(t)                           // công tắc đang "thông"
in := newInstall(t)                                     // in.prefix = "e2e_ab9df90c17effff3-"
run := in.start(t, app.WithKafkaDial(kafka.Dial))       // run.syslog = "127.0.0.1:36633"
```

`start` gọi đúng hàm mà `cmd/siem-go/main.go` gọi:

```go
runErr = app.Run(ctx, []string{"-target=all"}, in.env, logs, opts...)
```

Trong `app.Run`, hàm quay số đi từ tuỳ chọn tới từng client Kafka:

```go
for _, opt := range opts {
	opt(&o)                                             // o.kafkaDial = kafka.Dial
}
// …
Topics: kafkax.NewNames(cfg.Kafka.TopicPrefix),         // IngestRaw = "e2e_ab9df90c17effff3-ingest.raw"
KafkaDial: o.kafkaDial,
```

```go
func (d Deps) Kafka(clientID string) kafkax.Config {    // clientID = "ingest-gateway", rồi "normalizer"…
	return kafkax.Config{Brokers: d.Config.Kafka.Brokers, ClientID: clientID, Dial: d.KafkaDial}
}
```

```go
if c.Dial != nil {                                      // khác nil → vào nhánh
	opts = append(opts, kgo.Dialer(c.Dial))             // franz-go dùng nó cho MỌI kết nối
}
```

Từ đây mỗi lần `franz-go` cần một kết nối, nó gọi `Dialer.Dial`:

```go
proxy, err := d.proxyFor(addr)                          // "localhost:19092" → "127.0.0.1:42799" (mở cổng mới)
// … lỗi thì trả về
var nd net.Dialer
return nd.DialContext(ctx, network, proxy)              // nối tới proxy, không nối thẳng tới broker
```

Lần đầu là `localhost:19092`, địa chỉ trong `kafka.brokers`. Sau khi hỏi metadata, `franz-go` quay số tiếp `localhost:39092` (→ `127.0.0.1:33637`) và `localhost:29092` (→ `127.0.0.1:35193`): đó là địa chỉ broker tự quảng bá. Đây là lý do một proxy đặt ở `kafka.brokers` không đủ.

Bài gửi 50 dòng, chờ kho có 50, rồi `kafka.Stall()`. Mỗi chiều của mỗi kết nối đang chạy vòng này:

```go
n, err := src.Read(buf)                                 // đọc được, ví dụ một yêu cầu Produce
if n > 0 {
	if !g.pass() {                                      // đang nghẽn → pass() đứng lại ở đây
		return                                          // (chỉ tới đây khi đường bị cắt)
	}
	if _, werr := dst.Write(buf[:n]); werr != nil {     // chỉ chạy sau Restore
		return
	}
}
```

50 dòng tiếp theo vào được `ingest` qua syslog, nhưng không ra khỏi proxy. Sau 5 giây kho vẫn 50. `kafka.Restore()`: `pass()` trả `true`, byte đang giữ đi tiếp, và khoảng 2 giây sau kho có đúng 100.

Cuối cùng `waitStored` không chỉ đếm kho. Nó đòi nhóm đọc **mang tiền tố** đã commit hết topic **mang tiền tố**:

```go
partitions := lags[group].Lag[topic]                    // nhóm không tồn tại → map rỗng
// … partition nào còn lag thì return false
return len(partitions) > 0                              // rỗng → false, không phải "đọc hết"
```

## Khái niệm Go mới

### `main` mỏng, `Run(ctx, args, env, stdout)`

```go
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := app.Run(ctx, os.Args[1:], os.Environ(), os.Stdout)
	stop()
	// … in lỗi, os.Exit(app.ExitCode(err))
}
```

`main` chỉ làm ba việc mà test không làm được: đổi tín hiệu của hệ điều hành thành `ctx`, lấy đối số và biến môi trường thật, và thoát tiến trình. Phần còn lại nằm trong `Run`, nhận mọi thứ qua tham số. Nhờ vậy test chạy cả chương trình: huỷ `ctx` thay cho SIGTERM, đưa `env` là một slice, hứng log bằng một `io.Writer`.

NestJS làm việc tương tự bằng `Test.createTestingModule` rồi ghi đè provider. Go không có container tiêm phụ thuộc: chỗ nào test cần thay thì `Run` nhận thêm một `Option`, ở đây là `WithListen` và `WithKafkaDial`.

Bẫy: hàm nào tự đọc `os.Getenv`, tự gọi `os.Exit` hay ghi vào logger toàn cục thì test không chạy hai bản song song được. Repo cấm `os.Exit` ngoài `main` bằng linter.

### Build tag

```go
//go:build integration
```

Dòng đầu tệp. Không có `-tags integration` thì trình biên dịch coi như tệp không tồn tại, nên `make test` không cần lab. Gần giống tách `*.e2e-spec.ts` bằng cấu hình Jest, khác ở chỗ tệp bị loại cả lúc **biên dịch**: đổi tên hàm mà quên bài e2e thì `go build` và `go test` thường không báo. Vì vậy `.golangci.yml` đặt `build-tags: [integration]` để linter vẫn đọc các tệp đó.

### Hàm là giá trị: thay cách quay số

```go
func WithKafkaDial(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option
```

Kiểu của `f` là một chữ ký hàm, như `type Dial = (network: string, addr: string) => Promise<Socket>`. `kafka.Dial` viết không có ngoặc là một **method value**: hàm đã gắn sẵn `kafka` vào, giống `kafka.dial.bind(kafka)`.

`net.Conn` là interface của một kết nối: `Read`, `Write`, `Close` và ba hàm đặt hạn. Ai có đủ các method đó thì là `net.Conn`, không cần khai báo `implements`.

### `*Gate` nhúng trong `Proxy` và `Dialer`

```go
type Dialer struct {
	*Gate            // không có tên trường
	mu      sync.Mutex
	proxies map[string]string
}
```

Nhúng làm `kafka.Stall()` gọi được thẳng: method của `Gate` được "nâng lên" `Dialer`. Trông giống `extends` nhưng không phải kế thừa: bên trong `Stall`, biến nhận vẫn là `*Gate`, nó không biết gì về `Dialer`.

## Vì sao không làm cách khác

- **Bọc `net.Conn`, chặn ngay trong `Read` và `Write`:** ít mã hơn, không cần cổng phụ. Nhưng một `Read` đang đứng trong hàm bọc thì không thấy hạn đọc và không tỉnh khi `Close`, nên client không thể bỏ cuộc như khi mạng thật nghẽn. Test sẽ chạy trên một loại sự cố không tồn tại.
- **Dừng container Kafka (`docker stop`):** lab dùng chung cho mọi bài chạy song song, một bài dừng broker thì mọi bài khác đỏ theo.
- **Mỗi bài một tên topic ngẫu nhiên đặt qua cấu hình riêng cho từng target:** mỗi target mới lại thêm vài khoá cấu hình, và quên một khoá thì target đó lặng lẽ đọc topic chung. Một tiền tố phủ mọi topic và nhóm đọc; `New` của target báo lỗi khi thiếu tên.

## Thử phá

1. Trong `app.Run`, đổi `KafkaDial: o.kafkaDial` thành `KafkaDial: nil`. `TestE2E_KafkaStall` đỏ: `kho có 100 dòng khi Kafka đang nghẽn, muốn 50`.
2. Đổi `Deps.Group` thành `return name`. Sau 60 giây cả hai bài đỏ, với thông báo kiểu `kho có 100 dòng (muốn 100), normalizer đọc hết: false`: số dòng đúng, nhưng nhóm đọc không mang tiền tố.
3. Trong `Gate.copy`, xoá nhánh `if !g.pass() { return }`. `go test ./internal/platform/testkit/` đỏ: `đọc lúc nghẽn = 1 byte, <nil>; muốn hết hạn đọc`. Bài này không cần lab.

Nhớ trả lại mã sau mỗi lần thử.

## Tự kiểm

1. Test cần gửi SIGTERM cho chương trình đang chạy trong chính tiến trình test. Nó làm gì thay vào đó?
2. Vì sao proxy đặt ở `SIEM_KAFKA_BROKERS` không làm nghẽn được Kafka giữa chừng?
3. `start` đăng ký dọn (huỷ `ctx`, chờ `Run`), rồi bài mới đăng ký `t.Cleanup(kafka.Restore)`. Đổi thứ tự hai việc này thì lúc bài hỏng giữa chừng có gì khác?
4. Vì sao `drained` không được coi tổng lag bằng 0 là "đã đọc hết"?

<details>
<summary>Đáp án</summary>

1. Huỷ `ctx` đã đưa cho `app.Run`. `signal.NotifyContext` trong `main` cũng chỉ đổi tín hiệu thành đúng việc đó.
2. Client chỉ dùng địa chỉ đó để hỏi metadata; sau đó nối thẳng tới địa chỉ broker quảng bá.
3. Cleanup đăng ký sau chạy trước (bài 02). Nếu `Restore` đăng ký trước `start` thì app bị tắt khi Kafka còn nghẽn: nó phải chờ hết hạn xả và commit rồi mới thoát, chậm và kèm thêm lỗi làm lẫn lỗi thật.
4. Nhóm không tồn tại cũng không có lag nào để cộng. Phải đòi nhóm thật sự có vị trí trên đúng topic.

</details>
