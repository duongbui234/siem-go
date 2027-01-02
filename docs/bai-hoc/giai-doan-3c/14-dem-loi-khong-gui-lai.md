# Bài 14: Đếm lỗi, không gửi lại

## 1. Ticket này làm gì

`loggen` thường tự gửi lại khi cửa nhận bận hay đứt kết nối. Nhờ vậy không mất lô nào, nhưng cũng vì vậy nó không trả lời được câu: **người gửi có thấy lỗi không?** Cờ `-no-retry` gửi mỗi lô đúng một yêu cầu, lỗi thì đếm rồi sang lô kế, và thoát mã 3 nếu có lỗi nào. Bài thay lần lượt ba `ingest` sẽ đọc con số `failed` này.

Thử với một cửa nhận giả: yêu cầu thứ 5 bị cắt kết nối, yêu cầu thứ 8 nhận 503.

```console
$ loggen -url http://127.0.0.1:18999/ingest -token-file tok -rate 100 -duration 2s -batch 10 -clients 1 -scenarios none -seed 7 -no-retry
level=WARN msg="batch failed, not retrying" batch=01a2d643-b4d7-… reason=broken status=0 error="… EOF"
level=WARN msg="batch failed, not retrying" batch=01a2d643-b602-… reason=5xx status=503 error="status 503"
level=INFO msg="loggen stopped" total=180 batches=18 requests=20 retries=0 failed=2 failed.5xx=1 failed.broken=1 …
loggen: some requests failed: 2 of 20
$ echo $?
3
```

Cùng cửa nhận đó, bỏ `-no-retry`:

```console
level=WARN msg="batch not accepted, will retry" batch=01a2d643-bea3-… status=503 retry_in=1s error="status 503"
level=INFO msg="loggen stopped" total=200 batches=20 requests=21 retries=1 …      # thoát mã 0
```

Đủ 200 dòng, và chỉ một lần thử lại. Nhưng cửa nhận đã gây **hai** lỗi. Lỗi cắt kết nối không để lại dấu vết nào, kể cả trong `retries`. Phần 2 tìm nó.

Phần drill (`make drill-rolling-ingest`) cần lab nhiều bản nên chưa nằm trong bài này.

## 2. Đi theo một đầu vào

Đầu vào: lô thứ 5 ở trên, mã `01a2d643-b4d7-…`, 10 dòng. `HTTPSender.Send` gom lô và giao cho một goroutine như cũ; `deliver` rẽ ở dòng đầu (tệp `internal/loggen/http.go`):

```go
func (s *HTTPSender) deliver(ctx context.Context, b *httpBatch, book *tally) error {
	if s.noRetry {                           // true
		return s.deliverOnce(ctx, b, book)     // đi đường này
	}
	for i := range s.resend {                // không chạy; đường cũ giữ nguyên từng dòng
```

`deliverOnce` gọi `attempt`, chỗ dựng yêu cầu:

```go
req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b.body))
// req.GetBody != nil: thấy thân là *bytes.Reader, net/http tự gắn một hàm "lấy lại thân từ đầu"
var connected atomic.Bool                  // false
if s.noRetry {
	req = onlyOnce(req, &connected)          // req.GetBody = nil
}
req.Header.Set("Idempotency-Key", b.id)
resp, err := s.client.Do(req)
// kết nối của lô 4 được dùng lại → GotConn chạy → connected = true
// cửa nhận đọc hết thân rồi cắt kết nối   → err = "…: EOF", resp = nil
if err != nil {
	return outcome{err: err, fatal: permanent(err), kind: failureKind(err, connected.Load())}
}
```

`failureKind(EOF, true)` đi qua ba nhánh:

```go
switch {
case !connected:                                     // false: đã nối
	return failConnect
case errors.As(err, &netErr) && netErr.Timeout():    // *url.Error khớp net.Error, nhưng Timeout() là false
	return failTimeout
default:
	return failBroken                                  // "broken"
}
```

Về lại `deliverOnce`:

```go
if out.err == nil {              // EOF, không vào
	return book.acked(b)           // chỉ lô đã nhận 200 mới được đếm và vào sổ
}
if err := context.Cause(ctx); err != nil { // nil: không ai bấm dừng
	return err
}
book.failed(out.kind)            // Failed: 0 → 1, FailedBy: {"broken": 1}
// …
return nil                       // goroutine lấy lô thứ 6
```

Hết giờ, `Send` trả `err = nil` và `st.Failed = 2`. `run` trong `cmd/loggen/main.go` đổi con số đó thành lỗi `errRequestsFailed`, và `main` đổi lỗi thành mã 3.

**Chuyện gì xảy ra khi không có `onlyOnce`?** `Transport.RoundTrip` gặp EOF trên một kết nối dùng lại, và tự hỏi: gửi lại được không? Yêu cầu có `Idempotency-Key`, có `GetBody`, kết nối là kết nối cũ: được. Nó gọi `GetBody`, mở kết nối khác, gửi lại cả lô rồi trả về 200. `client.Do` không báo gì. Cửa nhận thấy lô đó hai lần; `loggen` đếm một.

## 3. Khái niệm Go mới

### `Request.GetBody` và lần gửi lại giấu trong `Transport`

`Request.Body` là một dòng byte đọc một lần. Muốn gửi lại thì phải có cách đọc lại từ đầu, và đó là `GetBody func() (io.ReadCloser, error)`. `http.NewRequest` tự đặt nó khi thân là `*bytes.Reader`, `*bytes.Buffer` hay `*strings.Reader`.

`Transport` chỉ tự gửi lại khi đủ các điều kiện: kết nối là kết nối dùng lại, và yêu cầu an toàn để lặp. `POST` bình thường không thuộc loại an toàn. Có header `Idempotency-Key` thì thuộc. `loggen` có cả hai, vì nó cần mã lô.

Với người gửi log thật, hành vi này tốt. Nó chỉ sai khi bạn đang **đo** lỗi. Người viết TypeScript hay nghĩ một lần gọi `axios.post` là một yêu cầu. Với Go, một lần gọi `Do` là **ít nhất** một yêu cầu, trừ khi bạn chặn như trên.

### `net/http/httptrace`

`httptrace` cho bạn gắn hàm vào từng chặng của một yêu cầu: tra tên, nối, bắt tay TLS, có kết nối. Nó đi qua `context`, không phải qua một tham số của `Client`:

```go
req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
	GetConn: func(string) { connected.Store(false) },
	GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
}))
```

`GotConn` chỉ chạy sau khi bắt tay TLS xong. Vì vậy chứng chỉ sai vẫn là `connect`, dù TCP đã nối được. Trong Node, thứ gần nhất là sự kiện `socket`, `secureConnect` của `http.ClientRequest`.

Bẫy: tài liệu nói các hàm này có thể chạy ở goroutine khác, và cả **sau khi** `Do` đã trả về. Một biến `bool` thường ở đây là data race, nên `connected` là `atomic.Bool`.

### Mã thoát khác 1

`main` trước đây chỉ biết "được" và "hỏng". Giờ script cần phân biệt "người gửi thấy lỗi" (3) với "gõ sai tham số" (1). `run` vẫn chỉ trả `error`; lỗi có tên riêng, và một hàm nhỏ đổi lỗi thành số:

```go
func exitCode(err error) int {
	if errors.Is(err, errRequestsFailed) { // vẫn nhận ra dù đã bọc thành "…: 2 of 20"
		return 3
	}
	return 1
}
```

Mã 2 bỏ trống vì gói `flag` tự thoát bằng mã đó khi gặp cờ lạ.

## 4. Vì sao không làm cách khác

**Đọc `retries` của chế độ thường.** Rẻ nhất, và sai: ví dụ ở phần 1 có hai lỗi mà `retries=1`.

**Bỏ header `Idempotency-Key`.** Cũng chặn được `Transport`. Nhưng header đó là mã lô; không có nó thì cửa nhận tự sinh mã, và không ai tính lại được `event_id` từ sổ để đối soát.

**Tắt keep-alive.** Mỗi yêu cầu một kết nối mới thì không có kết nối dùng lại nào để đứt. Ca dễ lỗi nhất lúc máy chủ tắt là đúng ca đó: yêu cầu rơi vào một kết nối mà máy chủ vừa đóng. Tắt keep-alive là đo một người gửi không có thật.

**Dừng ở lỗi đầu tiên.** Chế độ thường dừng ở 401. Ở đây bài đo cần tổng số và loại, nên 401 cũng chỉ là một lỗi.

## 5. Thử phá

Đã chạy cả ba.

1. Trong `onlyOnce`, xoá `req.GetBody = nil`. `TestHTTPSender_NoRetry/h1/máy_chủ_cắt_kết_nối_dùng_lại` đỏ: `lỗi=0 lô nhận=3`, và "máy chủ thấy lô … 2 lần, muốn đúng 1". Ca `h2` không đỏ: HTTP/2 không gửi lại khi cả luồng bị cắt.
2. Trong `failureKind`, đổi `case !connected` thành `case false`. `TestHTTPSender_NoRetryCannotConnect` đỏ ở cả hai ca: `connect: 3` thành `broken: 3`.
3. Chạy `TestTransport_ResendsBehindCaller` và bỏ dòng đặt `Idempotency-Key`. Đỏ với lỗi `EOF`: không có header đó thì `Transport` không dám gửi lại `POST`.

## 6. Tự kiểm

**Vì sao bài thử đếm yêu cầu ở phía máy chủ, không tin `st.Requests`?**

<details>
<summary>Đáp án</summary>

`st.Requests` tăng một lần trước mỗi `client.Do`. Lần gửi lại nằm bên trong `Do`, nên phía gửi không thấy. Chỉ máy chủ biết nó đã nhận mấy lần.

</details>

**Lô nhận 503 có nằm trong tệp `-ledger` không? Nếu Kafka đã kịp ghi một nửa lô đó thì đối soát ra sao?**

<details>
<summary>Đáp án</summary>

Không. Sổ chỉ ghi lô đã nhận 200. Nửa đã ghi thành sự kiện **thừa** trong kho so với sổ, không phải thiếu. Đối soát hỏi "mọi thứ trong sổ có trong kho không", nên vẫn đúng.

</details>

**Bấm Ctrl+C một lần khi đang chạy `-no-retry` thì lô đang bay tính là gì?**

<details>
<summary>Đáp án</summary>

Là một lô bình thường. Ctrl+C lần đầu chỉ dừng bên sinh; lô đang bay vẫn chờ trả lời và được đếm theo câu trả lời. Chỉ khi `ctx` của `Send` bị huỷ thì lô dở mới không tính là lỗi.

</details>
