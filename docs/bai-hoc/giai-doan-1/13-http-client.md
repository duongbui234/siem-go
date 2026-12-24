# Bài 13. `http.Client`: gửi lại đúng từng byte, dùng lại kết nối, biết lúc nào thôi

## 1. Ticket này làm gì

`loggen` gửi được log tới `POST /ingest` theo lô. Cửa nhận bận, tắt hay mất kết nối thì nó chờ rồi gửi lại **đúng mã lô và đúng từng byte**, nên không sự kiện nào bị đếm hai lần.

```console
$ bin/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
    -token-file /tmp/bastion.token -scenario-once ssh-bruteforce -seed 7 -truth /tmp/truth.jsonl
msg="loggen started" scenario=ssh-bruteforce start=2026-12-24T15:06:00Z format=rfc5424 seed=7 …
msg="loggen stopped" total=38 batches=1 requests=1 retries=0 kind.sshd=38 scenario.ssh-bruteforce=38
```

Trong kho có 38 sự kiện lớp 3002 (đăng nhập), `status_id` 2 (hỏng), đều từ `42.112.160.30`, đúng IP ghi trong `truth.jsonl`.

## 2. Đi theo một đầu vào

Đầu vào: lệnh ở trên. `loggen.Once` (tệp `once.go`) đẩy 38 bản ghi vào một kênh rồi đóng kênh. Bên đọc là `HTTPSender.Send` (tệp `http.go`).

**Gom lô.**

```go
case r, ok := <-in:
	if !ok {
		break gather                 // lượt thứ 39: kênh đã đóng
	}
	if len(cur.records) == 0 {
		wait.Reset(flushEvery)       // bản ghi 1: bắt đầu đếm 200 ms
	}
	cur.add(enc, r)                  // body nối thêm "<85>1 2026-12-24T15:06:00.855000Z bastion-02 sshd …\n"
	if len(cur.records) == s.batch { // 38 != 100 → không gửi ở đây
		flush()
	}
case <-wait.C:                     // không chạy: kênh đóng trước khi hết 200 ms
	flush()
```

Ra khỏi vòng lặp, `flush()` đặt mã cho lô (`b.id = 01a2a896-edf8-…`) và đưa nó vào kênh `work`. Từ đây `id` và `body` (4.707 byte) không đổi nữa. Đó là toàn bộ phần "chống trùng" ở phía gửi.

**Gửi.** Một trong 8 goroutine lấy lô, gọi `deliver` → `post` → `attempt`:

```go
req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b.body))
// … lần thử nào cũng tạo một Reader mới trên CÙNG slice, đọc lại từ byte 0
req.Header.Set("Idempotency-Key", b.id)      // cùng mã ở mọi lần thử
resp, err := s.client.Do(req)                // lần này err = nil
body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
_ = resp.Body.Close()                        // đọc hết rồi đóng → kết nối quay về kho rảnh

switch {
case resp.StatusCode == http.StatusOK:       // chạy nhánh này
	// …
	if err := json.Unmarshal(body, &ok); err != nil || ok.Accepted != len(b.records) { // 38 == 38
```

`post` thấy `out.err == nil` và trả về. `deliver` gọi `book.acked(b)`: chỉ **lúc này** 38 dòng mới được đếm và ghi vào tệp đáp án:

```text
{"time":"2026-12-24T15:06:00.855Z","host":"bastion-02",…,"src_ip":"42.112.160.30"}   × 38 dòng
{"batch":"01a2a896-edf8-704c-8b74-f89beddc489b","accepted_lines":38}
```

**Khi cửa nhận tắt.** Một lượt khác (traffic nền 20 giây, `-resend 3`), tắt `siem-go` khoảng 15 giây giữa chừng:

```text
level=WARN msg="batch not accepted, will retry" batch=01a2a896-5edf-… status=0 retry_in=1s
  error="Post \"https://127.0.0.1:8444/ingest\": dial tcp 127.0.0.1:8444: connect: connection refused"
```

Ở đây `client.Do` trả `err`, `status` là 0 vì không có câu trả lời nào. `permanent(err)` là sai (không phải lỗi chứng chỉ), nên `post` chờ rồi thử lại:

```go
last = out.err
wait := out.retryAfter   // 0: không có câu trả lời thì không có Retry-After
if wait == 0 {
	wait, backoff = backoff, min(2*backoff, maxBackoff) // 1s, lần sau 2s, 4s, 8s…
}
timer := time.NewTimer(wait)
select {
case <-ctx.Done():       // quá 15 phút, hay lô khác đã hỏng hẳn: về đầu vòng và trả lỗi
	timer.Stop()
case <-timer.C:          // chạy nhánh này: về đầu vòng và gửi lại
}
```

Kết quả: 25 lần thử lại, thoát mã 0, kho thêm đúng 1.059 `event_id` khác nhau bằng số dòng `loggen` báo đã nhận, trong 3.177 dòng (mỗi lô gửi ba lần).

## 3. Khái niệm Go mới

### `http.Client` và `Transport`

`Client` lo chuyện của một yêu cầu (hạn, chuyển hướng). `Transport` bên dưới giữ **kho kết nối** và phải được dùng chung; tạo `Client` mới cho mỗi yêu cầu cùng `Transport` mới là bắt tay TLS lại mỗi lần. Gần với `axios` có `httpsAgent: new https.Agent({ keepAlive: true, maxSockets: 8 })`.

```go
t = t.Clone()                   // từ http.DefaultTransport
t.MaxIdleConnsPerHost = clients // mặc định chỉ 2
t.MaxConnsPerHost = clients
```

Bẫy: mặc định mỗi máy chủ chỉ được giữ **2** kết nối rảnh. 8 goroutine gửi 400 lô mở khoảng 170 kết nối. Không có gì báo lỗi, chỉ chậm và tốn CPU.

### Đọc hết rồi đóng thân phản hồi

`fetch` không bắt bạn nghĩ tới việc này. Trong Go, `resp.Body` là một dòng byte đang nằm trên kết nối: chưa đọc hết thì kết nối không dùng cho yêu cầu sau được, chưa `Close` thì nó bị giữ mãi. `bodyclose` trong `make lint` bắt chỗ quên đóng. `io.LimitReader` là trần: `-url` trỏ nhầm vào máy chủ trả 1 GB thì `loggen` chỉ đọc 64 KiB.

### Chuyển hướng

`Client` tự đi theo 301, 302, 303 và **đổi `POST` thành `GET`**, bỏ thân. Lô mất, mà trang đích có thể trả 200. `CheckRedirect` trả `http.ErrUseLastResponse` để giữ nguyên câu trả lời 3xx.

### `context.WithTimeoutCause` và `context.Cause`

`ctx.Err()` chỉ nói "canceled" hay "deadline exceeded". `Cause` nói **vì sao**:

```go
ctx, cancel := context.WithCancelCause(ctx) // trong Send
cancel(err)                                 // err: lô đầu tiên hỏng, ví dụ 401
context.Cause(ctx)                          // ra đúng err đó; các lần cancel sau bị bỏ qua
```

Nhờ vậy 8 goroutine cùng hỏng mà người chạy chỉ thấy nguyên nhân đầu tiên, không phải bảy dòng "context canceled". Gần với `AbortController.abort(reason)` và `signal.reason`.

### `wg.Go` và kênh không đệm

`wg.Go(f)` chạy `f` trong goroutine mới và tự đếm. Kênh `work` không đệm nên bộ gom chỉ đưa được lô tiếp khi có goroutine rảnh; cửa nhận chậm thì `Once` hay `Generator.Run` chậm theo, bộ nhớ không phình.

### `flag.Visit`

Giá trị mặc định của `-batch` là 100, nên nhìn giá trị không biết người chạy có gõ `-batch 100` hay không. `flag.Visit` chỉ đi qua cờ **đã được đặt**; `checkDestFlags` dùng nó để từ chối `-batch` khi không có `-url`.

## 4. Vì sao không làm cách khác

**Dùng thư viện thử lại có sẵn, hay một `RoundTripper` bọc ngoài tự gửi lại.** Ít mã hơn, nhưng luật gửi lại của siem-go nằm ở tầng lô: phải giữ nguyên `Idempotency-Key` và thân, chỉ ghi đáp án sau 200, và 200 phải đúng số dòng. Một lớp bên dưới không biết ba điều đó. `net/http` tự nó cũng có gửi lại (khi kết nối rảnh vừa bị máy chủ đóng, và yêu cầu có `Idempotency-Key`), nhưng không chờ và không xử lý 503.

**Một goroutine gửi nối đuôi.** Đơn giản hơn nhiều: không kênh, không khoá. Nhưng mỗi 200 chờ Kafka xác nhận, một client chỉ được khoảng 37 lô mỗi giây, không đủ để thử tải.

**Thêm `Expect: 100-continue`** để hỏi máy chủ trước khi đẩy thân. Đã thử rồi bỏ: không có nó, máy chủ trả 401 mà không đọc thân 0,4 tới 4 MB thì client vẫn nhận đúng 401 cả 150 trên 150 lần. Giữ một dòng không chứng minh được tác dụng là để người sau phải đoán.

## 5. Thử phá

1. Trong `attempt`, thay `b.id` bằng `uuid.NewString()` ở header. `TestHTTPSender_RetriesSameBytes_INV11` đỏ: "lần gửi lại khác lần đầu". Trong sản phẩm thật, đây là 38 sự kiện thành 114.
2. Trong `newTransport`, xoá `t.MaxIdleConnsPerHost` và `t.MaxConnsPerHost`. `TestHTTPSender_ReusesConnections` đỏ: "số kết nối = 169, muốn tối đa 8".
3. Trong `NewHTTPSender`, xoá `CheckRedirect`. Ca `chuyển_hướng` đỏ: 340 yêu cầu thay vì 1.

## 6. Tự kiểm

**Máy chủ trả 503 sau khi đã ghi một nửa lô vào Kafka. Gửi lại có nhân đôi không?**

<details>
<summary>Đáp án</summary>

Trong Kafka có, trong số đếm thì không. `event_id` băm từ nguồn, mã lô, số dòng và nội dung, nên nửa đã ghi và bản gửi lại cùng mã. Điều kiện là gửi **đúng** mã lô và đúng byte cũ, và người đọc kho đếm `event_id` khác nhau (INV-11).

</details>

**Vì sao đáp án chỉ ghi sau 200, không ghi lúc sinh bản ghi?**

<details>
<summary>Đáp án</summary>

Trả 200 nghĩa là đã bền (INV-01). Ghi lúc sinh thì lượt chạy bị dừng giữa chừng để lại đáp án đòi những sự kiện chưa bao giờ tới kho, và bài thử sẽ kêu mất log oan.

</details>

**Sai `-ca-file`, `loggen` làm gì? Nếu `permanent` luôn trả `false` thì sao?**

<details>
<summary>Đáp án</summary>

Dừng ngay, mã 1, in lỗi chứng chỉ. Nếu `permanent` luôn `false`, lỗi chứng chỉ bị coi như mất kết nối: thử lại 1, 2, 4… giây suốt 15 phút rồi mới bỏ.

</details>

**Ctrl+C lần đầu khi đang gửi thì chuyện gì xảy ra?**

<details>
<summary>Đáp án</summary>

Chỉ bên sinh bị huỷ (`genCtx`). Kênh bản ghi đóng, `Send` gửi nốt lô đang gom rồi trả về, mã 0. `Send` nhận `context.Background()` nên không bị huỷ theo. `stop()` trả tín hiệu về mặc định, nên Ctrl+C lần hai giết tiến trình.

</details>
