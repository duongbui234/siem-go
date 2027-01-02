# Bài 08. `net/http`: handler, middleware, giới hạn thân, tắt êm

> Mã đã đổi ở ticket 54 của giai đoạn 3A: `http.go` tách thành lõi và giao thức (`protocol.go`, `linesproto.go`), `envelope.BuildLine` thành `envelope.BuildItem`, và thân gzip được nhận. Thứ tự các bước và luật "200 chỉ sau khi Kafka xác nhận" giữ nguyên; xem [bài 54](../giai-doan-3a/54-tran-cong-mot.md).

## 1. Ticket này làm gì

Mở cửa HTTP: `POST /ingest` với token, 200 chỉ khi mọi dòng đã bền trong Kafka. Mã mới nằm ở ba tệp của `internal/ingest`: `http.go` (xử lý một yêu cầu), `server.go` (máy chủ, hạn, trần kết nối, tắt), `lines.go` (tách dòng). Có thêm `make run`.

Chạy thử (lab đã `make lab-up`, hai cửa sổ dòng lệnh):

```console
$ make run                                     # cửa sổ 1; Ctrl-C để tắt
$ eval "$(make -s lab-env)"                    # cửa sổ 2
$ bin/siemctl source create vps -parser sshd
$ TOKEN=$(bin/siemctl token create vps)        # chờ tối đa 10 giây cho token tới cửa nhận
$ curl -i --cacert deploy/lab/certs/ca.crt https://127.0.0.1:8444/ingest \
    -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: b-08' --data-binary @lo.log
HTTP/1.1 200 OK
…
{"batch":"b-08","accepted":2}
```

Từ ticket 10, `make run` chạy cổng này bằng TLS ([bài 10](10-crypto-tls.md)), nên lệnh trên là `https`.

## 2. Đi theo một đầu vào

Đầu vào: tệp `lo.log` dài 186 byte, ba dòng, dòng giữa trống, dòng cuối kết thúc bằng `\r\n`:

```text
<86>Dec 24 09:01:12 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2\n
\n
<86>Dec 24 09:01:13 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 4023 ssh2\r\n
```

Token thuộc nguồn `bastion`. Để ý trong log lại ghi máy `web-01`.

`httpDoor.handle` (tệp `http.go`) đi từng bước, cái rẻ và cái chặn kẻ lạ làm trước:

```go
sum, ok := bearer(r)                 // đúng một header "Bearer sgo_…" → sum = SHA-256 của token
source, rep, ok := d.identify(rep, sum) // tra bảng nguồn → source = "bastion"
if r.URL.Path != ingestPath {        // "/ingest" → không vào
if r.Method != http.MethodPost {     // POST → không vào
for _, encoding := range r.Header.Values("Content-Encoding") { // không có header → không lặp
batch, given, ok := batchID(r)       // "b-08", given = true
if r.ContentLength > maxBodyBytes {  // 186 > 4 MiB sai → không vào
reserve := r.ContentLength           // 186; nhánh reserve < 0 không chạy
hold, err := d.pub.Admit(source, reserve) // giữ 186 byte cho bastion (bài 07)
defer hold.Close()
body, rep, ok := d.readBody(w, r, rep)    // body: đúng 186 byte
return d.publish(r, rep, sum, hold, body)
```

Rồi `httpDoor.publish`:

```go
lines, ok := splitLines(body, maxRecordsPerBatch)
// lines = [{no: 0, data: "<86>…port 4022 ssh2"}, {no: 2, data: "<86>…port 4023 ssh2"}]
// dòng 1 trống nên bị bỏ, nhưng vẫn chiếm số 1; "\r" cuối dòng 2 đã cắt
rep.lines = len(lines)                                   // 2
hold.Grow(int64(len(lines)) * publish.LineOverhead)      // thêm 2 × 512 = 1024 byte
source, rep, ok := d.identify(rep, sum)                  // tra lại lần nữa: vẫn "bastion"
// …
for i, l := range lines {
	recs[i] = envelope.BuildLine(conn, rep.batch, l.no, l.data, receivedAt) // SourceId = "bastion"
}
result := hold.Send(recs)                                // giao 2 bản ghi cho Kafka
if rep.keyless {                                         // có Idempotency-Key → không đếm
select {
case err := <-result:                                    // nhánh này chạy, err = nil
	rep.status = http.StatusOK
case <-timeout.C:                                        // không: Kafka trả lời trước 10 giây
case <-r.Context().Done():                               // không: client còn đợi
}
```

`ServeHTTP` nhận `rep` rồi gọi `respond`: đếm, ghi một dòng log, rồi mới ghi câu trả lời. Dòng log thật:

```json
{"level":"INFO","msg":"http ingest request","target":"ingest","status":200,"duration":27622633,
 "addr":"127.0.0.1:60750","source_id":"bastion","batch":"b-08","count":2}
```

(`time` và `instance_id` bỏ cho gọn; `duration` là nanosecond, tức 27,6 ms.)

Trong kho có hai sự kiện, `source_id = bastion` chứ không phải `web-01`: nguồn chỉ đến từ token (INV-03).

**Gửi lại đúng lệnh đó.** Vẫn 200. Kho giờ có **4 dòng nhưng chỉ 2 `event_id`**:

```text
source_id  parser  user_name  src_port  event_id  so_dong
bastion    sshd    root           4022  0D86AEFB        2
bastion    sshd    root           4023  D18DCF0E        2
```

Đây là chủ ý (ADR-0024): `event_id` tính từ nguồn, mã lô, số dòng và băm của dòng, nên gửi lại ra đúng mã cũ; mọi phép đếm về sau đếm `event_id` khác nhau, không đếm dòng.

**Ba đầu vào khác:**

| Gửi gì | Nhận gì | Dừng ở đâu |
|---|---|---|
| Không có `Authorization` | 401, `Connection: close` | `bearer`, chưa đọc byte nào của thân |
| Token đúng, thân toàn dòng trống | 400 `empty-body` | `publish`, sau `splitLines` |
| Client đóng chiều gửi khi Kafka chưa trả lời | 503 | nhánh `r.Context().Done()` |

## 3. Khái niệm Go mới

### `http.Handler`: một interface, một phương thức

```go
type Handler interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
}
```

`*httpDoor` có `ServeHTTP` nên nó **là** một handler, không cần khai `implements`. `net/http` chạy mỗi kết nối trên một goroutine riêng. Vì vậy trong handler cứ việc chặn: đọc thân, chờ Kafka 10 giây, không ai khác bị đứng. Node chỉ có một event loop nên mọi thứ phải là `await`; ở Go mã viết thẳng từ trên xuống. Đổi lại, một `httpDoor` được nhiều goroutine dùng cùng lúc, nên mọi trường của nó phải an toàn khi dùng chung.

`*http.Request` gần giống `req` của Express, `http.ResponseWriter` gần giống `res`. Không có decorator, không có DI: router của ta chỉ là hai câu `if` trong `handle`.

### Bẫy lớn nhất: trả về mà không ghi gì là **200**

Ở Express, quên `res.send` thì yêu cầu treo tới khi hết hạn. Ở Go, handler `return` mà chưa ghi gì thì `net/http` tự gửi `200 OK` với thân rỗng. Với siem-go, 200 nghĩa là "đã bền", nên đây là chỗ có thể làm mất log.

Ca đã gặp thật khi viết ticket này: `net/http` huỷ `r.Context()` khi client đóng kết nối, **kể cả khi client chỉ đóng chiều gửi mà vẫn đang đọc**. Mã đầu tiên viết "client đi rồi thì thôi, khỏi trả lời", và client đó nhận 200 cho một lô Kafka chưa xác nhận. Sửa: vẫn ghi 503; log và metric ghi 499 để phân biệt (`reply.gone`, `reply.recorded`).

### Middleware là hàm bọc hàm

```go
func recoverPanic(h http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			// … log stack, KHÔNG log v; trả 503
		}()
		h.ServeHTTP(w, r)
	})
}
```

Nhận một handler, trả một handler. `http.HandlerFunc` là một kiểu hàm có phương thức `ServeHTTP`, nhờ vậy một closure dùng được ở chỗ đòi interface.

Gần với exception filter của NestJS, với hai điểm khác. `recover` chỉ bắt panic của **chính goroutine đó**: panic trong một goroutine handler tự tạo ra vẫn làm chết cả tiến trình. Và giá trị panic có thể chép nội dung log, nên chỉ ghi stack.

`http.ErrAbortHandler` được ném tiếp: đó là cách `net/http` cắt một kết nối, không phải lỗi.

### Đọc thân có trần

```go
if r.ContentLength >= 0 {
	body = make([]byte, r.ContentLength)          // biết trước thì cấp đúng một lần
	_, err = io.ReadFull(r.Body, body)
} else {
	body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
}
```

`r.Body` là một `io.Reader`; không ai đọc thì không byte nào vào bộ nhớ của ta. Đó là lý do xác thực và giữ chỗ làm được **trước**. `ContentLength = -1` là client gửi kiểu chunked, không nói trước độ dài: `MaxBytesReader` đọc tới 4 MiB rồi trả `*http.MaxBytesError`, lấy ra bằng `errors.As`. NestJS làm việc này bằng tuỳ chọn `limit` của body parser, và parser đọc hết thân trước khi guard chạy xong phần của nó.

### Cắt một lời đọc đang chặn: `ResponseController` và `context.AfterFunc`

`Read` không nhận `context`, nên huỷ context không làm nó dừng. Thứ làm nó dừng là **hạn đọc của kết nối**:

```go
rc := http.NewResponseController(w)
ran := make(chan struct{})
stopWatch := context.AfterFunc(d.stop, func() {
	defer close(ran)
	_ = rc.SetReadDeadline(time.Now().Add(bodyGrace)) // còn 3 giây
})
// … đọc thân …
stopping := !stopWatch() // stopWatch() = false nghĩa là hàm đã chạy hay đang chạy: cổng đang tắt
if stopping {
	<-ran
	if err == nil {
		_ = rc.SetReadDeadline(time.Time{}) // thân đã đủ: gỡ hạn, đi tiếp
	}
}
```

`context.AfterFunc` hẹn một hàm chạy khi context bị huỷ, và trả về `stop` để gỡ hẹn. `ResponseController` là cách chỉnh hạn của riêng yêu cầu này từ trong handler.

Trước giai đoạn 3C hạn được đặt về `time.Now()`, tức cắt ngay. Vì sao giờ cho 3 giây, và `ran` để làm gì: bài 12 của giai đoạn 3C.

Phải gỡ **ngay sau khi đọc xong**. Thân đã hết thì `net/http` đọc ngầm trên kết nối để biết client còn đó không; gặp hạn đọc lúc ấy thì lời đọc ngầm lỗi, context bị huỷ, và lô đang chờ Kafka bị coi là client đã đi.

### Tắt êm

`serveHTTP` (tệp `server.go`):

```go
served := make(chan error, 1)
go func() { served <- srv.Serve(l) }()
select {
case err := <-served:          // cổng tự chết
	return fmt.Errorf("serve http ingest: %w", err)
case <-ctx.Done():             // được yêu cầu tắt
}
stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), httpDrain)
defer cancel()
if err := srv.Shutdown(stopCtx); err != nil {
	_ = srv.Close()            // quá 15 giây: cắt nốt
```

`Shutdown` đóng listener rồi chờ mọi yêu cầu đang chạy xong. Nó **không** huỷ context của chúng, nên lô đang chờ Kafka được chờ nốt. `context.WithoutCancel` cần vì `ctx` đã bị huỷ rồi: dùng thẳng nó thì `Shutdown` trả về ngay. `Serve` sau `Shutdown` luôn trả `http.ErrServerClosed`; lỗi khác nghĩa là cổng hỏng đúng lúc tắt. Kênh `served` có đệm một chỗ để goroutine không kẹt nếu chẳng ai đọc.

`app.close()` của NestJS làm việc tương tự, nhưng ở đây hạn chờ và thứ tự (hai cửa trước, producer sau) nằm ngay trong mã, ở `Gateway.Run`.

## 4. Vì sao không làm cách khác

- **`bytes.Split` cho gọn.** `Split` cấp một phần tử cho mỗi `\n`: một thân 4 MiB toàn xuống dòng thành hơn 4 triệu slice, mỗi slice 24 byte, tức khoảng 100 MiB, trước khi kịp xét trần 10.000 dòng. `splitLines` dùng `bytes.Cut` từng dòng và dừng ngay khi quá trần.
- **`netutil.LimitListener` của `golang.org/x/net`.** Làm đúng việc của `connlimit.Listener`, nhưng cả thứ cần là vài chục dòng, và viết tay thì thấy được vì sao `Close` phải đánh thức `Accept` đang chờ chỗ: không có kênh `closed` thì lúc đủ 1.024 kết nối, `Shutdown` không dừng được vòng nhận.
- **`http.TimeoutHandler` cho hạn chờ Kafka.** Nó trả 503 thay handler khi quá hạn, nhưng handler vẫn chạy và câu trả lời của nó bị bỏ. Ta cần biết đã giao lô hay chưa để dặn client gửi lại cùng mã, nên hạn nằm trong `select` của `publish`.

## 5. Thử phá

Ba phép đã chạy. Sửa tạm, chạy `go test ./internal/ingest/`, rồi trả lại.

1. Trong `respond`, thêm `if rep.gone { return }` trước `writeReply`. Đỏ: `TestIngest_ClientGone` (`mã 200 , muốn 503`) và `TestIngest_HalfClosedClientNeverGets200_INV01` (`mã 200 khi Kafka chưa xác nhận`).
2. Trong `publish`, bỏ lần gọi `identify` thứ hai. Đỏ: `TestIngest_RevokedWhileReading_INV09`, lô của token đã thu hồi được nhận.
3. Trong `readBody`, không gỡ hàm theo dõi (thay `stopping := !stopWatch()` bằng `stopping := false` và `_ = stopWatch`). Đỏ: `TestIngest_GracefulStop` với `đang đọc dở: mã 408 sau 3s, muốn 503 sau 3s` và `đang chờ Kafka: trả 503 khi Kafka chưa trả lời`. Sau đó `synctest` còn panic `deadlock`, vì bài dừng giữa chừng khi máy chủ còn chạy; đọc các dòng lỗi **đầu tiên**.

Thay bằng `defer stopWatch()` và `stopping := false` thì lô đang chờ Kafka vẫn 200: `defer` chạy khi `readBody` trả về, tức là vẫn gỡ trước khi chờ Kafka. Nhưng hàm không còn biết cổng đang tắt, nên thân dở nhận 408 thay vì 503.

## 6. Tự kiểm

1. Vì sao `bearer` từ chối yêu cầu có hai header `Authorization`, thay vì lấy cái đầu?
2. Handler gặp lỗi và `return` luôn. Client thấy gì?
3. Vì sao `serveHTTP` không truyền thẳng `ctx` cho `Shutdown`?
4. Một lô bị 503 sau 10 giây. Client gửi lại cùng mã lô và cùng thân. Kho có thể có gì, và phép đếm ra mấy?

<details>
<summary>Đáp án</summary>

1. Proxy đứng trước có thể kiểm một header còn siem-go dùng header kia. Một câu trả lời duy nhất cho dạng mơ hồ là từ chối.
2. `200 OK` thân rỗng. Với cửa này đó là lời hứa sai "đã bền".
3. `ctx` đã bị huỷ, nên `Shutdown` hết hạn ngay và không chờ yêu cầu nào.
4. Có thể có hai dòng cho mỗi sự kiện, vì lần đầu có thể đã ghi được sau khi ta trả 503. `event_id` giống nhau, nên đếm ra một.

</details>
