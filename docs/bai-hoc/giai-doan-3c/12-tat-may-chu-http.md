# Bài 12: Tắt một máy chủ HTTP mà không ai thấy lỗi

## 1. Ticket này làm gì

Trước ticket này, `SIGTERM` tới là `ingest` đóng cổng ngay. Một mình nó thì không sao. Đứng sau HAProxy thì có: HAProxy hỏi `/readyz` mỗi 2 giây và cần 3 lần hỏng mới thôi gửi tới, nên trong 4 tới 6 giây nó vẫn đẩy yêu cầu vào một cổng đã đóng. Mỗi lần thay phiên bản là một loạt lỗi.

Giờ tiến trình **báo trước rồi mới đóng**: `/readyz` thành 503 ngay, nhưng cổng nhận thêm 8 giây.

```console
$ go test -race -count=1 -v -tags integration -run 'TestIngest_SIGTERMUnderLoad_INV01' ./internal/e2e
1617 lô được 200 (1188 sau SIGTERM), 32340 dòng, thiếu 0; 8 lô cuối không được nhận; thoát sau 9.068s
```

Tám người gửi nối đuôi nhau, không ai gửi lại. 1.188 lô được nhận **sau** `SIGTERM`, và cả 32.340 dòng đã trả 200 đều nằm trong `ingest.raw`. Tám lô cuối, mỗi người một lô, là lúc cổng thật sự đóng; với HAProxy ở giữa thì tới lúc đó nó đã thôi gửi tới.

Bản cài kiểu `single` không có ai để chuyển việc sang, nên khoảng chờ là 0 và nó tắt nhanh như trước.

## 2. Đi theo một đầu vào

Đầu vào: kiểu `lab`, `-target=ingest`. `SIGTERM` tới ở giây 0. Một người gửi đã mở kết nối, khai thân 6 byte, mới gửi được 3, và 3 byte còn lại sẽ tới ở giây 10.

**Giây 0.** `main` biến tín hiệu thành `ctx` bị huỷ, và `run` (tệp `internal/app/app.go`) thức dậy:

```go
runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx)) // tách khỏi ctx: SIGTERM KHÔNG huỷ target
// …
var delay time.Duration
if asked := e.until(ctx.Done(), false); asked {  // true: được yêu cầu, không phải vì hỏng
	delay = p.drainDelay                           // 8s, vì ingest có cờ Drains và kiểu cài là lab
}
p.stopping = time.Now()                          // giây 0
stopCtx, stop := context.WithTimeout(…, p.timeout) // hết hạn ở giây 30, gồm cả 8 giây chờ
p.checker.ShuttingDown()                         // đóng kênh draining → /readyz trả 503
if p.leaving != nil { p.leaving() }              // chỗ xoá dòng nhịp sống, để hai bản kia biết mình chỉ còn hai
p.log.InfoContext(stopCtx, "shutting down", logging.KeyDelay, delay) // "delay":8000000000
if delay > 0 {
	drained, stopDrain := context.WithTimeout(stopCtx, delay)
	e.until(drained.Done(), true)                  // đứng đây 8 giây, vẫn nghe xem có gì hỏng
	stopDrain()
}
cancel()                                         // giây 8: giờ mới huỷ target
```

**Giây 0 tới 8.** Cổng vẫn `Accept`. Yêu cầu nào tới cũng đi qua một lớp bọc mỏng (tệp `internal/platform/health/health.go`):

```go
if closed(draining) {                       // true từ giây 0
	w.Header().Set("Connection", "close")     // câu trả lời này khép kết nối lại
}
next.ServeHTTP(w, r)                        // vẫn phục vụ như thường → 200
```

**Giây 8.** `cancel()` chạy, `srv.Shutdown` đóng cổng. Yêu cầu của ta còn dở: `readBody` (tệp `internal/ingest/http.go`) đang đứng chờ 3 byte cuối. Hàm hẹn sẵn thức dậy:

```go
ran := make(chan struct{})
stopWatch := context.AfterFunc(d.stop, func() {     // giây 8: chạy, ở goroutine khác
	defer close(ran)
	_ = rc.SetReadDeadline(time.Now().Add(bodyGrace)) // thân phải xong trước giây 11
})
_, err = io.ReadFull(r.Body, body)                  // giây 10: 3 byte tới, err = nil
// …
stopping := !stopWatch()                            // stopWatch() = false: hàm đã chạy → stopping = true
if stopping {
	<-ran                                             // chờ nó đặt hạn xong
	if err == nil {                                   // thân đủ → vào đây
		_ = rc.SetReadDeadline(time.Time{})             // gỡ hạn: lô còn phải chờ Kafka
	}
}
// → lô đi tiếp: giao Kafka, chờ xác nhận, trả 200
```

Ba byte cuối tới ở giây 12 thì `io.ReadFull` trả `os.ErrDeadlineExceeded` ở giây 11, và câu trả lời là 503 `shutting down`. Bên gửi nhỏ giọt không giữ được tiến trình.

**Sau đó.** Cửa nào cũng xong thì producer đẩy nốt hàng đợi, target trả về, `run` đóng mọi thứ. Ở lượt thử trên: giây 9,068.

Nếu Kafka đang nghẽn thì hàng đợi không đẩy được. Hết 18 giây kể từ lúc cổng đóng, tiến trình thoát mã 1 và nói còn bao nhiêu:

```text
target ingest: drain ingest queue: 7 records (… bytes) not confirmed by kafka: …
```

Bảy dòng đó chưa bao giờ được trả 200, nên người gửi HTTP biết mà gửi lại.

## 3. Khái niệm Go mới

### `http.Server.Shutdown` làm gì, và không làm gì

`Shutdown(ctx)` làm ba việc: đóng listener, đóng mọi kết nối **đang rảnh**, rồi chờ kết nối đang bận về rảnh. Nó không làm ba việc mà người ta hay tưởng:

| Tưởng là | Thật ra | Ta làm gì |
|---|---|---|
| Nó báo trước cho máy cân bằng tải | Cổng đóng ngay lúc gọi | Chờ 8 giây rồi mới gọi |
| Nó huỷ `r.Context()` của yêu cầu đang chạy | Không đụng tới | Tốt cho lô đang chờ Kafka. Luồng SSE thì phải tự báo dừng, qua `RegisterOnShutdown` |
| Nó cắt yêu cầu chạy quá lâu | Hết `ctx` thì nó chỉ trả lỗi, yêu cầu vẫn chạy | Gọi tiếp `srv.Close()` |

Dòng giữa đáng nhớ nhất. `api` giữ một luồng tiến độ cho mỗi người đang xem câu tìm, và luồng đó không tự kết thúc. Bỏ `srv.RegisterOnShutdown(s.handler.StopStreams)` thì `Shutdown` đứng chờ nó hết hạn 10 giây của cửa `api`:

```text
có:    luồng đóng sau 8.002s, api thoát sau 9.014s
không: luồng đóng sau 18.003s, api thoát sau 18.006s
```

### `Connection: close`, và vì sao không dùng `SetKeepAlivesEnabled(false)`

HTTP/1.1 giữ kết nối để dùng lại. Máy chủ đóng một kết nối rảnh **đúng lúc** bên kia đang đẩy yêu cầu mới vào thì yêu cầu đó gặp lỗi, dù không ai sai cả. Bài 14 đã gặp chính lỗi này.

`srv.SetKeepAlivesEnabled(false)` có vẻ đúng việc, nhưng nó đóng ngay mọi kết nối rảnh, tức tạo ra đúng cái khe đó. Header `Connection: close` thì khác: máy chủ nói "đây là câu trả lời cuối trên kết nối này", bên kia đọc xong câu trả lời rồi tự bỏ kết nối. Không có lúc nào hai bên hiểu khác nhau.

### `http.ResponseController`: chạm vào kết nối từ trong handler

`http.ResponseWriter` chỉ có ba hàm. Muốn đặt hạn đọc, hạn ghi hay đẩy bộ đệm thì gọi qua `http.NewResponseController(w)`. Nó hỏi `w` có hàm `SetReadDeadline(time.Time) error` không; không có thì tìm hàm `Unwrap()` để lần vào lớp bên trong; vẫn không có thì trả `http.ErrNotSupported`.

Vì thế một lớp bọc `ResponseWriter` mà quên `Unwrap` sẽ làm mất hạn đọc trong im lặng. `CloseWhenDraining` cố ý **không** bọc `w`, chỉ đặt header rồi gọi tiếp. Cái giá: yêu cầu đã vào trước giây 0 thì câu trả lời của nó không có `Connection: close`. Kết nối đó nhận header ở yêu cầu kế.

### Một khe hẹp giữa hai goroutine

`context.AfterFunc` chạy hàm ở goroutine khác. `stopWatch()` trả `false` nghĩa là "đã muộn để gỡ", chứ **không** nghĩa là "hàm đã chạy xong". Gỡ hạn mà không chờ thì có thể ra thứ tự này:

```text
handler:   SetReadDeadline(không hạn)
hàm hẹn:                              SetReadDeadline(giây 11)   ← đặt sau, nên thắng
```

Hạn còn đó trong lúc lô chờ Kafka. `net/http` đang đọc thử kết nối để biết client còn hay đi; nó gặp hạn, tưởng client đã đi, và huỷ `r.Context()`. Một lô Kafka đã ghi bị trả 503. Kênh `ran` bịt khe đó.

Khe này hẹp tới mức qua kết nối thật thì không trúng. `TestIngest_ShutdownAsBodyEnds` dựng nó bằng hai thứ giả: một thân ra lệnh tắt đúng lúc byte cuối vừa đọc, và một `ResponseWriter` mà lần đặt hạn mất một mili giây.

### NestJS giấu đi cái gì

Ở NestJS bạn gọi `app.enableShutdownHooks()` rồi viết các móc vòng đời. Đối chiếu:

| NestJS | Ở đây |
|---|---|
| `enableShutdownHooks()` nghe `SIGTERM` | `signal.NotifyContext` trong `main` |
| Móc `beforeApplicationShutdown` chạy trước khi đóng cổng | Khoảng `until(drained.Done(), true)` |
| `app.close()` đóng máy chủ HTTP | `srv.Shutdown` trong từng target |
| Móc `onApplicationShutdown` chạy sau khi cổng đã đóng | Producer đẩy nốt hàng đợi, `Run` trả về, rồi `Close` |

Khung làm hộ thứ tự gọi móc, nhưng không làm hộ bốn quyết định của ticket này: `/readyz` đổi trước khi đóng bao lâu, cả chuỗi có hạn bao nhiêu, tắt vì hỏng có chờ không, và cái gì còn dở khi hết hạn. Viết bằng `select` thì cả bốn nằm trong một hàm đọc được.

## 4. Vì sao không làm cách khác

- **Chèn `time.Sleep(8s)` giữa `ShuttingDown()` và `cancel()`.** Trông như đủ, mà không có tác dụng gì: `runCtx` cũ là con của `ctx`, nên target bị huỷ ngay lúc `SIGTERM`, trước cả dòng `Sleep`. Và `Sleep` thì điếc: target chết ở giây 3 cũng không ai biết tới giây 8.
- **Cho từng target tự chờ.** `-target=all` có cả `ingest` lẫn `api`, mỗi bên tự chờ một kiểu, còn `normalizer` không biết phải chạy tiếp để xử lý log vừa nhận.
- **Chờ cả khi tắt vì lỗi.** Target vừa chết có thể kéo theo thứ khác. Giữ tiến trình nhận thêm 8 giây là mời log vào một chỗ đang hỏng.
- **Cắt ngay thân đang đọc dở, như trước.** Ở giây 8 HAProxy đã thôi gửi tới, nên thân còn dở là của yêu cầu tới trong khoảng chờ. Cho 3 giây thì hầu hết kịp xong. Cho 30 giây thì một người gửi nhỏ giọt giữ cả lần thay phiên bản.

## 5. Thử phá

Các phép dưới đây đã chạy. Sửa tạm, chạy, rồi trả lại.

1. Trong `run`, đổi `context.WithCancel(context.WithoutCancel(ctx))` thành `context.WithCancel(ctx)`. Đỏ: `TestRun_DrainDelayKeepsAccepting` và năm bài khác của gói `app`. Chạy thật thì `TestIngest_SIGTERMUnderLoad_INV01` báo `thoát sau 44.376975ms, sớm hơn khoảng chờ 8s` và cả tám người gửi gặp `connection refused`.
2. Trong `readBody`, bỏ dòng `<-ran`, hoặc bỏ dòng gỡ hạn. `TestIngest_ShutdownAsBodyEnds` đỏ ở cả hai. `TestIngest_SlowBodyAtShutdown` thì vẫn xanh, vì ở đường thường `net/http` tự gỡ hạn đọc khi thân đã hết: bài này giữ hành vi, bài kia mới giữ cái khe.
3. Trong `publish` (cửa HTTP), trả `kindAccepted` mà không gọi `hold.Send` cho lô có mã kết thúc bằng `-100`. `TestIngest_SIGTERMUnderLoad_INV01` đỏ: `160 trên 67660 dòng đã trả 200 không có trong ingest.raw (INV-01)`. Tám người gửi, mỗi người một lô 20 dòng: phép đối soát đếm đúng từng dòng mất.
4. Trong `until`, bỏ nhánh `if draining { continue }`. Đỏ: `TestProcess_Watchers/nil_trong_khoảng_chờ`. Vòng nhịp sống trả về ngay sau khi xoá dòng của nó, và khoảng chờ bị cắt từ 8 giây xuống 1.

## 6. Tự kiểm

1. Vì sao hạn 30 giây tính từ `SIGTERM`, chứ không từ lúc hết khoảng chờ?
2. Trong khoảng chờ, `normalizer` của `-target=all` trả `nil`. `run` coi đó là gì?
3. Kafka nghẽn, và một yêu cầu đã giao lô từ trước `SIGTERM`. Người gửi nhận gì, và khi nào?
4. Đặt `SIEM_SHUTDOWN_DRAIN_DELAY=15s` ở kiểu `lab`, giữ `shutdown_timeout` 30 giây. Chuyện gì xảy ra?

<details>
<summary>Đáp án</summary>

1. Docker và systemd đếm từ lúc chúng gửi `SIGTERM`. Tính từ giây 8 thì tiến trình treo sống 38 giây, và `SIGKILL` ở giây 35 tới trước khi nó kịp nói vì sao.
2. Là hỏng: `target normalizer: exited before shutdown`, thôi chờ, thoát mã 1. `ctx` của nó chưa bị huỷ, nên nó tự bỏ việc trong khi log còn vào.
3. 503, sau tối đa 10 giây kể từ lúc giao lô (`ackTimeout`), dù tiến trình có đang tắt hay không. Không bao giờ là 200, vì Kafka chưa xác nhận.
4. Tiến trình không khởi động, mã 2. 15 giây chờ cộng 22 giây cho phần việc còn lại là 37, quá 30. Lỗi nêu cả hai khoá, lúc khởi động, thay vì một lần tắt bị cắt giữa chừng.

</details>
