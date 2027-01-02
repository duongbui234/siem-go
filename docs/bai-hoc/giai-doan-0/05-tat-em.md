# Bài 05: Tắt êm, ai đợi ai

Ticket [05](../../../.scratch/giai-doan-0/issues/05-bo-watermark.md). Mã: `cmd/siem-go/main.go`, `internal/app/app.go`, `internal/sink/service.go`, `internal/sink/writer/writer.go`.

## Ticket này làm gì

Trước ticket này `event-sink` phải công bố một "mốc" lên topic `sink.watermark` xong mới được INSERT, mà không ai đọc topic đó. Kafka từ chối mốc thì kho cũng ngừng được ghi. Giờ mốc, topic `signals` và hợp đồng protobuf của hai thứ này bị bỏ. Phần đáng giữ trong bài thử cũ là tắt êm: đang INSERT mà nhận tín hiệu tắt thì ghi xong, commit, rồi mới thoát.

```sh
make lab-up
go test -race -count=1 -v -tags integration -run '^TestSink_GracefulStop$' ./internal/sink/
# --- PASS: TestSink_GracefulStop (5.51s)
```

## Đi theo một đầu vào

Đầu vào: partition 0 có 40 sự kiện, offset 0 tới 39. `event-sink` đã khai báo dải `[0..39]` và INSERT đang chạy. Đúng lúc đó có `SIGTERM`.

Tín hiệu biến thành `ctx` bị huỷ ngay ở `main`:

```go
ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
err := app.Run(ctx, os.Args[1:], os.Environ(), os.Stdout)   // SIGTERM → ctx.Done() đóng
```

Trong `app.go`, hàm `run` đang đứng chờ ở một `select`. Nó chạy nhánh `ctx.Done()`, rồi tắt theo thứ tự:

```go
stopCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)  // hạn 30 s cho cả việc tắt
defer stop()
p.checker.ShuttingDown()                 // /readyz trả 503: đừng gửi việc mới tới đây
// … ingest và api còn nhận thêm vài giây ở đây; event-sink không có cổng nào nên đi tiếp ngay (bài 12, giai đoạn 3C)
cancel()                                 // huỷ runCtx: mọi target nhận tín hiệu
for e.waiting > 0 || len(e.done) < len(p.services) {
	select {
	case r := <-e.results:               // chờ từng target Run trả về
		// …
	case <-stopCtx.Done():               // quá 30 s: thôi chờ. Ca của ta không chạy nhánh này
		// …
	}
}
p.closeReturned(stopCtx, e.done)         // chỉ đóng target đã trả về
```

Lúc này `Run` của `event-sink` chưa trả về: nó đang đứng trong `flush`, ở dòng `results := s.write(ctx, lots)`, và `write` đứng ở `g.Wait()`. `runCtx` đã huỷ, nhưng câu INSERT không biết, nhờ `detach` trong `writer.go`:

```go
func detach(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	out, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)  // con KHÔNG bị huỷ theo cha, hạn 30 s
	stop := context.AfterFunc(ctx, func() {   // khi cha bị huỷ (SIGTERM):
		time.AfterFunc(drainTimeout, cancel)  //   18 s nữa mới cắt
	})
	return out, func() {                      // người gọi dùng xong:
		stop()                                //   gỡ AfterFunc
		cancel()
	}
}
```

INSERT xong trong hạn, `Write` trả `nil`. Quay lại `flush`:

```go
done = append(done, s.position(b, b.Range.Last+1, ""))  // offset 40, metadata rỗng
// …
if err := s.commit(ctx, done); err != nil && failed == nil {
```

`commit` cũng tự tách khỏi `ctx` đã huỷ, nếu không thì lệnh gửi Kafka chết ngay từ đầu:

```go
cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)  // 5 s
err := commit(cctx, positions)                                                  // offset commit: 0 → 40
```

Vòng kế của `consume`, `poll` trả về ngay vì `ctx` đã huỷ, và `if ctx.Err() != nil { return nil }` đưa `Run` ra. Goroutine gọi nó gửi kết quả vào `e.results`, `run` nhận được, rồi mới gọi `Close` để rời consumer group và đóng kết nối.

Cộng lại: 18 s cho INSERT và 5 s cho commit là 23 s, còn dưới hạn tắt 30 s.

## Khái niệm Go mới

### `context`: huỷ là lời nhắn, không phải lệnh giết

`context.Context` là một giá trị truyền làm tham số đầu tiên. `ctx.Done()` là một channel đóng lại khi bị huỷ, `ctx.Err()` cho biết đã huỷ chưa. Context con tạo từ cha: huỷ cha thì mọi con bị huỷ theo.

Giống `AbortController` và `AbortSignal` của TypeScript. Khác ở chỗ Go truyền nó tường minh qua mọi hàm và cả thư viện chuẩn hiểu nó, còn bên JS mỗi API phải tự nhận `signal`.

Bẫy chính, giống JS: huỷ **không** dừng goroutine nào cả. Chỉ mã nào tự `select` trên `ctx.Done()` hay tự hỏi `ctx.Err()` mới dừng. Hàm `retry` trong `writer.go` là ví dụ: nó hỏi `ctx.Err()` trước mỗi lần thử, nên đang tắt thì không bắt đầu việc mới.

Ba hàm ticket này dùng:

| Hàm | Làm gì |
|---|---|
| `context.WithoutCancel(ctx)` | Context con giữ giá trị của cha nhưng không bị huỷ theo |
| `context.WithTimeout(ctx, d)` | Con tự huỷ sau `d`. Luôn `defer cancel()` để trả tài nguyên sớm |
| `context.AfterFunc(ctx, f)` | Chạy `f` trong goroutine riêng khi `ctx` bị huỷ; trả `stop` để gỡ |

`WithoutCancel` không đi một mình: context chỉ tách khỏi cha mà không có hạn mới thì một ClickHouse treo sẽ giữ tiến trình mãi, tới khi nền tảng `SIGKILL`.

### Đợi goroutine: `sync.WaitGroup` và `errgroup`

Mở goroutine bằng `go` thì không có `Promise` nào trả về. Muốn đợi thì phải tự đếm, hoặc nhận kết quả qua channel như `e.results` ở `app.go`.

`sync.WaitGroup` là bộ đếm. `Run` của gateway syslog dùng nó, mỗi kết nối một goroutine:

```go
var wg sync.WaitGroup
wg.Go(func() { g.watchKafka(ctx, p) })       // đếm +1, chạy, xong thì -1
// …
for {
	conn, err := tl.Accept()
	// …
	wg.Go(func() { g.serve(ctx, conn) })
}
// …
wg.Wait()                                    // chặn tới khi bộ đếm về 0
```

Gần với `await Promise.all([...])`, nhưng `WaitGroup` không mang kết quả hay lỗi.

`errgroup.Group` là `WaitGroup` có thêm trả lỗi và giới hạn số việc chạy cùng lúc. `write` của sink dùng nó để chạy tối đa 4 INSERT:

```go
results := make([]error, len(lots))
var g errgroup.Group
g.SetLimit(parallelInserts)                  // 4; g.Go thứ 5 chặn tới khi có chỗ
for i, b := range lots {
	g.Go(func() error {
		err := s.writer.Write(ctx, b)
		if results[i] = err; err != nil && !errors.Is(err, writer.ErrStopped) {
			cancel()                         // lỗi lập trình: bảo các lô khác dừng
		}
		return nil                           // lỗi nằm trong results, theo từng lô
	})
}
_ = g.Wait()
```

Mỗi goroutine ghi vào một ô riêng của `results`, nên không cần khoá. Đọc `results` chỉ an toàn sau `g.Wait()`.

## Vì sao không làm cách khác

**Truyền thẳng `ctx` vào INSERT.** Gọn hơn, nhưng `SIGTERM` cắt câu INSERT giữa chừng và ta không biết kho đã nhận chưa. Offset đứng yên, lần chạy sau ghi lại cùng token nên không mất, không trùng; cái mất là mỗi lần triển khai bản mới lại làm lại việc vừa làm.

**Truyền `context.Background()`, không đặt hạn.** Không bao giờ cắt ngang, nhưng kho treo thì tiến trình không thoát được. `detach` là đường giữa: cho 18 s, hết hạn thì bỏ và để offset đứng yên.

Còn mốc và cổng chờ thì bỏ hẳn chứ không sửa: việc nó định bảo vệ, là luật không đọc trước một INSERT đang dở, sẽ do khoảng lùi thời gian của ADR-0027 lo ở giai đoạn làm luật.

## Thử phá

Cả ba đã chạy thử. Sửa xong nhớ trả lại bằng tay hoặc `git diff` để soát.

1. Trong `detach` (`writer.go`), đổi `context.WithoutCancel(ctx)` thành `ctx`. `TestSink_GracefulStop` đỏ: offset commit đứng ở 0, kho có 0 dòng. Hai bài trong gói `writer` cũng đỏ, một bài báo `Write trả về sau 5s, muốn 5 s + 18 s`.
2. Trong `commit` (`service.go`), đổi `context.WithoutCancel(ctx)` thành `ctx`. `TestSink_GracefulStop` đỏ: `Run = commit positions: context canceled, muốn nil`. Lần này 40 dòng **đã** vào kho mà offset vẫn ở 0.
3. Xoá dòng `uint64 event_count = 13;` trong `api/proto/siem/alert/v1/alert.proto` rồi `make proto`. `buf breaking` đỏ vì trường mất mà không giữ chỗ. Thêm `reserved 13;` và `reserved "event_count";` thì `buf breaking` hết đỏ.

## Tự kiểm

1. `runCtx` đã bị huỷ, sao câu INSERT vẫn chạy tiếp?
2. Ở phép phá số 2, dữ liệu có mất không? Có bị nhân đôi không?
3. Vì sao `run` chỉ đóng những target đã trả về?
4. Đổi `drainTimeout` thành 28 s thì có gì sai?

<details><summary>Đáp án</summary>

1. Context của INSERT được tạo bằng `context.WithoutCancel`, nên không bị huỷ theo cha. Nó chỉ bị cắt khi hết `insertTimeout`, hoặc 18 s sau khi cha bị huỷ.
2. Không mất: offset chưa tiến nên lần sau đọc lại. Không nhân đôi: offset vẫn mang khai báo dải `[0..39]`, lần sau ghi đúng dải đó với cùng token và ClickHouse bỏ bản trùng.
3. Đóng kết nối dưới chân một goroutine đang chạy có thể làm nó commit dở dang hoặc lỗi theo kiểu không đoán được. Target treo thì để nguyên; tiến trình thoát ngay sau đó.
4. 28 s cộng 5 s commit vượt hạn tắt 30 s. INSERT chậm có thể ghi xong mà không kịp commit, và lần sau phải ghi lại.

</details>
