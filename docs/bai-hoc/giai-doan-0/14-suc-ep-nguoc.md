# Bài 14. Sức ép ngược: `sync.Mutex`, `sync.Cond` và giữ chỗ theo byte

> **Đã đổi ở ticket 57 (giai đoạn 3A):** vòng đọc của `serve` nay là `readStream` (`conn.go`), dùng chung cho cửa TLS và cửa syslog TCP thường. Đoạn gọi `PublishWait` dưới đây nằm trong đó, với `s.conn` và `s.log` thay cho `ec` và `log` ([bài 57](../giai-doan-3a/57-netip-dai-hep-nhat.md)).

## 1. Ticket này làm gì

Cửa nhận giữ hàng đợi riêng cho từng nguồn (8 MiB) và một trần chung (64 MiB), nên một nguồn ồn chỉ làm nghẽn chính nó. `ingest.raw` không còn khoá, nên một kết nối lớn trải ra mọi partition thay vì dồn vào một. Tệp nguồn bỏ tầng tenant, và mỗi nguồn tự khai số ngày giữ.

Xem một kết nối trải ra ra sao (cần lab Kafka đang chạy):

```bash
go test -tags integration -run TestIngest_OneConnectionSpreads -v ./internal/ingest/
```

```text
gateway_integration_test.go:366: 4000 bản ghi, 1024 byte mỗi dòng log, theo partition: map[0:270 1:540 2:324 3:378 4:216 5:274 6:324 7:324 8:486 9:324 10:162 11:378]
```

## 2. Đi theo một đầu vào

Đầu vào: bản ghi thứ 42 (`index = 41`) trên một kết nối của `web-01`, một dòng sshd dài 96 byte, lúc Kafka đang chậm và hàng đợi của `web-01` gần đầy.

Trong `serve` (`internal/ingest/conn.go`):

```go
rec, err := envelope.Build(ec, index, f, time.Now()) // ec.SourceID = "web-01", lấy từ chứng chỉ, không từ dòng log
// rec.EventId = 39bb78886ffd856d72f4e06dc963f75f    // băm (mã bản cài, "web-01", mã kết nối, 41)
// …
if err := g.pub.PublishWait(ctx, rec, onPublished(ctx, log, index)); err != nil { // chặn ở đây khi đầy
	return
}
```

`publish` (`internal/ingest/publish/publish.go`) mã hoá bản ghi rồi gọi `reserve`:

```go
value, err := proto.Marshal(rec)     // len(value) = 265 byte
source := rec.GetSourceId()          // "web-01"
size := int64(len(value)) + LineOverhead // 265 + 512 = 777; vì sao cộng 512: xem bài 07 giai đoạn 1
if err := p.reserve(ctx, source, size, block); err != nil { // block = true
	return err
}
```

`reserve` là trái tim của ticket. Lúc này `web-01` đang giữ 10.796 bản ghi như vậy, tức `q.used = 8.388.492` byte:

```go
p.mu.Lock()
defer p.mu.Unlock()
q := p.queue(source)                 // q.used = 8388492
for waited := false; ; {
	var full *sync.Cond
	switch {
	case q.used > 0 && q.used+size > p.limits.PerSource: // 8389269 > 8388608 → vào nhánh này
		full = q.free
	case p.used > 0 && p.used+size > p.limits.Total:     // không xét tới
		full = p.totalFree
	default:                                             // không vào
		p.take(source, q, size)
		p.sending(1)
		return nil
	}
	if !waited {                                         // lần đầu gặp đầy
		waited = true
		p.m.throttled.WithLabelValues(source).Inc()      // siem_ingest_throttled_total{source="web-01"} += 1
		// … đăng ký context.AfterFunc để ctx huỷ thì đánh thức
	}
	if err := ctx.Err(); err != nil {                    // chưa ai tắt → không vào
		return err
	}
	full.Wait()                                          // nhả p.mu và ngủ
}
```

Goroutine của kết nối nằm ngủ ở `full.Wait()`. Vì nó không gọi `r.Next()` nữa, socket không được đọc, bộ đệm TCP đầy dần, và máy gửi bị chặn ở lệnh ghi của nó. Đó là toàn bộ "sức ép ngược": không có thông điệp nào gửi về nguồn.

Một lúc sau Kafka xác nhận một bản ghi của `web-01`. Callback trong `publish` chạy `release`:

```go
p.mu.Lock()
defer p.mu.Unlock()
p.answered()                 // bớt một bản đang chờ Kafka
p.giveSource(source, size)   // q.used: 8388492 → 8387715, rồi q.free.Broadcast(): đánh thức người chờ trần của web-01
p.giveTotal(size)            // p.used -= 777, rồi p.totalFree.Broadcast(): đánh thức người chờ trần chung
```

`Wait` trả về sau khi đã lấy lại khoá. Vòng `for` xét lại: `8387715 + 777 = 8388492 ≤ 8388608`, vào `default`, `take`, rồi gửi:

```go
kr := &kgo.Record{Topic: p.topic, Value: value} // không có Key: franz-go tự rải partition
```

Còn nguồn `db-01` trong lúc `web-01` ngủ thì sao? `q.used` của nó là 0, `p.used` còn xa 64 MiB, nên nó vào thẳng `default`. Đó là INV-10.

## 3. Khái niệm Go mới

### `sync.Mutex`: khoá bảo vệ dữ liệu

TypeScript chạy một luồng, nên đọc rồi ghi một biến giữa hai `await` là an toàn. Go thì mỗi kết nối là một goroutine, và chúng chạy thật sự song song trên nhiều lõi. Hai goroutine cùng thấy còn 300 byte trống rồi cùng lấy 265 byte là vượt trần. `p.mu` biến "xét còn chỗ rồi lấy chỗ" thành một bước không ai chen vào được.

Quy ước của repo: ghi ngay trên trường `mu` rằng nó bảo vệ gì (`// mu bảo vệ các trường dưới`), và hàm riêng nào đòi người gọi đã giữ khoá thì nói trong comment (`queue`, `take`).

Bẫy: `sync.Mutex` không vào lại được. Hàm đang giữ `mu` mà gọi một hàm khác cũng `Lock` thì đứng mãi.

### `sync.Cond`: ngủ chờ một điều kiện

Giống một `Promise` được resolve nhiều lần, nhưng gắn với một khoá. Ba thao tác:

- `Wait()`: nhả khoá, ngủ, thức dậy thì lấy lại khoá rồi mới trả về.
- `Broadcast()`: đánh thức mọi người đang ngủ.
- `Signal()`: đánh thức một người. Ở đây không dùng, vì người được đánh thức có thể cần nhiều byte hơn chỗ vừa trống, ngủ lại, và người cần ít hơn không bao giờ được gọi.

Luật phải nhớ: `Wait` luôn nằm trong vòng `for` xét lại điều kiện. Thức dậy không có nghĩa là có chỗ, vì goroutine khác có thể đã lấy trước.

Một `Publisher` có nhiều `Cond` cùng chung một khoá: một cho mỗi nguồn (`q.free`) và một cho trần chung (`totalFree`). Nhờ vậy trả byte của `web-01` không đánh thức người đang chờ trần của `db-01`.

### `context.AfterFunc`: cho `Cond` biết huỷ

`sync.Cond` không biết `ctx`. Trong TypeScript bạn gắn `signal.addEventListener('abort', …)`; Go có `context.AfterFunc` làm đúng việc đó: chạy một hàm trong goroutine riêng khi `ctx` bị huỷ.

```go
stop := context.AfterFunc(ctx, func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	q.free.Broadcast()
	p.totalFree.Broadcast()
})
defer stop()
```

Hàm này lấy khoá trước khi `Broadcast`. Không lấy thì có khe hở: vòng lặp vừa kiểm `ctx.Err()` thấy `nil`, tín hiệu phát ra, rồi vòng lặp mới `Wait`, và ngủ mãi.

### Hai trần, hai chỗ đếm

Ở cửa syslog, `p.used` là tổng của mọi `q.used` (cửa HTTP trả hai phần ở hai lúc, xem [bài 07 giai đoạn 1](../giai-doan-1/07-dem-xac-nhan-bang-kenh.md)). Mỗi dòng đếm byte của bản ghi đã mã hoá cộng 512, tức nhiều hơn thứ `franz-go` đếm trong bộ đệm của nó, nên đặt bộ đệm đó bằng trần chung (và không dưới 16 MiB) là nó không bao giờ tự chặn. Mặc định `franz-go` còn giới hạn 50.000 bản ghi: với bản ghi 265 byte thì đó mới là 13 MB, nên `kafkax.BufferLimit` nâng cả số bản ghi.

## 4. Vì sao không làm cách khác

**Channel có bộ đệm làm hàng đợi** (`make(chan []byte, 1000)`). Gọn, và `select` được với `ctx.Done()`. Nhưng nó đếm **số bản ghi**, trong khi bản ghi dài từ 100 byte tới 64 KiB. Trần 1.000 bản ghi là từ 100 KB tới 64 MB cho mỗi nguồn: không biết được bộ nhớ tối đa.

**Đóng một channel rồi tạo lại để báo có chỗ**, như bản cũ của gói này. Chạy được và `select` được, nhưng phải tự đếm người đang chờ, và với hai trần thì phải chờ hai channel rồi xét lại. `sync.Cond` làm đúng việc đó, ngắn hơn.

**Giữ khoá theo nguồn trên `ingest.raw`.** Thứ tự theo nguồn được giữ, nhưng một nguồn lớn chỉ đi vào một partition, và chỉ một `normalizer` xử lý nó. Thêm máy không giúp được gì. Thứ tự không cần cho thiết kế: thời điểm của sự kiện nằm trong bản ghi.

Cái mất của cách đã chọn: mỗi lần trả byte đánh thức mọi người đang chờ trần chung. Và đủ nhiều nguồn cùng ồn (tám nguồn ở mặc định) thì trần chung đầy, nguồn yên cũng phải chờ. Hạn mức sự kiện mỗi giây theo nguồn sẽ lo phần đó ở giai đoạn sau.

## 5. Thử phá

Ba thử nghiệm dưới đã chạy; làm xong nhớ trả mã về (`git checkout internal/ingest/publish/publish.go`).

1. **Đặt lại khoá theo nguồn.** Trong `publish`, thêm `Key: []byte(source)` vào `kgo.Record`, rồi chạy `TestIngest_OneConnectionSpreads`:

   ```text
   4000 bản ghi, 1024 byte mỗi dòng log, theo partition: map[3:4000]
   một kết nối chỉ tới 1/12 partition, muốn ít nhất 10
   ```

2. **Bỏ trần riêng của nguồn.** Trong `reserve`, đổi điều kiện của nhánh đầu thành `case false:`, rồi chạy `TestIngest_NoisySourceDoesNotBlockOthers_INV10`. Một nguồn ồn chiếm hết trần chung, nguồn yên không vào được:

   ```text
   quá 30 s mà chưa thấy: cả 10 bản ghi của nguồn yên vào hàng đợi
   hàng đợi của noisy-1 = 128167 byte, muốn ≤ 65536
   ```

3. **Bỏ hai lệnh `Broadcast` trong `AfterFunc`.** Chạy `go test -run TestPublishWait_ContextCancelled ./internal/ingest/publish/`. `synctest` thấy mọi goroutine đều ngủ và dừng ngay:

   ```text
   panic: deadlock: all goroutines in bubble are blocked
   ```

## 6. Tự kiểm

1. Vì sao `full.Wait()` phải nằm trong vòng `for` chứ không chỉ trong `if`?
2. `web-01` đang đầy trần riêng. `release` của `db-01` có đánh thức goroutine của `web-01` không?
3. Một bản ghi lớn hơn cả trần riêng thì sao?
4. Hàm trong `AfterFunc` vì sao phải `Lock` trước khi `Broadcast`?
5. Vì sao đếm byte chứ không đếm số bản ghi?

<details><summary>Đáp án</summary>

1. Thức dậy chỉ có nghĩa là "có gì đó đổi". Giữa lúc `Broadcast` và lúc lấy lại được khoá, goroutine khác có thể đã lấy chỗ.
2. Không. Goroutine của `web-01` đang chờ trên `q.free` của `web-01`; `release` của `db-01` chỉ `Broadcast` `q.free` của `db-01` và `totalFree`.
3. Nó vẫn vào khi hàng đợi của nguồn đang rỗng (`q.used > 0` là một phần của điều kiện). Nếu không, nó không bao giờ vào được và kết nối treo mãi.
4. Để tín hiệu không lọt vào khe giữa `ctx.Err()` và `Wait`. `Wait` chỉ nhả khoá khi đã ghi tên mình vào danh sách chờ, nên ai lấy được khoá sau đó mà `Broadcast` thì tới được nó.
5. Bộ nhớ tính bằng byte. Bản ghi dài ngắn chênh nhau hàng trăm lần, nên trần theo số bản ghi không nói gì về bộ nhớ.

</details>
