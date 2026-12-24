# Bài 07. Đếm xác nhận bằng channel, `defer` trả chỗ, bộ nhớ sống lâu hơn hàm

## 1. Ticket này làm gì

Phần dưới của cửa HTTP, chưa có HTTP: xin chỗ **trước** khi đọc thân, gửi cả lô một lần, và biết lúc nào bản ghi cuối đã bền. Đó là thứ để cửa HTTP ở ticket 08 trả được 200 mà không nói dối.

- `kafkax.Producer.TryProduce`: gửi một bản ghi, bộ đệm đầy thì nhận lỗi `ErrBufferFull` chứ không đứng chờ.
- `publish.Publisher.Admit` → `Batch.Grow` → `Batch.Send` → `Batch.Close`.
- Cửa syslog cũng tính thêm 512 byte mỗi dòng.

Lệnh kiểm:

```console
$ go test -race -tags integration ./internal/ingest/publish/... ./internal/platform/kafkax/...
ok  	github.com/duongbui234/siem-go/internal/ingest/publish	1.020s
ok  	github.com/duongbui234/siem-go/internal/platform/kafkax	10.438s
```

## 2. Đi theo một đầu vào

Đầu vào: nguồn `bastion` gửi một lô 12 dòng, 1.638 byte. Kafka chậm, client bỏ đi trước khi có câu trả lời. Các số dưới lấy từ một lần chạy thật với Kafka giả.

```go
b, err := p.Admit("bastion", 1638)      // phần của nguồn: 1638; phần của tiến trình: 1638
defer b.Close()                         // chưa chạy, chạy khi handler thoát
// … đọc thân, tách được 12 dòng …
err = b.Grow(12 * publish.LineOverhead) // 12 × 512 = 6144 → cả hai phần: 7782
result := b.Send(recs)                  // 12 bản ghi đã giao, kênh result chưa có gì
// client bỏ đi → handler return → b.Close()
//                                         phần của nguồn: 0; phần của tiến trình: vẫn 7782
// Kafka trả lời 11 bản                    phần của tiến trình: vẫn 7782, result chưa có gì
// Kafka trả lời bản thứ 12                phần của tiến trình: 0, result nhận nil
```

Bên trong, `Admit` và `Grow` cùng gọi `grow` (`internal/ingest/publish/batch.go`). Lúc `Grow`:

```go
q := p.queue(b.source)                                     // q.used = 1638, toàn là của chính lô này
switch {
case q.used > b.held && q.used+n > p.limits.PerSource:     // 1638 > 1638 sai → không vào
	err = ErrSourceBusy
case p.used > b.held && p.used+n > p.limits.Total:         // 1638 > 1638 sai → không vào
	err = ErrProcessFull
default:                                                   // vào đây
	p.take(b.source, q, n)                             // q.used = p.used = 7782
	b.held += n                                        // 7782
	return nil
}
```

`q.used > b.held` nghĩa là "có ai **khác** đang giữ chỗ". Lô duy nhất được lớn quá trần: lô 4 MiB với 10.000 dòng cần 8,9 MiB, hơn trần 8 MiB của một nguồn, và nếu cấm thì nó bị 429 mãi mãi.

`Send` mã hoá cả 12 bản trước, rồi mới giao:

```go
b.pending = len(recs)                  // 12
p.sending(len(recs))                   // p.inflight = 12; Stalled bắt đầu tính giờ từ đây
for i, rec := range recs {
	about := describe(rec)         // chỉ nguồn, kênh, giờ nhận, độ dài payload
	p.send.TryProduce(&kgo.Record{Topic: p.topic, Value: values[i]}, func(_ *kgo.Record, err error) {
		p.observe(about, start, err) // đếm "đã nhận" nếu err == nil
		b.answer(err)                // pending--
	})
}
```

Và `answer`, chạy 12 lần trên goroutine của producer:

```go
p.mu.Lock()
defer p.mu.Unlock()
p.answered()                    // inflight--
if err != nil && b.err == nil { // không vào: Kafka xác nhận
	b.err = err
}
b.pending--                     // 11, 10, … , 0
if b.pending > 0 {              // 11 lần đầu thoát ở đây
	return
}
b.result <- b.err               // lần thứ 12: gửi nil
if b.closed {                   // true: handler đã đi
	p.giveTotal(b.held)     // p.used: 7782 → 0
}
```

Nếu handler chưa đi thì `if b.closed` không vào, và `Close` sau đó thấy `pending == 0` nên tự trả cả hai phần. Ai đến sau thì người đó trả, và chỉ một người trả.

## 3. Khái niệm Go mới

### Channel đệm một chỗ: một `Promise` chỉ resolve một lần

```go
result: make(chan error, 1) // đệm một chỗ
b.result <- b.err           // gửi: không bao giờ đứng, vì chỉ có một lần gửi
err := <-result             // nhận: đứng tới khi có giá trị
```

Trong TypeScript, `resolve(value)` không bao giờ chặn người gọi, dù không ai `await`. Channel không đệm thì khác: gửi đứng tới khi có người nhận. Ở đây người nhận (handler) có thể đã bỏ đi, mà người gửi là goroutine của producer, đứng lại là mọi xác nhận của mọi nguồn đứng theo. Đệm một chỗ giải quyết đúng việc đó.

`Send` trả `<-chan error`, không phải `chan error`: người gọi chỉ **đọc** được, trình biên dịch chặn việc gửi hay đóng nhầm.

Vì sao không trả thẳng `error` và đứng chờ bên trong `Send`? Vì handler cần chờ ba thứ cùng lúc (kết quả, hạn 10 giây, client bỏ đi), và `select` chỉ chờ được channel.

### `defer` trả chỗ

`defer b.Close()` chạy khi hàm thoát, bằng bất kỳ đường nào: `return` sớm vì dòng hỏng, hết 10 giây, hay `panic`. Giống `try { … } finally { b.close() }`, nhưng viết ngay cạnh chỗ xin nên khó quên. `Close` gọi hai lần được, nên đường nào muốn trả sớm cứ gọi.

### Bộ nhớ sống lâu hơn hàm

Handler thoát không có nghĩa là bộ nhớ của lô đã hết: producer còn giữ 12 bản đã mã hoá cho tới khi Kafka trả lời. Vì vậy có hai phần đếm:

- Phần của **nguồn** trả khi `Close`. Kafka đứng không phải lỗi của nguồn, nên nó không được thành 429.
- Phần của **tiến trình** trả khi Kafka đã trả lời **và** đã `Close`. Trả sớm hơn thì Kafka đứng một phút là bộ nhớ lớn không giới hạn.

Callback là closure, như trong JavaScript: nó giữ sống mọi biến nó nhắc tới. Vì vậy nó chỉ nhắc `about` (vài chục byte), không nhắc `rec`. Nhắc `rec` thì payload gốc nằm cạnh bản đã mã hoá tới lúc Kafka trả lời, tốn gần gấp đôi.

`for i, rec := range recs` tạo biến mới ở mỗi vòng (Go 1.22 trở đi), nên mỗi callback giữ `about` của riêng nó, giống `for (const rec of recs)`.

### Khoá và callback

`Send` **nhả** `p.mu` trước khi gọi `TryProduce`. Producer từ chối một bản thì gọi callback, callback gọi `answer`, `answer` lấy `p.mu`. `sync.Mutex` của Go không vào lại được, và TypeScript không có chuyện này vì chỉ có một luồng.

## 4. Vì sao không làm cách khác

**Một channel cho mỗi bản ghi.** 10.000 dòng là 10.000 channel và một vòng chờ. Một bộ đếm dưới cái khoá đã có sẵn làm đủ việc.

**`sync.WaitGroup`.** Nó đếm ngược được, nhưng không mang lỗi và không đặt được vào `select`. Muốn chờ có hạn phải thêm một goroutine chỉ để gọi `Wait`.

**`ProduceSync`.** Gọn nhất, nhưng bản đã gửi mà broker chưa trả lời thì không huỷ được: Kafka treo là handler treo theo, quá cả hạn của nó.

**Một phần đếm, trả khi Kafka trả lời.** Đơn giản hơn, nhưng Kafka chậm sẽ làm mọi nguồn nhận 429, như thể chính họ gửi quá nhiều.

Cái mất của cách đã chọn: trong lúc dựng bản ghi, thân và bản mã hoá cùng nằm trong bộ nhớ, nên đỉnh thật có thể gần gấp đôi con số đang đếm trong chốc lát. Ticket 14 đo.

## 5. Thử phá

Đã chạy cả năm, mỗi lần trên một bản sao của mã (`go test -overlay`):

| Đổi | Test đỏ |
|---|---|
| Trong `grow`, bỏ `> b.held` thành `case q.used+n > …` | `TestBatch_IdleSourceTakesOneBigBatch` |
| Trong `Close`, trả phần tiến trình ngay (`if true`) | `TestBatch_ProcessQuotaHeldUntilKafkaAnswers_INV10/handler_thoát_trước_khi_Kafka_trả_lời` |
| `Stalled` đọc `p.used` thay cho `p.inflight` | `TestStalled_AdmittedButNotSent` |
| Đường syslog bỏ `+ LineOverhead` | `TestPublish_CountsLineOverhead_INV10` |
| `TryProduce` gọi `cl.Produce` | `TestProducer_TryProduceNeverBlocks`, sau 3 giây |

Phép thứ sáu đáng kể riêng. Trong `answer`, đổi `if b.pending > 0` thành `if b.pending < 0` để gửi kết quả ở **mọi** lần trả lời. Test không đỏ ngay mà **treo**: lần gửi thứ hai đứng ở channel đã đầy trong khi đang giữ `p.mu`, nên cả `Publisher` chết theo. `go test` chỉ cắt sau 10 phút, trừ khi đặt `-timeout`.

## 6. Tự kiểm

<details>
<summary>1. Vì sao <code>result</code> phải đệm một chỗ?</summary>

Người gửi là goroutine của producer, người nhận có thể đã bỏ đi. Không đệm thì lần gửi đó đứng mãi, trong khi đang giữ `p.mu`.
</details>

<details>
<summary>2. Kafka đứng một phút, <code>bastion</code> gửi tiếp, lần lượt từng lô. Nó nhận 429 hay 503?</summary>

Nhận 503: handler trước đã `Close`, nên phần của nguồn trống. Phần của tiến trình thì vẫn đầy dần, và `ErrProcessFull` là 503.
</details>

<details>
<summary>3. Một bản trong 12 bị Kafka từ chối vì quá to. Kênh nhận gì, và 11 bản kia ra sao?</summary>

Kênh nhận lỗi đó, nhưng chỉ sau khi cả 12 bản có kết quả. 11 bản kia đã bền và được đếm. Nguồn gửi lại cả lô với cùng mã lô, 11 bản đó có cùng `event_id` nên kho gộp lại.
</details>

<details>
<summary>4. Vì sao <code>Stalled</code> không đọc <code>p.used</code> nữa?</summary>

`p.used` giờ gồm cả chỗ đã xin cho một thân đang đọc. Client gửi thân chậm 30 giây sẽ làm `/readyz` nói Kafka `down` dù chưa bản ghi nào được giao.
</details>
