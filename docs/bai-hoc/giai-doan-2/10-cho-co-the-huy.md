# Bài 10. Chờ mà vẫn huỷ được

## 1. Ticket này làm gì

ClickHouse chết mà log vẫn tới thì hàng đợi trong Kafka đầy dần. Trước đây đầy quá trần là Kafka xoá phần cũ nhất, kể cả phần chưa vào kho. Giờ hai bên ghi tự dừng trước lúc đó: `normalizer` thôi đọc, rồi `ingest` trả 503 kèm `Retry-After: 30` và thôi đọc socket syslog. Kho sống lại thì cả hai tự chạy tiếp.

`/readyz` vẫn 200 và nói vì sao. Thân thật, lấy từ bài thử có ClickHouse bị cắt (bỏ tiền tố topic của bài):

```text
{"status":"ready","profile":"lab","dependencies":{"clickhouse":"down","kafka":"up","postgres":"up"},
 "paused":{"ingest":"kafka queue ingest.raw is 90% full","normalizer":"kafka queue events.norm is 91% full"}}
```

## 2. Đi theo một đầu vào

Đầu vào: một lô 512 KB tới cửa HTTP. `ingest.raw` có một partition 8.000.000 byte và chưa ai đọc gì. Đây là cảnh của `TestQueue_ResumeBelow80`.

```go
hold, err := d.pub.Admit(source, reserve)  // giữ chỗ trước: pub.Held() tăng thêm đúng độ dài của thân
if ok, why := d.queue.Open(); !ok { … }    // Open tính cả chỗ vừa giữ
```

Bên trong `Open`, `standing` cộng ba phần:

```go
buffered = f.pending() / int64(len(f.parts))              // pending là pub.Held: mọi byte đã hứa nhận
ratio := float64(queued+p.written-p.base+buffered) / float64(f.limit)
```

- Các lô đầu: `ratio` dưới 0,9 → `ok = true` → đọc thân, gửi Kafka, 200.
- Tới lúc `ratio` chạm 0,9: `ok = false`, `why = "kafka queue … is 90% full"`.

```go
rep = rep.unavailable(errors.New(why))     // 503, lý do chỉ đi vào log
rep.detail, rep.retry = "Hàng đợi sắp đầy …", retryWhenFull // 30 giây
return rep                                 // defer hold.Close() trả chỗ; thân chưa bị đọc byte nào
```

Cùng lúc, vòng đọc syslog đứng ở `g.fill.Wait(ctx)`. Dòng gửi tới nằm trong bộ đệm TCP. Khi nhóm đọc đuổi kịp, lần đo kế làm `Wait` trả về, và dòng đó được đọc tiếp trên đúng kết nối cũ.

## 3. Khái niệm Go mới

**Chờ một điều kiện mà vẫn nghe `ctx.Done()`.** `Wait` phải thức dậy vì một trong hai lý do: có số đo mới, hoặc tiến trình đang tắt. `select` làm được điều đó với kênh:

```go
for {
	f.mu.Lock()
	f.judge()
	open, changed := f.why == "", f.changed // lấy kênh hiện tại TRONG khoá
	f.mu.Unlock()
	if open {
		return nil
	}
	select {
	case <-changed:     // có số đo mới: quay lại xét từ đầu
	case <-ctx.Done():  // đang tắt
		return ctx.Err()
	}
}
```

Bên báo đóng kênh cũ rồi đặt kênh mới, cũng trong khoá:

```go
close(f.changed)
f.changed = make(chan struct{})
```

Đóng kênh đánh thức **mọi** người đang chờ cùng lúc, bao nhiêu kết nối cũng vậy. Gửi một giá trị thì chỉ một người nhận được.

**Vì sao không lỡ tín hiệu.** Người chờ đọc `f.changed` và xét điều kiện trong cùng một lần giữ khoá. Số đo mới tới ngay sau đó thì nó đóng đúng cái kênh mà người chờ đang cầm, nên `select` trả về ngay. Lấy kênh sau khi nhả khoá thì có khe: bỏ lỡ lần này và ngủ tới lần đo sau.

**`sync.Cond` làm cùng việc, nhưng không biết `ctx`.** `publish.reserve` của giai đoạn 0 dùng nó, và phải nhờ `context.AfterFunc` đánh thức khi tắt:

```go
stop := context.AfterFunc(ctx, func() {
	p.mu.Lock()
	defer p.mu.Unlock()
	q.free.Broadcast()
})
```

`Cond` hợp khi điều kiện đổi rất dày và phải đếm kỹ. Ở đây mỗi 10 giây mới có một số đo, nên kênh gọn hơn.

**Kênh `nil` trong `select`.** `watchQueue` chỉ muốn nghe "đã đo lần đầu" một lần:

```go
case <-measured:
	measured = nil // đọc từ kênh nil thì chặn mãi, nên nhánh này không chạy lần hai
	p.SetReady(true)
```

Không gán `nil` thì kênh đã đóng luôn sẵn, và vòng lặp quay liên tục.

So với TypeScript: gần nhất là `Promise.race([changed, aborted])` với `AbortSignal`. Khác ở chỗ goroutine đứng chờ thật, không cần `await` ở mọi hàm gọi nó.

## 4. Vì sao không làm cách khác

- **Hỏi `Open` hai lần, trước khi đọc và trước khi gửi.** Vẫn còn khe: hai mươi yêu cầu cùng qua lần hỏi thứ hai rồi cùng gửi. Tính luôn phần đã giữ chỗ thì yêu cầu nào cũng thấy các yêu cầu khác.
- **Trả 429.** Nghĩa là "bạn gửi nhanh quá". Ở đây người gửi không làm gì sai.
- **Làm `/readyz` đỏ khi đầy.** Mọi bản `ingest` cùng đầy, bộ cân bằng tải bỏ hết chúng, và người gửi nhận lỗi kết nối thay vì giờ gửi lại.
- **`normalizer` chờ sau khi đã đọc.** Nó sẽ giữ cả nhóm đọc đứng yên, xem ca phá thứ hai dưới đây.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ `waitForRoom` | `TestQueue_WaitingDoesNotBlockRebalance`: "events.norm đầy mà normalizer không dừng" |
| Chờ **sau** `Poll` thay vì trước | Cùng bài: "bản thứ hai chờ 20s mà không được chia partition nào" |
| Cửa syslog không `Wait` | `TestQueue_ResumeBelow80` đỏ: dòng gửi lúc hàng đợi đầy vẫn được đọc |
| HTTP hỏi sau khi đọc thân | `TestQueue_HTTPAnswersBeforeBody`: "thân đã bị đọc dù lô sẽ bị trả lại" |

## 6. Tự kiểm

1. Hai nghìn kết nối syslog cùng đứng ở `Wait`. Có số đo mới thì mấy goroutine thức?
   <details><summary>Đáp</summary>Cả hai nghìn. Đóng một kênh đánh thức mọi người đang đọc nó. Ai thấy còn đầy thì lấy kênh mới rồi ngủ tiếp.</details>
2. Vì sao một kết nối syslog vẫn nhận thêm một dòng sau khi hàng đợi đầy?
   <details><summary>Đáp</summary>Nó đã qua <code>Wait</code> lúc còn chỗ và đang nằm chờ ở lần đọc socket. Giữ dòng đó lại thì lúc tắt sẽ mất; cho qua thì nó bền, và phần dự trữ 10% chứa được.</details>
3. Lô đã được nhận, thân đang tới chậm, thì hàng đợi đầy lên vì nguồn khác. Lô này có bị trả 503 giữa chừng không?
   <details><summary>Đáp</summary>Không. Chỗ của nó đã được tính từ lúc nó được nhận, nên các yêu cầu sau dừng sớm hơn để chừa phần đó.</details>
4. Kafka chết ngay lúc bật máy. <code>/readyz</code> của <code>ingest</code> trả gì?
   <details><summary>Đáp</summary>503. Chưa đo được lần nào thì chưa biết hàng đợi đầy hay vơi, nên chưa nhận. Đo được một lần rồi Kafka mới chết thì vẫn 200: con số tăng theo phần tự ghi và tự dừng đúng lúc.</details>
