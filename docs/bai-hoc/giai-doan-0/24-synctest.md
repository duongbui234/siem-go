# Bài 24: Đồng hồ giả và `synctest.Wait`

Ticket [24](../../../.scratch/giai-doan-0/issues/24-kafka-nghen-dong-giai-doan.md). Mã: `internal/ingest/gateway_test.go`, `internal/e2e/e2e_test.go`, và `Gateway.watchKafka` trong `internal/ingest/gateway.go`.

## Ticket này làm gì

Ticket cuối của giai đoạn 0, chỉ thêm test. Nó chứng minh lời hứa: Kafka nghẽn 60 giây thì `/readyz` và `/healthz` vẫn 200, và không sự kiện nào mất. Cùng một ca được thử hai cách: một bài nghẽn thật 60 giây qua cả chương trình, một bài chạy bằng đồng hồ giả trong vài mili giây.

```sh
make lab-up
go test -race -count=1 -v -tags integration ./internal/e2e/ -run KafkaStalled
#     e2e_test.go:99: đã gửi 170, kho có 170 sự kiện khác nhau trong 170 dòng
# --- PASS: TestE2E_KafkaStalled_INV01 (72.04s)

go test -count=1 -v ./internal/ingest/ -run KafkaStalled60s
# --- PASS: TestReadyz_KafkaStalled60s (0.00s)
```

## Đi theo một đầu vào

Đầu vào: một bản ghi `"Failed password"` của nguồn `web-01`, gửi vào lúc Kafka giả không trả lời.

Kafka giả chỉ giữ lại lời gọi `done`, không gọi nó:

```go
type hungKafka struct{ done []func() }

func (k *hungKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	k.done = append(k.done, func() { done(rec, nil) }) // để dành; chưa ai biết bản ghi đã vào hay chưa
}
```

Phần thân test, với mốc thời gian của đồng hồ giả ở cạnh từng dòng:

```go
synctest.Test(t, func(t *testing.T) {
	// …dựng pub, g, checker
	p.SetReady(true)
	go func() { defer close(done); g.watchKafka(ctx, p) }() // t=0, ticker 1 giây

	pub.Publish(ctx, rec, nil)        // t=0: hàng đợi từ 0 byte lên >0, nên lastProgress = 0

	time.Sleep(29 * time.Second)      // ticker chạy 29 lần: now-lastProgress <= 30s, không báo gì
	expect("29 s", "")                // {"status":"ready"}

	time.Sleep(3 * time.Second)       // t=31: 31s > 30s → SetDependency("kafka", false)
	expect("32 s", "down")            // {"status":"ready","dependencies":{"kafka":"down"}}

	time.Sleep(28 * time.Second)
	expect("60 s", "down")            // vẫn 200 sau đúng 60 giây nghẽn

	kafka.answer()                    // gọi done: byte được trả, AckCounter tăng
	time.Sleep(2 * time.Second)       // nhịp sau: hết nghẽn và Acked() → SetDependency("kafka", true)
	expect("sau khi Kafka trả lời", "up")
})
```

Trong `watchKafka`, mỗi nhịp chọn một trong ba:

```go
s := g.pub.Stalled(now, stallAfter) // có byte đang chờ và quá 30 s không có kết quả nào
switch {
case s:                             // t=31..60: vào đây
	p.SetDependency(health.Kafka, false)
case g.pub.Acked():                 // chỉ sau answer()
	p.SetDependency(health.Kafka, true)
}                                   // t=1..30: không nhánh nào, thân không nhắc tới kafka
```

Không có nhánh nào gọi `p.SetReady(false)`. Đó là toàn bộ lời hứa về `/readyz` ở đây.

### Bài thật làm gì thêm

Đồng hồ giả không nói được dữ liệu có còn không, vì Kafka của nó là giả. `TestE2E_KafkaStalled_INV01` dùng Kafka thật, chèn một công tắc ở chỗ quay số (bài [04](04-chay-ca-chuong-trinh-trong-test.md)):

```go
kafka.Stall()                              // kết nối vẫn mở, byte đứng lại
for start, tick := time.Now(), 0; time.Since(start) < stall; tick++ {
	if tick%5 == 0 {
		run.send(t, sent, 10)          // log vẫn tới: 50 + 12 × 10 = 170
		sent += 10
	}
	// …/healthz và /readyz phải 200; ghi nhớ đã thấy "kafka":"down"
	time.Sleep(time.Second)
}
kafka.Restore()
run.waitEvents(t, sent)                    // uniqExact(event_id) == 170
```

Nó đếm `event_id` khác nhau, không đếm dòng: nghẽn 60 giây dài hơn phiên 45 giây của nhóm đọc, nên một lô có thể bị đọc lại thành dòng trùng. Lần chạy trên không có dòng trùng nào; bài vẫn phải đúng cả khi có.

## Khái niệm Go mới

`synctest.Test` và đồng hồ giả đã gặp ở bài [11](11-vong-thu-lai.md). Cái mới là `synctest.Wait` và điều kiện để đồng hồ chịu đi.

### `synctest.Wait`: chờ mọi goroutine khác đứng yên

Trong bong bóng, `time.Sleep(3 * time.Second)` thức dậy ở đúng mốc đó. Nếu cùng mốc đó ticker của `watchKafka` cũng kêu, hai goroutine cùng tỉnh và không ai hứa bên nào chạy trước. `synctest.Wait()` chặn tới khi mọi goroutine **khác** trong bong bóng đều đã ngủ lại, tức đã xử lý xong nhịp đó.

```go
expect := func(at, kafkaState string) {
	synctest.Wait()                   // watchKafka đã ghi xong trạng thái của nhịp này
	// …rồi mới hỏi /healthz và /readyz
}
```

Gần với Jest: `jest.useFakeTimers()` rồi `await jest.advanceTimersByTimeAsync(3000)`. Khác ở chỗ Go không có lời gọi "đẩy đồng hồ": `time.Sleep` tự đẩy, và `Wait` đóng vai "xả hết microtask", nhưng cho goroutine chạy song song thật.

### Đồng hồ chỉ đi khi mọi goroutine "kẹt bền"

Kẹt bền (durably blocked) là đang chờ thứ mà chỉ goroutine **trong bong bóng** đánh thức được: channel tạo trong bong bóng, `time.Sleep`, `sync.Cond.Wait`, `sync.WaitGroup.Wait`. Đọc socket, syscall và `mu.Lock()` **không** tính, vì bên ngoài có thể đánh thức.

Vì vậy bài này không mở socket nào:

- Kafka là `hungKafka`, hợp interface mà `publish.New` cần. Không phải khai `implements`, chỉ cần có method `Produce` đúng chữ ký.
- Cổng quản trị được hỏi bằng `httptest.NewRecorder` và `Handler().ServeHTTP`, gọi thẳng hàm xử lý, không nghe cổng nào.

Bẫy hay gặp: để một goroutine thật (client Kafka, server HTTP) lọt vào test, đồng hồ không bao giờ nhảy và test treo tới hết hạn.

## Vì sao không làm cách khác

**Chỉ có bài 60 giây thật.** Nó chạy 72 giây mỗi lần, và không kiểm được ngưỡng 30 giây cho chính xác: hỏi ở giây 29 hay 31 trên đồng hồ thật thì CI chậm một chút là đỏ ngẫu nhiên.

**Chỉ có bài đồng hồ giả.** Kafka giả không mất bản ghi, không chia lại partition, không hết phiên nhóm đọc. Lời hứa "không thiếu sự kiện nào" chỉ bài thật nói được.

**Dừng hẳn broker của lab.** Các bài khác đang dùng chung cụm đó.

## Thử phá

1. Trong `watchKafka`, hạ `/readyz` như mã cũ: thêm `p.SetReady(false)` vào nhánh `case s:`.

   ```text
   32 s: /readyz = 503 {"status":"not_ready","waiting":["ingest-gateway"],"dependencies":{"kafka":"down"}},
   muốn 200 {"status":"ready","dependencies":{"kafka":"down"}}
   ```

   Bài thật, chạy trên mã trước ticket 23, đỏ cùng lý do: `/readyz = 503 not ready: ingest-gateway sau 31.040870687s nghẽn`.

2. Trong `TestReadyz_KafkaStalled60s`, bỏ `synctest.Wait()` và hỏi đúng giây 31 (đổi `3 * time.Second` thành `2 * time.Second`, nhãn thành `"31 s"`). Chạy `go test -count=200 -run KafkaStalled60s ./internal/ingest/`: lần của tôi 50 trên 200 lượt đỏ, vì test đọc trước khi ticker kịp ghi.

   ```text
   31 s: /readyz = 200 {"status":"ready"}, muốn 200 {"status":"ready","dependencies":{"kafka":"down"}}
   ```

   Thêm lại `synctest.Wait()`, vẫn giây 31: 200 trên 200 lượt xanh.

3. Đổi `stallAfter` thành `10 * time.Second`:

   ```text
   29 s: /readyz = 200 {"status":"ready","dependencies":{"kafka":"down"}}, muốn 200 {"status":"ready"}
   ```

## Tự kiểm

1. Ở giây 29, vì sao thân không nói `"kafka":"up"`?
2. Vì sao không bọc `TestE2E_KafkaStalled_INV01` vào `synctest.Test` cho nhanh?
3. Bài thật đăng ký `t.Cleanup(kafka.Restore)` **sau** `in.start`. Đổi thứ tự thì sao?

<details><summary>Đáp án 1</summary>

Chưa bản ghi nào được xác nhận, nên chưa có bằng chứng Kafka sống; cũng chưa đủ 30 giây để gọi là chết. Không biết thì không nói.

</details>

<details><summary>Đáp án 2</summary>

Nó có socket thật tới Kafka và ClickHouse. Goroutine đang đọc socket không "kẹt bền", nên đồng hồ giả không đi; kể cả có đi thì broker vẫn sống theo đồng hồ thật.

</details>

<details><summary>Đáp án 3</summary>

`Cleanup` chạy ngược thứ tự đăng ký. Đăng ký trước thì app bị tắt khi mạng tới Kafka còn đang nghẽn: bài hỏng giữa chừng sẽ treo ở bước tắt, đè mất lỗi thật.

</details>
