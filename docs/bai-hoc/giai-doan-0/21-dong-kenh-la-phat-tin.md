# Bài 21. Đóng kênh là phát tin: một cổng cho mọi người chờ

> **Đã đổi ở ticket 57 (giai đoạn 3A):** đoạn chờ `g.ready` và vòng đọc của `serve` nay nằm trong `readStream` (`ingest/conn.go`), dùng chung cho hai cửa syslog; `raw` thay cho `tc` ([bài 57](../giai-doan-3a/57-netip-dai-hep-nhat.md)).

## 1. Ticket này làm gì

Trước đây tiến trình bắt đầu đọc và ghi ngay, không hỏi topic ra sao. Giờ nó kiểm cấu hình mọi topic nó dùng trước. Topic yếu hơn mức cần thì thoát; Kafka chết thì chờ; chưa kiểm xong thì chưa bản ghi nào được đọc hay ghi.

Chạy thử với `events.norm` chỉ có 1 bản sao, kiểu ba máy (ở đây mang tiền tố `t21-` để không đụng topic đang có của lab):

```bash
SIEM_KAFKA_TOPIC_PREFIX=t21- SIEM_INSTALL_PROFILE=cluster SIEM_SINK_CLICKHOUSE_PASSWORD=lab-only-clickhouse \
  go run ./cmd/siem-go -config deploy/lab/siem.yaml -target=event-sink; echo "mã thoát $?"
```

```text
…"msg":"ready"…
…"msg":"stopped"…
siem-go: topic guard: topic t21-events.norm: replication factor is 1, need at least 3 (install.profile=cluster)
exit status 1
mã thoát 1
```

## 2. Đi theo một đầu vào

Đầu vào: `-target=ingest`, kiểu `cluster`. Kafka đang chết. Nguồn `web-01` mở hai kết nối, mỗi kết nối gửi 3 dòng log.

`app.Run` dựng cổng trước khi dựng target:

```go
guard, err := topicGuard(selected, deps, log) // selected chỉ có ingest → want: một spec, ingest.raw
deps.ready = guard.Ready()                    // một kênh chưa đóng
// … p.create → ingest.New(…, d.Kafka("ingest"), …) nhận cấu hình mang Ready
```

Goroutine của mỗi kết nối (`serve` trong `ingest/conn.go`):

```go
log.DebugContext(ctx, "connection accepted") // bắt tay TLS xong, nguồn đã xác thực
if kafkax.Await(ctx, g.ready) != nil {       // chặn ở đây; 3 dòng log nằm trong bộ đệm TCP
	return                                   // chỉ tới khi đang tắt
}
r := framing.NewReader(tc, framing.MaxRecordBytes) // chưa tới
```

Cùng lúc, goroutine của `Guard` (`Run` → `verify` trong `kafkax/guard.go`):

```go
states, err := g.describe(ctx, adm) // Kafka chết → lỗi khi hết hạn 5 s
// err != nil → WARN "cannot check kafka topics yet…", chờ 1 s, rồi 2 s, 4 s … tới 10 s
// Kafka sống lại, ingest.raw chỉ có 1 bản sao:
missing, err := g.judge(states)     // checkTopic: 1 < 3 → lỗi
if err != nil {
	return err                      // Ready không bao giờ đóng; app tắt mọi target, mã thoát 1
}
```

Kết quả: `ingest.raw` có 0 bản ghi. Nếu topic đạt thì `judge` không lỗi, `Run` đi tiếp:

```go
close(g.ready) // mọi Await đang chờ trả nil cùng lúc; 6 dòng của hai kết nối được đọc và ghi
```

## 3. Khái niệm Go mới

### `close(ch)` báo cho mọi người, gửi chỉ tới một

Kênh đã đóng thì mọi lần nhận trả về **ngay**, mãi mãi, cho bất kỳ goroutine nào. Gửi một giá trị thì chỉ đúng một người nhận được nó.

```go
ready := make(chan struct{}) // struct{} không chở gì: chỉ có "đã xảy ra" hay chưa
// ba goroutine cùng <-ready
ready <- struct{}{}          // một người đi, hai người chờ mãi
close(ready)                 // cả ba đi, người tới sau cũng đi qua
```

So với TypeScript, nó giống một `Promise<void>` chỉ resolve một lần: `await` trước hay sau đó đều qua. `close` là `resolve()`. Khác ở ba chỗ, và cả ba là bẫy:

- Đóng hai lần thì panic. `resolve()` lần hai bị lờ đi. Vì vậy chỉ một nơi đóng: `Guard.Run`.
- Nhận trên kênh `nil` chặn mãi. `Await` xét `nil` trước, vì test và `siemctl` không có cổng.
- Không mở lại được. Cần bật tắt nhiều lần thì phải thay kênh mới.

Kiểu trả về của `Ready()` là `<-chan struct{}`, kênh chỉ nhận. Ai cầm nó chờ được mà không đóng được: viết `close(guard.Ready())` là lỗi biên dịch.

`ctx.Done()` cũng là cơ chế này: huỷ context là đóng một kênh. Nên chờ "cổng mở hoặc bị huỷ" chỉ là một `select`:

```go
select {
case <-ready:
	return nil
case <-ctx.Done():
	return ctx.Err()
}
```

Thêm nhánh `default` thì `select` không chờ: `passable` dùng nó để `Produce` từ chối ngay.

## 4. Vì sao không làm cách khác

**Mỗi target tự gọi bước kiểm.** Target viết sau quên một dòng là ghi được vào topic yếu, và không test nào đỏ. Cổng nằm trong `kafkax`: client tạo từ `d.Kafka(…)` tự mang nó.

**Đọc sẵn log vào hàng đợi trong lúc chờ.** Kiểm không đạt thì tiến trình thoát, và mọi dòng đã đọc mất theo bộ nhớ (syslog không có Ack để gửi lại). Không đọc thì chúng còn ở phía người gửi.

**Để `Produce` chờ như `Poll`.** `ingest` gọi nó với `context.WithoutCancel`, tức không huỷ được. Đã thử: với cổng không bao giờ mở, tiến trình không tắt được. `Produce` hứa "gửi không chờ", nên nó từ chối.

## 5. Thử phá

Chạy `go test -tags integration ./internal/app/ -run KafkaDownAtStart -count=1` (cần `make lab-up`).

1. Trong `Guard.Run`, đổi `close(g.ready)` thành `g.ready <- struct{}{}`. Một kết nối được đánh thức, kết nối kia chờ mãi:

   ```text
   --- FAIL: …/sống_lại_với_topic_đạt
       chờ quá 30 s: 6 bản ghi vào ingest.raw
   ```

2. Chuyển `close(g.ready)` lên trước lời gọi `verify`:

   ```text
   cửa nhận đã đọc log trước khi topic được kiểm
   6 bản ghi đã vào topic yếu, muốn 0
   ```

3. Trong `serve`, tắt lời chờ (`if false && kafkax.Await(…)`):

   ```text
   cửa nhận đã đọc log trước khi topic được kiểm:
       siem_ingest_queue_bytes{source="web-01"} 0
   ```

   Số byte đang chờ là 0, vì `Produce` từ chối ngay. Bằng chứng "đã đọc" là chuỗi số đo của `web-01` đã xuất hiện.

## 6. Tự kiểm

1. Một kết nối nối tới sau khi cổng đã mở. `Await` làm gì?
2. Vì sao topic thiếu thì chờ 30 giây, còn topic một bản sao thì thoát ngay?
3. `Ready` đóng rồi, sau đó ai đó hạ `retention.ms`. Tiến trình có thoát không?

<details><summary>Đáp án 1</summary>

Trả `nil` ngay: kênh đã đóng thì nhận không bao giờ chặn.

</details>

<details><summary>Đáp án 2</summary>

Ngay sau `siemctl migrate up`, có broker chưa biết topic mới, chờ là hết (TD-22). Số bản sao không tự tăng khi chờ.

</details>

<details><summary>Đáp án 3</summary>

Không. Cấu hình chỉ kiểm lúc khởi động; nhịp 10 giây chỉ so mã topic. Lần khởi động sau mới thấy.

</details>
