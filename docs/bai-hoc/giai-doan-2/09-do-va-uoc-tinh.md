# Bài 09. Đo và ước tính

## 1. Ticket này làm gì

`ingest` và `normalizer` giờ biết hàng đợi Kafka phía sau mình đầy bao nhiêu, và còn mấy giờ thì đầy. Kafka không trả lời câu hỏi đo thì chúng tự cộng tiếp số byte mình đã ghi, thay vì bỏ cuộc. Ticket này **chưa dừng ai**: nó chỉ đo và phơi số đo; ticket 10 mới dùng để ngừng nhận.

```sh
curl -s 127.0.0.1:9464/metrics | grep siem_queue_
```

Kết quả thật trên lab ngày 25/12/2026, lúc không có gì đang chờ:

```text
siem_queue_fill_ratio{topic="events.norm"} 0
siem_queue_held_hours{topic="events.norm"} 1.133193063878889
siem_queue_measure_age_seconds{topic="events.norm"} 4.625313266
siem_queue_stopped{topic="events.norm"} 0
siem_disk_usable_bytes 9.496508416e+10
```

`siem_queue_stop_in_seconds` vắng mặt: hàng đợi không tăng thì không có dự báo.

Mã nằm ở `internal/platform/kafkax`: `backlog.go` là phần tính, `fill.go` là phần hỏi Kafka và đếm.

## 2. Đi theo một đầu vào

Đầu vào: ví dụ ở LLD 05 mục 3.6, cũng là bài `TestBacklog_LLDExample`. Partition 3 của `events.norm`, `retention.bytes` là 108 MB, `event-sink` đã đọc tới offset 200.000. Kafka cho biết tổng cỡ của partition, nhưng không cho biết offset 200.000 nằm ở byte thứ mấy. Phải tự nhớ.

`observe` nhận từng lần đo, mỗi lần gồm offset cuối và tổng cỡ:

```go
b.observe(reading{end: 190_000, size: 40 * mb})  // lần đầu: chỉ đặt origin = 190.000, chưa có mẫu
b.observe(reading{end: 210_000, size: 42 * mb})  // grown = 42 − 40 = 2 MB → samples = [{210.000, 2 MB}]
b.observe(reading{end: 300_000, size: 70 * mb})  // thêm {300.000, 28 MB}
b.observe(reading{end: 500_000, size: 100 * mb}) // thêm {500.000, 30 MB}
```

Offset đầu không nhảy lần nào, nên nhánh `unsure` (Kafka vừa xoá đoạn cũ) không chạy.

`unread` cộng những mẫu còn phần chưa đọc:

```go
for len(b.samples) > 0 && b.samples[0].end <= read { … } // 210.000 <= 200.000? không → không bỏ mẫu nào
for _, s := range b.samples { tail += s.bytes }          // 2 + 28 + 30 = 60 MB
if read >= b.origin { … }                                // 200.000 >= 190.000 → trả 60 MB, đếm trọn bằng mẫu
```

Mẫu đầu chứa cả phần đã đọc (190.000 tới 200.000) mà vẫn tính trọn. Dư 1 MB thì dừng sớm một chút; thiếu 1 MB thì có thể mất log.

Rồi `standing` cộng phần tự đếm. Tiến trình vừa ghi thêm một lô 399.939 byte sau nén:

```go
p.written += int64(m.CompressedBytes) + batchHeader // 399.939 + 61 = 400.000
ratio := float64(queued+p.written-p.base+buffered) / float64(f.limit)
//       (60.000.000 + 400.000 − 0 + 0) / 108.000.000 = 0,5593 → Open trả true
```

Ghi tiếp 37 lô 1 MB mà không có lần đo nào ở giữa:

```text
ratio = 0,9019 → Open trả false, "kafka queue events.norm is 90% full"
```

## 3. Khái niệm Go mới

**Hook: thư viện gọi mã của mình.** `franz-go` nhận một giá trị bất kỳ rồi tự xem nó có những phương thức `On…` nào. Có `OnProduceBatchWritten` thì mỗi lô ghi xong nó được gọi:

```go
type fillHook struct{ f *Fill }

func (h fillHook) OnProduceBatchWritten(_ kgo.BrokerMetadata, topic string, partition int32, m kgo.ProduceBatchMetrics) {
	if topic != h.f.cfg.Topic { return } // producer này còn ghi cả topic lỗi
	h.f.mu.Lock()
	defer h.f.mu.Unlock()
	// …
}
```

Không có chỗ nào khai `implements`: đủ phương thức là đủ. Giống `EventEmitter` của Node ở ý tưởng, khác ở một chỗ rất quan trọng: Node gọi listener trên luồng duy nhất, còn ở đây hook chạy **trên goroutine của thư viện**. Hai hệ quả:

- Nhiều hook chạy cùng lúc với `Open`, nên phải khoá.
- `ProduceSync` có thể trả về **trước** khi hook chạy. Bài `TestFill_OwnBytesMatchKafka` vì vậy phải thăm dò có hạn, không so ngay sau khi ghi.

`fillHook` là kiểu riêng, nên hai phương thức `On…` không lẫn vào những gì người dùng `Fill` thấy.

**`atomic` hay `Mutex`.** `atomic.Int64` cộng một số mà không khoá. Ở đây `Open` đọc 12 partition, mỗi partition ba bốn số phải khớp nhau, rồi còn đổi trạng thái đóng mở. Tôi viết thử cả hai kiểu ở dạng rút gọn và đo trên máy này (20 luồng, máy đang bận):

| | Một goroutine | 20 luồng cùng hỏi |
|---|---|---|
| `atomic` | 69 ns | 7 ns mỗi lời hỏi |
| `Mutex` | 74 ns | 144 ns mỗi lời hỏi |

`atomic` nhanh hơn hẳn khi mọi nhân cùng hỏi. Tôi vẫn chọn `Mutex`: `Open` thật tốn 83 tới 320 ns tuỳ lúc máy bận, trong khi một yêu cầu HTTP phải chờ Kafka vài mili giây. Đổi lại, "đọc mười mấy số rồi quyết định" là một khối liền, không phải lập luận từng cách xen kẽ. Hai điều giữ cho khoá luôn ngắn: không bao giờ hỏi Kafka hay ghi log khi đang giữ nó.

**Không cấp phát ở đường nóng.** `Open` trả `why string` mà vẫn 0 lần cấp phát, vì câu đó được dựng sẵn lúc trạng thái đổi. `testing.AllocsPerRun` biến điều này thành bài thử, không chỉ là con số trong benchmark.

**Vòng mẫu có trần.** 10 giây một mẫu, để ba ngày là 25.920 mẫu mỗi partition. Quá 4.096 thì `halve` gộp từng cặp ngay trên chính slice đó:

```go
merged = sample{end: s[i+1].end, bytes: s[i].bytes + s[i+1].bytes}
```

Tổng không đổi, chỉ độ mịn giảm, và phần cũ thô hơn phần mới. Bộ nhớ có trần mà không mất byte nào.

**`Ticker` bỏ nhịp.** `time.Ticker` giữ nhiều nhất một nhịp chưa ai nhận. Giả sử một lần đo kéo dài 25 giây: nhịp ở giây 10 nằm chờ và chạy ngay khi đo xong, nhịp ở giây 20 bị bỏ. `loop` không rơi vào cảnh đó vì mỗi lần đo bị cắt sau 5 giây, ngắn hơn nhịp. `setInterval` của JavaScript không chờ hàm `async` xong, nên ở đó các lần đo sẽ chồng lên nhau.

**Số đo tính lúc được hỏi.** `fillCollector` cài `prometheus.Collector`: Prometheus hỏi thì `Collect` mới tính. Nhờ vậy con số gồm cả phần vừa ghi, và số nào không có nghĩa thì **vắng**. Một gauge thường không vắng được; nó sẽ nằm ở 0, và "0 giây nữa là đầy" là một báo động giả.

## 4. Vì sao không làm cách khác

- **Tính bằng số bản ghi.** Dễ, vì offset có sẵn. Nhưng bản ghi mới to gấp mười thì hàng đợi trông vơi hơn thật nhiều lần, và Kafka xoá theo byte.
- **Tin hiệu hai cỡ.** Kafka xoá 10 MB trong lúc ta ghi 12 MB thì hiệu chỉ còn 2 MB. Vì vậy khi offset đầu nhảy, `observe` lấy số lớn nhất trong ba cách tính. Không xoá gì thì hiệu vẫn có thể thiếu: cỡ gồm cả lô chưa đủ bản sao, offset cuối thì chưa. Nên một mẫu không bao giờ nhẹ hơn số byte tự ghi.
- **Mất số đo thì dừng ngay.** Một lần Kafka không trả lời là 503 cho mọi nguồn. Cộng tiếp theo phần tự ghi thì, từ một hàng đợi gần trống ở đúng tải thiết kế, còn hơn hai ngày.
- **Hỏi Kafka ở mỗi yêu cầu.** Kafka chậm thì cửa nhận chậm theo.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| `standing` không cộng phần tự ghi | `TestFill_FloodOnSmallInstall_INV01`: "Fill tưởng đầy 31%, thật 106%", Kafka giả đã xoá phần chưa đọc |
| Tin hiệu hai cỡ cả khi Kafka vừa xoá | `TestFill_SegmentDeletedBetweenSamples` đỏ ở năm ca |
| Chỉ nghi ngờ đúng lần đo thấy offset đầu nhảy | Cùng bài đó, ca "offset đầu nhảy ở lần này, cỡ tụt ở lần sau" |
| Chụp bộ đếm **sau** khi hỏi Kafka | `TestFill_WritesDuringMeasurement_INV01`: 0,20 thay vì 0,50 |
| Phần đầu chỉ chia đều | `TestFill_NewRecordsTenTimesBigger_INV01`: "Fill tưởng đầy 65%, thật 100%" |
| Chia đều mà vẫn đợi tới 90% | `TestFill_RoughStopsAt70`: nhận thêm 26 MB, muốn 6 |
| Mở lại ngay khi dưới 90% | `TestFill_ReopensBelow80` |
| Không đóng kênh `changed` | `TestFill_LoopAndWait` treo tới hết giờ: không ai đánh thức người đang `Wait` |
| Mẫu chỉ là hiệu hai cỡ, không có sàn byte tự ghi | `TestFill_UnreplicatedBatch_INV01`: "mức đầy = 0.00, thật 0.20" |
| `ingest`, rồi `normalizer`, không đưa `Hook` cho producer | `TestFill_PostgresDown_INV15`: "producer của target không báo cho phép đo" |
| `normalizer` canh sai nhóm đọc | Cùng bài đó: chờ mãi mà mức đầy không về 0 |

Dòng thứ năm lúc đầu **xanh**. Bài mới chỉ khởi động lại ở 20, 40 và 60%, rồi đo đều đặn, và mỗi lần Kafka xoá đoạn cũ thì phép chia đều tự đúng dần. Thêm ca "khởi động lại, rồi lũ ngay" thì nó đỏ. Nó cũng cho thấy công thức trong LLD chưa đủ: chia đều cộng ngưỡng 70% vẫn để mất log. Vì vậy mới có `atLeast`, lấy cỡ của bản ghi vừa ghi để sửa phép chia.

Ba dòng cuối lúc đầu cũng **xanh**. Mọi bài đều tự nối `Hook` hoặc gọi thẳng nó, nên không bài nào thấy một target quên nối: bộ phận đúng mà chỗ ghép sai. Còn Kafka giả thì cho cỡ và offset cuối luôn khớp nhau, điều mà Kafka thật không hứa.

## 6. Tự kiểm

1. Vì sao `ask` hỏi cỡ trước rồi mới hỏi offset cuối?
   <details><summary>Đáp</summary>Bản ghi tới giữa hai câu thì rơi vào mẫu sau. Hỏi ngược lại, byte của nó nằm trong mẫu này còn offset thì nằm ngoài; nhóm đọc tới đúng cuối mẫu là mẫu bị bỏ, và số byte đó mất khỏi phép tính. Lô chưa đủ bản sao vẫn lọt qua được thứ tự này; sàn byte tự ghi trong <code>observe</code> lo phần đó.</details>
2. Kafka không trả lời câu hỏi đo suốt hai giờ, nhưng <code>event-sink</code> vẫn đọc đều. Mức đầy đi đâu?
   <details><summary>Đáp</summary>Vẫn tăng theo phần tự ghi, vì không ai biết nhóm đọc tới đâu. Hỏi lại được thì con số thật thay thế, và cửa mở lại nếu nó dưới ngưỡng.</details>
3. Có hai bản <code>ingest</code> cùng ghi. Phép tính sai ở đâu?
   <details><summary>Đáp</summary>Mỗi bản chỉ đếm phần mình ghi. Còn đo được thì lệch tối đa phần bản kia ghi trong 10 giây; mù thì lệch mãi. Đó là TD-37, trả ở <a href="../giai-doan-3c/07-dong-ho-cua-ai.md">bài 07 giai đoạn 3C</a>: nhân phần mình với số bản đang cùng ghi.</details>
4. <code>f.mu.Lock()</code> rồi gọi <code>insp.Sizes(…)</code> bên trong thì hỏng gì?
   <details><summary>Đáp</summary>Kafka treo thì khoá bị giữ tới 5 giây, và mọi yêu cầu HTTP đứng chờ ở <code>Open</code>.</details>
