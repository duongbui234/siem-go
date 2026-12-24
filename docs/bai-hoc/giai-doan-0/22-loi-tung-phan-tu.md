# Bài 22. Một lô, nhiều số phận: lỗi theo từng phần tử

> Từ ticket 11 của giai đoạn 1: cửa nhận cắt dòng ở 256 KiB, và sự kiện quá to thành Base Event `too_big` ([bài 11](../giai-doan-1/11-them-truong-khong-vo.md)). Đường "thư lỗi không nội dung" dưới đây vẫn còn làm lưới cuối, cho bản ghi `ingest.raw` mang payload lớn hơn trần đó.

## 1. Ticket này làm gì

Trước đây một bản ghi quá to làm cả lô của `normalizer` bị gửi lại mãi, partition đứng. Giờ bản đó thành một thư lỗi nhỏ, các bản khác đi tiếp, và mỗi sự kiện vào đúng số partition của dòng log sinh ra nó. Bộ đệm producer có trần 64 MiB.

```bash
go test -tags integration ./internal/normalize/ -run 'KeepsPartition|BadRecordFromLastPartition|RecordTooLarge' -count=1
```

```text
ok  	github.com/duongbui234/siem-go/internal/normalize
```

## 2. Đi theo một đầu vào

Đầu vào: ba bản ghi ở partition 0 của `ingest.raw`: một dòng sshd thường, một dòng dài gần 1 MiB, một dòng thường.

`Service.handle` (tệp `normalize/service.go`) chuẩn hoá cả ba rồi gói mỗi đầu ra cùng đầu vào của nó:

```go
out = append(out, o) // o = outgoing{rec, in, res}; sau vòng lặp: 3 phần tử, rec đều tới events.norm, Partition 0
```

`Service.produce`, vòng thứ nhất:

```go
errs := s.prod.ProduceEach(pctx, recs...)
// errs[0] = nil
// errs[1] = produce …events.norm: record is larger than the kafka record limit: MESSAGE_TOO_LARGE: …
// errs[2] = nil
for i, err := range errs {
	switch o := out[i]; {
	case err == nil:                                     // bản 0 và 2: đã bền, không vào left
	case errors.Is(err, kafkax.ErrTopicRecreated):       // không
	case errors.Is(err, kafkax.ErrTooLarge) && hasContent(o.res): // bản 1: vào đây
		small, encErr := s.encode(o.in, s.n.TooLarge(o.in, o.res))
		// small: DeadLetter{Error: "too_large", offset 1, không Key, không Value} → ingest.raw.dlq
		left = append(left, small)
	default:                                             // không tới
	}
}
out = left        // còn đúng 1 phần tử
if failed == nil {
	continue      // không có lỗi đáng chờ: gửi ngay
}
```

Vòng thứ hai gửi một thư lỗi, `errs = [nil]`, `left` rỗng, trả `durable = true`. `handle` commit offset 3. `events.norm` có đúng 2 bản ghi: bản đã bền không bị gửi lần nữa.

## 3. Khái niệm Go mới

### `[]error` song song với đầu vào

`ProduceEach` trả một slice lỗi cùng độ dài, `errs[i]` là số phận của `recs[i]`; `nil` là thành công. Người gọi dùng chung chỉ số `i` để lấy lại mọi thứ về bản đó.

`franz-go` trả kết quả theo thứ tự **xong**, không theo thứ tự gửi. `ProduceEach` (tệp `kafkax.go`) xếp lại bằng một map khoá là con trỏ:

```go
at := make(map[*kgo.Record]int, len(recs))
for i, r := range recs {
	r.Context = nil
	at[r] = i                   // con trỏ so sánh theo địa chỉ, nên làm khoá được
}
for _, res := range p.cl.ProduceSync(ctx, recs...) {
	if res.Err != nil {
		errs[at[res.Record]] = produceError(res.Record.Topic, res.Err)
	}
}
```

Trong TypeScript, việc tương tự là `Promise.allSettled`: mảng kết quả cùng thứ tự với mảng promise. Go không có sẵn; bạn tự giữ chỉ số.

Khi một lớp lỗi cần người gọi rẽ nhánh, gói trả lỗi của **mình** (`ErrTooLarge`) chứ không để họ import mã lỗi của thư viện. `fmt.Errorf("%w: %w", ErrTooLarge, err)` bọc cả hai: `errors.Is` thấy cái nào cũng đúng.

### Closure làm cách chọn partition

`franz-go` chọn partition qua một interface. Cách "tự chọn" có sẵn của nó được dựng từ hai closure lồng nhau:

```go
// trong franz-go
func ManualPartitioner() Partitioner {
	return BasicConsistentPartitioner(func(string) func(*Record, int) int { // với mỗi topic…
		return func(r *Record, _ int) int { // …trả một hàm chọn partition cho từng bản ghi
			return int(r.Partition)
		}
	})
}
```

Ta chỉ muốn cách đó cho `events.norm`, topic khác giữ cách mặc định. Nên `keepPartitioner` là một struct nhỏ thoả interface và **giao việc** cho một trong hai:

```go
func (k keepPartitioner) ForTopic(topic string) kgo.TopicPartitioner {
	if topic == k.topic {
		return kgo.ManualPartitioner().ForTopic(topic)
	}
	return k.other.ForTopic(topic)
}
```

Không khai `implements`: có đúng method là thoả interface. Giống structural typing của TypeScript.

### Một bẫy: thư viện giữ `ctx` trong dữ liệu của bạn

`kgo.Record` có trường `Context`. Trống thì `franz-go` ghi `ctx` của lần gửi vào đó và không thay nữa. Vòng thử lại cũ làm `cancel()` sau mỗi lần gửi rồi đưa lại đúng `Record`, nên lần thứ hai thấy một `ctx` đã huỷ và hỏng ngay, mãi mãi. Không test nào đỏ vì chưa test nào cho lần gửi đầu hỏng rồi lần sau được. Bài học: thứ đưa vào thư viện rồi lấy ra dùng lại thì phải biết thư viện đã ghi gì vào.

## 4. Vì sao không làm cách khác

**Cắt ngắn nội dung cho vừa.** Thư lỗi trông như bản gốc mà không phải; phát lại nó là đưa dữ liệu sai vào kho. Vị trí (topic, partition, offset) đủ để lấy bản gốc khi nó còn trong thời gian giữ.

**Đo kích thước trước khi gửi.** Trần tính trên cả lô bản ghi đã mã hoá, gồm phần vỏ mà chỉ thư viện biết. Đoán lệch vài chục byte là hoặc bỏ oan, hoặc vẫn kẹt. Để producer nói.

**Huỷ bản ghi đang bay khi hết hạn.** Có tuỳ chọn cho việc đó, và cái giá là dòng trùng mỗi lần thử lại. Chờ thì chỉ hại lúc tắt (TD-27).

## 5. Thử phá

Cần `make lab-up`.

1. Trong `ProduceEach`, bỏ dòng `r.Context = nil`:

   ```text
   go test -tags integration ./internal/platform/kafkax/ -run ResendSameRecord
   gửi lại đúng bản ghi đó với ctx mới: produce …: context canceled
   ```

2. Trong `Service.produce`, tắt nhánh quá to (`case false && errors.Is(err, kafkax.ErrTooLarge) …`):

   ```text
   go test -tags integration ./internal/normalize/ -run RecordTooLarge
   đọc <topic lỗi> sau 0/1 bản ghi: context deadline exceeded
   ```

3. Trong `normalize.New`, bỏ `kafkax.KeepPartition(cfg.OutputTopic)`:

   ```text
   go test -tags integration ./internal/normalize/ -run KeepsPartition
   sự kiện … ở partition 9, muốn 6
   ```

## 6. Tự kiểm

1. Vì sao thư lỗi không giữ số partition của bản ghi gốc?
2. Một lô có một bản quá to và một bản lỗi mạng. Vòng sau gửi gì, và có chờ không?
3. `Produce` đang chặn vì bộ đệm đầy. Ai gỡ?

<details><summary>Đáp án 1</summary>

Topic lỗi chỉ có 3 partition. Bản ghi từ partition 11 mà giữ số thì không ghi được, và partition kẹt. `KeepPartition` chỉ áp cho `events.norm`.

</details>

<details><summary>Đáp án 2</summary>

Gửi thư lỗi thay cho bản quá to, và gửi lại đúng bản lỗi mạng. Có chờ (backoff), vì `failed != nil`.

</details>

<details><summary>Đáp án 3</summary>

Broker xác nhận bản cũ thì có chỗ, hoặc `ctx` của lời gọi bị huỷ.

</details>
