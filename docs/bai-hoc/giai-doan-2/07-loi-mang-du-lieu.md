# Bài 07. Lỗi mang dữ liệu

## 1. Ticket này làm gì

Không phải dòng nào vắng mặt trong kho cũng là mất. Kho có thể đã từ chối nó, hoặc đã xoá nó đúng hạn. Từ ticket này đối soát ghi lại vì sao một dòng vắng mặt, và thôi hỏi về nó. Còn dòng mà kho không có, Kafka cũng đã xoá, thì được nói thẳng là **mất hẳn**, tới khi người quản trị xác nhận đã xem.

```sh
bin/siemctl reconcile status
bin/siemctl reconcile ack
```

Kết quả thật ngày 25/12/2026, trên một bản cài riêng trong lab. Tôi gửi 1.794 dòng, thêm 3 bản ghi hỏng vào `events.norm`, xoá trắng kho, rồi bảo Kafka xoá partition 11 tới offset 217:

```text
t07-events.norm: 12 partition, đã kiểm tới 2026-12-25T08:36:00Z, đang thiếu 0, có lý do 63
  có lý do: mất hẳn 60, kho từ chối (bản gốc ở topic lỗi) 3
  mất hẳn, chưa ai xác nhận: 60 sự kiện ở 1 dải. Kho không có và Kafka đã xoá; xem rồi thì gõ: siemctl reconcile ack
  partition 11 mất hẳn [157, 217), 60 sự kiện
```

## 2. Đi theo một đầu vào

Đầu vào: partition 11 của lượt vừa kể. Mốc đã kiểm là 157, `event-sink` đã chốt tới 313, Kafka còn giữ từ 217, kho trống.

`compare` thấy thiếu cả `[157, 313)`, 156 offset. `run` gọi `mend`:

```go
if drained, err := letters(); err != nil || !drained || c.missing() == 0 {
	return m, err      // không vào: đọc 3 thư, tới hết topic lỗi; cả ba nói về partition 9
}
before := c.missing()  // phần của partition 11 trong đó: 156
found, pending, err := r.refill(ctx, h, topicID, parts, c.gaps())
```

`refill` cắt chỗ thiếu làm hai ở offset đầu Kafka còn giữ:

```go
gone := gaps[p.id].Within(offsets.Range{To: p.kept.From}) // {[157, 313)} dưới 217 → {[157, 217)}, 60 offset
readable[i] = gaps[p.id].Within(p.kept)                   // trong [217, 313)       → {[217, 313)}, 96 offset
```

Phần đọc được đi qua `refillPartition`. Lần này Kafka không xoá thêm gì trong lúc đọc, nên nhánh `*Trimmed` **không** chạy:

```go
for rec, err := range r.cfg.Kafka.ReadRange(ctx, slice) { // 217, 218, … 312
	if gone, ok := errors.AsType[*kafkax.Trimmed](err); ok { // err nil → ok = false
		trimmed = append(trimmed, offsets.Range{From: gone.From, To: gone.Start})
		continue
	}
	// …
	seen = offsets.Append(seen, rec.Offset)               // một dải dài dần: [217, 218) → [217, 313)
	if expired(rec.Value, time.Now()) { … }               // còn hạn → không vào
	lot, size = append(lot, rec), size+len(rec.Value)
}
absent := missing.Minus(offsets.NewSet(seen...)) // {[217, 313)} − {[217, 313)} = {}: không gì để giải thích
```

```text
INFO refilled events from kafka  partition=11 first_offset=217 last_offset=312 count=96
```

Quay lại `mend`:

```go
gone, unknown := c.forget(id, f.gone)      // không ai nhờ kiểm dải nào → gone còn nguyên 60, unknown = 0
explained += c.excuse(id, set, why)        // why = Lost: thôi đòi [157, 217) → 60
r.compare(ctx, topicID, c.short())         // còn phải có [217, 313): kho có 96/96 → missing = 0
m.refilled = max(0, before-explained-c.missing()) // 156 − 60 − 0 = 96
```

Cuối cùng một giao dịch ghi dòng `lost` cùng mốc 313, rồi:

```text
ERROR committed events are gone from both the store and kafka  partition=11 count=60 first_offset=157 last_offset=216
```

Mốc vẫn đi qua chỗ mất. Đứng lại ở đó thì bản lưu cũng đứng theo, để chờ một thứ không bao giờ tới.

## 3. Khái niệm Go mới

**Một kiểu làm lỗi.** `error` là interface có đúng một hàm `Error() string`. Kiểu nào có hàm đó cũng làm lỗi được, và mang theo được gì tuỳ ý:

```go
type Trimmed struct {
	Topic     string
	Partition int32
	From      int64 // offset kế tiếp phải đọc
	Start     int64 // offset đầu tiên Kafka còn giữ
}

func (e *Trimmed) Error() string { … }
```

Bài [giai đoạn 0, 19](../giai-doan-0/19-loi-canh-gac.md) dùng lỗi canh gác, `var ErrX = errors.New(…)`. Loại đó chỉ trả lời "có phải chuyện này không". Ở đây người gọi còn phải biết mất **quãng nào**, nên cần một giá trị.

**Lấy nó ra khỏi chuỗi lỗi.** Lỗi thường đã được bọc bằng `%w` khi tới tay người gọi. Ép kiểu thẳng thì chỉ thấy lớp ngoài cùng:

```go
err := fmt.Errorf("read letters: %w", &kafkax.Trimmed{Topic: "events.norm", Partition: 11, From: 157, Start: 217})

_, ok := err.(*kafkax.Trimmed)                    // false: lớp ngoài là của fmt
got, ok := errors.AsType[*kafkax.Trimmed](err)    // true, got.Start = 217

var t *kafkax.Trimmed
errors.As(err, &t)                                // true, t.Start = 217: cách viết trước Go 1.26
```

`errors.As` cần một biến khai sẵn và nhận địa chỉ của nó. `errors.AsType` làm cùng việc, trả giá trị, và trình biên dịch bắt được kiểu sai. Cả hai cho `false` khi `err` là `nil`, nên trong vòng `range` ở trên không phải hỏi `err != nil` trước.

TypeScript: `class TrimmedError extends Error { start }` rồi `if (e instanceof TrimmedError)`. Hai chỗ khác. `instanceof` không đi theo `e.cause`, còn `AsType` đi hết chuỗi. Và lỗi của Go là giá trị trả về bình thường, không phải thứ ném ra. Vì vậy `ReadRange` đưa ra một lỗi giữa chừng rồi **đi tiếp** được; một generator đã `throw` thì không.

**Bẫy: con trỏ nil trong interface.**

```go
func none() error {
	var t *kafkax.Trimmed // nil
	return t
}

none() == nil // false!
```

Interface giữ một cặp (kiểu, giá trị). Ở đây kiểu là `*Trimmed`, nên cặp đó không rỗng. Hàm trả `error` thì viết thẳng `return nil`, đừng trả qua một biến có kiểu riêng.

## 4. Vì sao không làm cách khác

- **Để client Kafka tự nhảy tới chỗ còn giữ.** Mã của ticket 06 làm vậy. Người gọi thấy bản ghi đầu tiên ở 217 mà không biết 157 tới 216 là đã mất, hay là quãng không có bản ghi nào.
- **Thêm một giá trị trả về, `(start, records)`.** Người gọi bỏ qua nó thì mọi thứ vẫn chạy, và vẫn sai. Là lỗi thì ai không xét nó sẽ dừng lại ở `if err != nil`.
- **Lỗi chỉ mang `Start`.** Bản đầu làm vậy. Giả sử 51 và 52 vốn không có bản ghi nào, người đọc đã tới 60, rồi Kafka xoá tới 70. Người gọi chỉ thấy 51, 52 và 60 tới 69 cùng vắng mặt dưới 70, nên gọi cả 12 là mất. Có `From` = 60 thì chỉ 10 là mất.
- **Đọc bù ngay, đọc topic lỗi sau.** Mỗi dòng kho từ chối lại sinh một thư mới. Một triệu dòng như vậy làm topic lỗi dài ra nhanh hơn tốc độ đọc nó, 100.000 thư một lượt.
- **Gọi mọi thứ Kafka không còn giữ là mất hẳn.** Người vận hành nhờ kiểm một dải cũ thì kho có thể đã xoá nó đúng hạn, và không còn bản ghi gốc để biết. Vì vậy phần đó chỉ được nói là "không kiểm được".
- **Cho `jobs` tự đóng sự cố.** Ai chiếm được `jobs` thì giấu được luôn chỗ mất. Tài khoản `siem_app` chỉ chèn được vào bảng này: `permission denied for table reconcile_excused`.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Client tự nhảy qua phần đã xoá (`AtStart` thay cho `NoResetOffset`) | `TestReadRange_TrimmedHead`, `TestReadRange_TrimmedWhileReading`: không có `*Trimmed` nào, muốn `Start` 50 |
| Đọc bù cả khi chưa đọc hết topic lỗi | `TestReconcile_RefusedOnRefill`: topic lỗi phình lên 223 thư, muốn 103 |
| Ghi thư lỗi ngoài `h.Tx` | `TestReconcile_StaleOwner_INV14`: chủ cũ ghi được 1 lý do, muốn 0 |
| Ghi mốc trong một giao dịch, lý do trong giao dịch sau | `TestReconcile_ReasonAndMarkTogether`: lý do không ghi được mà mốc vẫn tới 200. Phần mất nằm dưới mốc, và không lượt nào nói ra nó nữa |
| Mọi offset vắng mặt dưới `Start` đều là mất | `TestReconcile_TrimmedMidRead`: mất hẳn 12, muốn 10 |
| Chèn thẳng lý do với `ON CONFLICT DO NOTHING` | `TestReconcile_ReasonsNeverOverlap`: mất cả 7 dòng của dải mới vì trùng đầu dải với một dòng cũ |
| Ghi bù cả dòng đã hết hạn | `TestReconcile_LateNormalizedAlreadyExpired`: "Thiếu 2, đã bù 2 từ Kafka". Kho lại xoá chúng ở lần dọn kế, rồi lại thiếu, suốt 6 ngày |
| Gọi phần nhờ kiểm là mất hẳn | `TestReconcile_AskedBelowKafka`: một sự cố giả, 50 dòng |

Lần thử "ghi bù cả dòng đã hết hạn" còn chỉ ra một chỗ sai trong chính bài thử. Tôi tưởng ClickHouse bỏ dòng hết hạn ngay lúc ghi, và bài chỉ xanh vì gặp may: thật ra nó nhận dòng, rồi xoá lúc gộp khối. Bài giờ giục kho gộp rồi mới đếm.

## 6. Tự kiểm

1. `ReadRange` đưa ra `*Trimmed` mà người gọi chỉ viết `if err != nil { return err }`. Chuyện gì xảy ra?
   <details><summary>Đáp</summary>Lượt đó dừng với lỗi "kafka no longer holds … below offset …", mốc đứng yên. Ồn ào, nhưng không ai tưởng nhầm là đã đọc đủ. Đó là lý do nó là lỗi.</details>
2. Vì sao phải đọc topic lỗi **hai** lần trong một lượt?
   <details><summary>Đáp</summary>Lần đầu để không đọc bù thứ kho đã từ chối. Lần sau vì kho có thể vừa từ chối chính thứ được bù, và thư của nó vừa mới ghi.</details>
3. Vì sao ghi cả thư về những offset chưa ai hỏi tới?
   <details><summary>Đáp</summary>Chỗ đọc topic lỗi chỉ đi tới. Bỏ qua một thư thì lượt sau, khi offset đó được chốt và bị thấy thiếu, không ai tìm lại được thư nữa.</details>
4. Bảng đã có dải `[10, 11)`. Giờ cần ghi `[10, 20)`, mà `siem_app` không sửa được dòng cũ. Làm sao?
   <details><summary>Đáp</summary>Trừ phần đã có rồi chèn phần còn lại, <code>[11, 20)</code>. PostgreSQL trừ được cả danh sách dải trong một câu, bằng kiểu <code>int8multirange</code>.</details>
