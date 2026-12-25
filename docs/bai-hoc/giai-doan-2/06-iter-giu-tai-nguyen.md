# Bài 06. Vòng lặp giữ tài nguyên

## 1. Ticket này làm gì

Sự kiện mất trong kho tự quay lại. Bước so ở [bài 05](05-tap-hop-va-dai.md) cho biết thiếu những offset nào; giờ cùng lượt đó `jobs` đọc lại chúng từ Kafka, ghi vào kho, rồi đếm lại. Ticket 07 thêm phần tìm lý do trước và sau bước đọc bù ([bài 07](07-loi-mang-du-lieu.md)); đoạn mã dưới đây lược phần đó.

```sh
eval "$(make -s lab-env)"
bin/siemctl reconcile run
```

`reconcile run` không tự làm gì: nó ghi một yêu cầu vào PostgreSQL, chờ `jobs` làm xong rồi in kết quả. Nhờ vậy `siemctl` không phải cầm mật khẩu Kafka hay mật khẩu ghi kho.

## 2. Đi theo một đầu vào

Đầu vào: 66 sự kiện tôi xoá tay ở ticket 05, partition 8, offset 862 tới 927. Số thật khi chạy trên lab ngày 25/12/2026.

`refill` cắt phần thiếu cho vừa thứ đọc được, rồi lấy số lần đọc bù:

```go
readable[i] = gaps[p.id].Within(p.kept) // {[862, 928)} ∩ [0, 928) = {[862, 928)}: Kafka còn giữ cả
now, later := readable[i].Split(share[i]) // hạn mức 5.000.000 → now = cả 66, later rỗng
numbers, err = nextRefills(ctx, tx, topicID, first) // refills của partition 8: 0 → 1, COMMIT xong mới ghi kho
```

`refillPartition` đọc và gom lô:

```go
for _, span := range missing.Bridge(bridge) {           // một dải: [862, 928)
	for rec, err := range r.cfg.Kafka.ReadRange(ctx, slice) { // 862, 863, … 927
		if !missing.Has(rec.Offset) { continue }        // không lần nào: mọi offset đều đang thiếu
		if len(lot) == batchRows || … { flush() }       // 66 < 50.000: không cắt giữa chừng
		lot, size = append(lot, rec), size+len(rec.Value)
	}
	flush()                                             // một câu INSERT, 66 dòng
}
```

```text
INFO refilled events from kafka  partition=8 first_offset=862 last_offset=927 count=66
```

Quay lại `mend`, đếm lại đúng những span vừa thiếu, rồi `run` dời mốc:

```go
r.compare(ctx, topicID, c.short())                   // kho có 928/928 → missing = 0
m.refilled = max(0, before-explained-c.missing())    // 66 − 0 − 0 = 66
tail.verified(p.verified)                            // không còn chỗ thiếu → mốc 862 đi tới 928
```

```text
siem_reconcile_missing_offsets 0
siem_reconcile_refilled_total 66
```

## 3. Khái niệm Go mới

**`iter.Seq2` giữ một tài nguyên.** Một `iter.Seq2[K, V]` chỉ là một hàm nhận `yield`. Vòng `range` biến thân vòng thành hàm `yield` đó. Nhờ vậy hàm sinh có thể mở client ở đầu và `defer` đóng nó, như mọi hàm khác:

```go
return func(yield func(*Record, error) bool) {
	cl, err := kgo.NewClient(…)
	// …
	defer cl.Close()            // chạy khi hàm này thoát, bằng đường nào cũng vậy
	for next := s.From; next < s.To; {
		// …
		if !yield(r, nil) {     // người gọi break hay return → yield trả false
			return              // → defer chạy → kết nối đóng
		}
	}
}
```

Người gọi viết `break` mà không phải nhớ gọi `Close`. So với hàm trả `(*Reader, error)`: ở đó quên `defer reader.Close()` là rò kết nối, và trình biên dịch không nói gì.

TypeScript có `async function*` với `try … finally`: `break` trong `for await` cũng chạy `finally`. Khác ở chỗ Go không tạm dừng hàm sinh rồi quay lại sau. Thân vòng chạy **bên trong** lời gọi `yield`, cùng goroutine.

**Hai luật của hàm sinh.** `yield` trả `false` rồi thì không được gọi nó nữa, nếu không chương trình panic. Và lỗi đi ra cặp `(nil, err)` đúng một lần rồi hết, nên người gọi viết như dưới. Từ ticket 07 có đúng một ngoại lệ, `*Trimmed`, mà sau nó vòng lặp đi tiếp ([bài 07](07-loi-mang-du-lieu.md)).

```go
for rec, err := range ReadRange(ctx, cfg, slice) {
	if err != nil {
		return err
	}
	// …
}
```

**Khi nào biết là đã hết.** Kafka không nói "hết rồi", nó chỉ im lặng. `ReadRange` dừng khi thấy offset cuối của dải. Nhưng dấu kết giao dịch chiếm một offset mà client giấu đi, nên một dải kết thúc ở đó sẽ chờ mãi. `kgo.KeepControlRecords()` cho thấy dấu đó; hàm đi qua nó mà không đưa ra ngoài.

**Đổi lỗi theo ngữ cảnh.** `writer` được viết cho `event-sink`: context hết thì nó trả `ErrStopped`, "đang tắt". Ở đây context hết vì kho không nhận trong một phút. Phân biệt bằng cách hỏi cả hai context:

```go
if err != nil && wctx.Err() != nil && ctx.Err() == nil {
	return fmt.Errorf("refill partition %d: event store took no batch for %s: %w", id, refillTimeout, wctx.Err())
}
```

`wctx` là context có hạn, `ctx` là của cả lượt. Chỉ `wctx` hết nghĩa là hết giờ, không phải tắt.

## 4. Vì sao không làm cách khác

- **Đặt lại offset của nhóm `event-sink`** để nó đọc lại. Nó sẽ ghi lại cả những dòng đang có, và mọi sự kiện mới phải chờ.
- **Ghi lại với token cũ.** Keeper còn nhớ token của khối đầu dù dòng đã mất, nên bỏ câu ghi mà không báo lỗi. Số lần đọc bù làm token khác đi.
- **Tăng số sau khi ghi.** Chết ở giữa thì lượt sau dùng lại đúng số đó, và Keeper bỏ nhầm phần chưa ghi xong. Vì vậy số được commit trước.
- **Đưa lỗi "vẫn thiếu" thành sự cố ngay lần đầu.** Kho vừa bận một lúc cũng sẽ báo động. Chờ tới lượt thứ hai, tức khoảng 5 phút.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Token luôn mang số 0 | `TestReconcile_DropPart_INV12`: "mất 400 sự kiện", đọc bù mà kho không thêm dòng nào |
| Bỏ `missing.Has` | `TestReconcile_Refill`: ghi cả những dòng kho đang có, tức nhân đôi |
| Bỏ `KeepControlRecords` | `TestReadRange_StopsAtEnd`: `read …[0] from offset 103: context deadline exceeded` |
| Bỏ `defer cl.Close()` | `TestReadRange_BreakClosesClient`: còn 2/2 kết nối mở |
| Lấy số ngoài `h.Tx` | `TestReconcile_StaleOwner_INV14`: chủ cũ ghi bù 1 lần, muốn 0 |
| Chạy lại ngay dù không bù được gì | `TestReconcile_FindsLoss`: `Again` là true |

Ca đầu lúc mới viết lại **xanh**. Lý do: `DROP PART` và `TRUNCATE` xoá luôn token khỏi Keeper, nên token cũ vẫn được nhận. Chỉ khi dòng mất vì `DELETE` thì token còn. Thử phá mà bài không đỏ thì bài đang thử thứ khác điều nó nói.

## 6. Tự kiểm

1. Thân vòng `range` gọi `return` ở giữa. Client Kafka đóng lúc nào?
   <details><summary>Đáp</summary>Trước khi hàm bên ngoài trả về. <code>yield</code> trả <code>false</code>, hàm sinh <code>return</code>, <code>defer cl.Close()</code> chạy, rồi mới tới lượt hàm ngoài.</details>
2. `jobs` chết ngay sau khi ghi 66 dòng, trước khi ghi mốc. Lượt sau làm gì?
   <details><summary>Đáp</summary>Đếm lại: đủ, nên không bù gì nữa, và mốc đi tới 928. Chết giữa nhiều lô thì phần đã ghi được đếm là có, chỉ phần còn thiếu được đọc lại với số kế tiếp.</details>
3. Vì sao cảnh báo không ra lần thứ hai khi 66 dòng quay lại?
   <details><summary>Đáp</summary>Chúng mang <code>ingest_time</code> mới nên luật tính lại đúng cửa sổ đó. Mã cảnh báo suy từ luật, thực thể và cửa sổ, nên câu ghi trúng cảnh báo cũ (INV-05).</details>
4. Topic bị xoá rồi tạo lại ngay sau khi đếm. Có thể ghi nhầm bản ghi của topic mới vào kho không?
   <details><summary>Đáp</summary>Không. <code>Slice</code> mang mã topic lúc đếm; bản ghi tới kèm mã khác thì <code>ReadRange</code> trả <code>ErrTopicRecreated</code> trước khi đưa ra bản ghi nào.</details>
