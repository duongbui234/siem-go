# Bài 36. Ba trạng thái của một ngưỡng

## 1. Ticket này làm gì

Tường lửa ngừng gửi log. Không luật nào chạy, vì không có gì để xét, và màn hình cảnh báo trống trơn. Trông y hệt một ngày yên ổn. Ticket cho siem-go nói ra sự khác nhau đó: mỗi phút, việc `source-check` xem từng nguồn đã im bao lâu, và quá ngưỡng của nó thì mở một sự cố `source-silent:<nguồn>`.

`siemctl source health` cho thấy từng nguồn: gửi lần cuối lúc nào, im lâu nhất bao lâu trong bảy ngày, bao nhiêu log hỏng. Cùng lúc, hai số đo của `normalizer` có thêm nhãn nguồn.

## 2. Đi theo một đầu vào

`bastion` gửi dòng cuối lúc 09:00:00 rồi chết. Ngưỡng 8 phút. Bây giờ 09:08:20.

```go
steady, err := cfg.steadySince(ctx, old) // không gì cản log vào từ hôm qua
through, _, err := p.through(ctx)        // Kafka không còn gì chờ → 09:08:20
seen, until, err := cfg.Last(ctx, since) // kho: phần vào từ 09:05:15 → map rỗng, bastion không có gì mới
quiet(ctx, tx, sources, seen, through)
//   noteSeen: không dòng nào; source_seen vẫn là (bastion, 09:00:00)
//   lease.UptimeSince([09:00:00], 09:08:20) → 8 phút 20 giây siem-go có chạy
//   noteGaps: source_gaps của hôm nay thành 8m20s
//   8m20s > SilentAfter (8m) → trả bastion
through.Sub(steady) < settleAfter        // một ngày < 5 phút → sai: không bỏ ai
silenceProblems(silent, false)           // một nguồn, chưa gom → "source-silent:bastion"
```

Cùng đầu vào, nhưng `event-sink` đang kẹt và bản ghi cũ nhất trong Kafka mang giờ 09:01:10: `through` là 09:01:10, `bastion` mới im 1 phút 10 giây, và không có sự cố nào. Log của nó có thể đang nằm trong Kafka. Kho trễ là chuyện của `store-late`, không phải lỗi của nguồn.

Và cùng đầu vào, nhưng Kafka vừa chết từ 08:58 tới 09:08: suốt lúc đó `ingest` trả 503, và `bastion` im vì siem-go không cho nó nói. `steady` là 09:08, chưa đủ 5 phút, nên `bastion` bị bỏ khỏi danh sách. Tới 09:13 mà nó vẫn chưa gửi lại thì mới có sự cố.

## 3. Khái niệm mới

**Con trỏ để nói "không có".** `time.Duration` là một số nguyên, nên zero value của nó là 0, và 0 trông như một ngưỡng thật. Ở đây "không canh" và "0 phút" là hai chuyện khác nhau:

```go
SilentAfter *time.Duration // nil: không canh. TypeScript viết number | null
```

pgx hiểu điều đó cả hai chiều: con trỏ `nil` ghi xuống là `NULL`, và `NULL` đọc lên là `nil`. Đọc `NULL` vào `time.Duration` thường thì `Scan` báo lỗi, thay vì lặng lẽ cho 0.

**Con trỏ tới con trỏ.** Lệnh sửa cần thêm một trạng thái nữa: người dùng không nhắc gì tới ngưỡng.

```go
type Change struct {
	SilentAfter **time.Duration
}
c.SilentAfter == nil    // không gõ cờ: giữ nguyên
*c.SilentAfter == nil   // -silent-after "": thôi canh
**c.SilentAfter         // -silent-after 38h
```

Đây là chỗ hiếm hoi `**T` đáng dùng. TypeScript có sẵn hai giá trị rỗng cho việc này: `undefined` là không nhắc tới, `null` là xoá.

`COALESCE($2, parser)`, cách `UpdateSource` vẫn dùng cho các trường khác, không dùng được ở đây: `NULL` giờ là một giá trị người ta muốn ghi. Nên câu SQL nhận thêm một cờ: `CASE WHEN $5 THEN $6 ELSE silent_after END`.

**`new(biểu thức)`.** Từ Go 1.26, `new(source.DefaultSilentAfter)` cho con trỏ tới một bản sao của giá trị. Trước đó phải khai một biến tạm, vì không lấy được địa chỉ của một hằng.

## 4. Vì sao không làm cách khác

- **So log cuối với bây giờ.** ClickHouse chết 8 phút là mọi nguồn cùng bị báo im. Người đọc tin học cách lờ nó đi.
- **Hỏi `max(received_at)` trên cả bảng.** Mỗi phút một lần, và chậm dần theo số ngày giữ log. Hỏi phần vừa vào kho thì chỉ mục `ingest_time` bỏ qua phần cũ: đo trên kho 90 ngày, 9 triệu sự kiện, thì mất 9 ms, còn kho một ngày là 7 ms.
- **Đếm ở cửa nhận.** Nhanh hơn, nhưng "đã nhận" chưa phải "tìm thấy được". Nguồn gửi đều mà mọi dòng vào topic lỗi thì cửa nhận vẫn thấy nó khoẻ.
- **Tự học ngưỡng.** Khó giải thích vì sao hôm nay có tin mà hôm qua không. Ở đây siem-go chỉ gợi ý, người vận hành quyết.
- **Tách sự cố gom ra khi còn ba nguồn.** Mạng đang hồi, và ba tin "nguồn im" mới bay tới. Đã gom thì gom tới khi hết hẳn.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| So với bây giờ thay vì `through` | `TestSilence_StoreDownIsNotSilence`: nguồn khoẻ bị đổ oan khi kho trễ |
| Không đợi cửa nhận thông lại 5 phút | `TestSilence_ClosedDoorIsNotSilence`: Kafka chết mười phút, và mọi nguồn khoẻ bị đổ oan |
| Bỏ cả nguồn đã im từ trước | Cùng bài: sự cố của nguồn chết thật tự đóng khi cửa nhận hỏng |
| Tính bằng giờ tường | `TestSilence_MachineOff`: bật máy ba phút đã báo im tám giờ |
| Giờ cuối được phép lùi | `TestSilence_OneNotice_NFR27`: log cũ vào kho sau log mới là thành sự cố |
| Vẫn canh nguồn đã thu hồi hết token | Cùng bài: nguồn cho nghỉ bị báo im mãi mãi |
| Lấy tên nguồn trong bản ghi làm nhãn | `TestParseErrors_LabelsAreBounded_T17`: nghìn tên lạ thành nghìn chuỗi số đo |

## 6. Tự kiểm

1. Vì sao `source-check` hỏi mốc của Kafka trước, rồi mới hỏi kho?
   <details><summary>Đáp</summary>Mốc nói "mọi log nhận trước lúc này đã vào kho". Hỏi kho sau thì chắc chắn thấy hết phần đó. Ngược lại thì một dòng vào kho ở giữa hai câu bị bỏ sót, mà mốc lại nói là đã xét.</details>
2. Nguồn đã khai, có token, nhưng chưa gửi dòng nào. Vì sao không báo?
   <details><summary>Đáp</summary>Không có dòng nào trong <code>source_seen</code>, nên không có lúc nào để đếm từ đó. Người vận hành đang cài đặt nó, và <code>source health</code> ghi rõ "chưa gửi lần nào".</details>
3. `*c.SilentAfter` khi người dùng không gõ cờ thì sao?
   <details><summary>Đáp</summary>Panic: <code>c.SilentAfter</code> là <code>nil</code>, và lấy giá trị qua một con trỏ <code>nil</code> làm sập chương trình. Phải hỏi từ ngoài vào trong.</details>
