# Bài 35. Độ dốc, và cách nói "chưa đo"

## 1. Ticket này làm gì

Kafka giữ được bốn ngày log, nên kho chết không làm mất gì ngay. Đó cũng là cái bẫy: mọi thứ trông vẫn chạy, trong lúc hàng đợi đầy dần. Ticket thêm bốn việc nền nói trước khi thành mất log:

- `store-check`: log đã nhận mà quá 5 phút chưa vào kho.
- `queue-check`: hàng đợi từ 50%, hay sẽ đầy trong 6 giờ.
- `disk-check`: đĩa đầy trong 7 ngày, hay còn dưới 15 GB.
- `rule-check`: luật chạy trễ, bị ngắt, hay bỏ một quãng.

## 2. Đi theo một đầu vào

Kho 9 GB, mỗi ngày thêm 0,45 GB, giữ log 90 ngày, ổ còn 30 GB. `DiskJob` vừa đọc được `size = 9.0e9`, `free = 30e9`.

```go
r := old.next(now, size, free, kafkaFree, days)
// old.Samples: 168 cặp [giây, byte] của bảy ngày qua, đọc lại từ job_state
// mẫu cuối mới 40 phút tuổi → không thêm mẫu nào ở lượt này

perDay := slope(out.Samples)      // → 450_000_000
math.IsNaN(perDay)                // → false, nên out.PerDay = &perDay

r.growth()                        // 0.45e9 × 90 − 9e9 = 31.5e9: còn lớn thêm ngần này
r.growth() <= float64(r.Free)     // 31.5e9 <= 30e9 → false: không vừa
r.fullIn()                        // 30e9 / 0.45e9 = 66.6 ngày
in < diskSoon                     // 66 ngày < 7 ngày → false: chưa phải sự cố
r.String()                        // "…mỗi ngày thêm 450 MB và giữ 90 ngày thì đầy sau 66 ngày"
```

Mỗi ngày thêm 0,3 GB thì `growth()` là 21 GB, vừa chỗ trống, và nhánh `fullIn` trả 0: kho lớn tới 27 GB rồi đứng lại, vì từ đó mỗi ngày thêm một ngày và bớt một ngày.

## 3. Khái niệm mới

**Độ dốc của đường thẳng khớp nhất.** Hiệu của mẫu cuối và mẫu đầu chỉ dùng hai điểm, và cả hai có thể là điểm xui. Kho đã đủ hạn giữ thì tụt một ngày log mỗi nửa đêm: mẫu đầu lấy lúc 0 giờ, mẫu cuối lúc 23 giờ thì trông như đang lớn. Bình phương nhỏ nhất dùng mọi điểm:

```go
both   += dx * (y - meanY)   // điểm nào xa giữa thì có tiếng nói lớn hơn
square += dx * dx
return both / square
```

Nó không đòi các mẫu cách đều. Laptop tắt từ 0 giờ tới 8 giờ chỉ là một chỗ thưa.

**`NaN` để nói "chưa đo".** `slope` trả `math.NaN()` khi chưa đủ một ngày. Trả 0 thì người đọc hiểu là "kho không lớn thêm", tức là yên tâm, đúng lúc chưa biết gì. `NaN` có hai tính chất phải nhớ: `NaN == NaN` là `false`, nên phải hỏi bằng `math.IsNaN`; và mọi phép so sánh với nó đều là `false`, nên `if perDay > limit` im lặng đi qua.

**`encoding/json` không viết được `NaN`.** `json.Marshal(math.NaN())` trả lỗi, vì JSON không có số đó. Nên ở biên, "chưa đo" đổi thành con trỏ `nil`:

```go
PerDay *float64 `json:"per_day"` // nil → null
```

Trong TypeScript, `JSON.stringify(NaN)` lặng lẽ ra `null`. Go bắt mình nói ra.

**"Không biết" không phải là "không có".** Cùng một ý, ở chỗ khác. Kafka chết vì hết đĩa thì không ai đo được ổ của nó nữa. Bản đầu của `DiskJob` coi "không đo được" như "không có gì phải nói", nên sự cố "sắp hết đĩa" tự đóng đúng lúc đĩa vừa hết. Giờ `next` giữ con số đo được lần cuối, và `queueProblems` giữ sự cố của lượt trước.

**Mảng làm một kiểu có phương thức.** `type DiskSample [2]int64` vẫn là một mảng khi ra JSON (`[1766739600, 9000000000]`), mà trong mã thì có `s.at()`. 168 mẫu không phải lặp lại 168 lần hai tên trường.

## 4. Vì sao không làm cách khác

- **Hỏi kho "log mới nhất lúc nào".** Kho chết thì không trả lời, và đó là lúc cần câu trả lời nhất. `OldestUnread` hỏi Kafka: bản ghi kế tiếp mà nhóm chưa đọc được cửa nhận nhận lúc nào.
- **Số bản ghi tồn đọng.** 10.000 bản ghi là một giây ở bản cài này và một ngày ở bản cài khác.
- **Một việc nền làm cả bốn.** Kafka chết thì `store-check` hỏng, và một việc hỏng thì không đóng sự cố nào của nó. Gộp chung thì sự cố đĩa cũng kẹt theo.
- **Cho `ingest` mở sự cố hàng đợi.** Nó đã có sẵn số. Nhưng mở sự cố cần PostgreSQL, và PostgreSQL chết thì `ingest` vẫn phải nhận log (INV-15).

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Tuổi tính bằng giờ tường | `TestStoreLate`: vừa bật máy buổi sáng đã có sự cố tám giờ |
| Độ dốc là hiệu hai đầu | `TestDiskSlope`: kho đứng yên mà "mỗi ngày thêm 62 MB". Lần đầu bài không bắt được, vì hai đầu rơi cùng một giờ trong ngày; phải dời mẫu đầu mới thấy |
| Nhóm chưa chốt gì thì coi là đã đọc hết | `TestOldestUnread`: normalizer chưa bao giờ chạy mà mọi thứ trông như xong |
| Luật tạm dừng cũng bị xét | `TestRuleCheck`: sự cố gấp cho một luật cố ý không chạy |
| Hàng đợi không đo được thì bỏ sự cố của nó | `TestQueueProblems_INV06`: "đầy 95%" biến mất khi Kafka chết |
| Giờ Kafka của `events.norm` thay cho `received_at` | `TestReceivedAt`: `normalizer` vừa đọc bù một giờ, và mọi nguồn trông như im một giờ |
| Bỏ khoảng đệm 1 GB | `TestDiskReport_Next_INV06`: chỗ trống đứng quanh 15 GB thì mở rồi đóng cả ngày |

## 6. Tự kiểm

1. Kho 9 GB, mỗi ngày thêm 0,1 GB, giữ 90 ngày, ổ còn 1 GB. `fullIn` trả gì, và có sự cố không?
   <details><summary>Đáp</summary>Đủ hạn thì 9 GB, tức không lớn thêm: <code>fullIn</code> là 0. Vẫn có sự cố gấp, vì còn dưới 15 GB thì không cần dự báo.</details>
2. Vì sao <code>OldestUnread</code> hỏi offset đã chốt trước, offset cuối sau?
   <details><summary>Đáp</summary>Nhóm đọc thêm trong lúc hỏi thì câu trả lời già hơn thật một chút. Ngược lại thì có thể thấy offset đã chốt vượt offset cuối, và một bản ghi vừa tới bị coi là đã đọc.</details>
3. <code>if *r.PerDay <= 0</code> làm gì khi <code>PerDay</code> là <code>NaN</code>?
   <details><summary>Đáp</summary>Đi qua, vì mọi so sánh với <code>NaN</code> là <code>false</code>. Ở đây không xảy ra được: <code>next</code> chỉ đặt con trỏ khi con số không phải <code>NaN</code>.</details>
